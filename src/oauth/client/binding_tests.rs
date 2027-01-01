// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A backend's saved sign-in stays with the first sign-in server, and the first
//! token host, it was used with, whatever the backend names later.
//!
//! Everything is judged from outside: what reaches a sign-in server and which
//! files are on disk. The records' paths and content are written out by hand,
//! because the 4.0 line reads the same files.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::Uri;
use axum::response::{IntoResponse, Redirect};
use parking_lot::Mutex;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::oauth::{OAuthClient, OAuthClientConfig, TokenInfo, TokenStorage};
use crate::security::ssrf::METADATA;

const REFRESH: &str = "refresh-kept-from-before";
const SECRET: &str = "configured-secret";

/// One server on this machine: what it answers, and the bodies posted to it.
#[derive(Default)]
struct Site {
    /// The sign-in servers its resource document names, one per request in
    /// turn; empty for a server without that document.
    names: Mutex<Vec<String>>,
    /// Fields of its sign-in document that differ from the usual ones.
    changes: Mutex<Vec<(&'static str, String)>>,
    /// Where it redirects every POST to, if it does.
    redirects_to: Mutex<Option<String>>,
    posted: Mutex<Vec<String>>,
}

impl Site {
    /// Its sign-in document says `value` in `field` from now on.
    fn says(&self, field: &'static str, value: &str) {
        *self.changes.lock() = vec![(field, value.to_string())];
    }
}

/// The next server to name.
fn next_named(site: &Site) -> Option<String> {
    let mut names = site.names.lock();
    let named = names.first().cloned()?;
    names.rotate_left(1);
    Some(named)
}

async fn answer(
    State((base, site)): State<(String, Arc<Site>)>,
    uri: Uri,
    body: String,
) -> axum::response::Response {
    let not_found = axum::http::StatusCode::NOT_FOUND;
    match uri.path() {
        "/.well-known/oauth-protected-resource" => match next_named(&site) {
            Some(named) => axum::Json(json!({
                "resource": format!("{base}/mcp"),
                "authorization_servers": [named],
            }))
            .into_response(),
            None => not_found.into_response(),
        },
        "/.well-known/oauth-authorization-server" => {
            let mut document = json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "grant_types_supported": ["refresh_token", "client_credentials"],
            });
            for (field, value) in site.changes.lock().iter() {
                document[*field] = json!(value);
            }
            axum::Json(document).into_response()
        }
        path @ ("/token" | "/register") => {
            site.posted.lock().push(body);
            let target = site.redirects_to.lock().clone();
            match target {
                Some(target) => Redirect::temporary(&format!("{target}{path}")).into_response(),
                None => {
                    axum::Json(json!({"access_token": "new", "expires_in": 3600})).into_response()
                }
            }
        }
        _ => not_found.into_response(),
    }
}

async fn serve() -> (String, Arc<Site>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let site = Arc::new(Site::default());
    let app = axum::Router::new()
        .fallback(answer)
        .with_state((base.clone(), Arc::clone(&site)));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, site)
}

/// A backend, its real sign-in server, and another one it may switch to.
struct World {
    dir: tempfile::TempDir,
    backend: (String, Arc<Site>),
    real: (String, Arc<Site>),
    other: (String, Arc<Site>),
}

impl World {
    async fn new() -> Self {
        let world = Self {
            dir: tempfile::tempdir().unwrap(),
            backend: serve().await,
            real: serve().await,
            other: serve().await,
        };
        world.name(&world.real.0);
        world
    }

    /// The backend names `server` from now on.
    fn name(&self, server: &str) {
        *self.backend.1.names.lock() = vec![server.to_string()];
    }

    fn resource(&self) -> String {
        format!("{}/mcp", self.backend.0)
    }

    fn storage(&self) -> TokenStorage {
        TokenStorage::new(self.dir.path().to_path_buf()).unwrap()
    }

    /// A gateway start: a new client on the same folder.
    fn start(&self, client_id: Option<&str>) -> OAuthClient {
        OAuthClient::new(
            reqwest::Client::new(),
            "shop".to_string(),
            self.resource(),
            vec![],
            Arc::new(self.storage()),
            OAuthClientConfig {
                client_id: client_id.map(str::to_string),
                client_secret: client_id.map(|_| SECRET.to_string()),
                token_refresh_buffer_secs: 300,
                ..OAuthClientConfig::default()
            },
        )
    }

    /// What 3.5.7 left behind: an expired token with a refresh token, and the
    /// client id it registered itself.
    fn seed(&self) {
        let token = TokenInfo::from_response(
            "old".to_string(),
            None,
            Some(REFRESH.to_string()),
            Some(0),
            None,
        );
        let storage = self.storage();
        storage.save("shop", &self.resource(), &token).unwrap();
        storage
            .save_client_id("shop", &self.resource(), "registered-id")
            .unwrap();
    }

    fn file(&self, owner: &str, kind: &str) -> PathBuf {
        let hash = Sha256::digest(format!("{owner}:{}", self.resource()));
        self.dir
            .path()
            .join(format!("{}_{kind}.json", hex::encode(&hash[..8])))
    }

    /// The record that guards the saved token.
    fn token_record(&self) -> PathBuf {
        self.file("shop\u{0}", "issuer")
    }

    /// The record 4.0 reads for a configured client id.
    fn id_record(&self, client_id: &str) -> PathBuf {
        self.file(&format!("shop\u{0}{client_id}"), "issuer")
    }

    /// The record of the real server's token host.
    fn host_record(&self) -> PathBuf {
        self.file(&format!("shop\u{0}{}", self.real.0), "token_host")
    }
}

fn recorded(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    Some(content.trim_end().to_string())
}

/// Add `what` to `arrived` if the other server got a request since last asked.
fn note_arrival(world: &World, what: &'static str, arrived: &mut Vec<&'static str>) {
    let posted = std::mem::take(&mut *world.other.1.posted.lock());
    if !posted.is_empty() {
        arrived.push(what);
    }
}

/// The attack: after a restart the backend names another server. Neither the
/// refresh token nor the secret may arrive there, with nobody signing in.
#[tokio::test]
async fn a_restart_sends_the_saved_sign_in_to_no_other_server() {
    for client_id in [None, Some("configured-id")] {
        let world = World::new().await;
        world.seed();
        let mut client = world.start(client_id);
        assert!(client.initialize().await.is_ok(), "the first start");

        world.name(&world.other.0);
        let mut client = world.start(client_id);
        let refused = client.initialize().await.is_err();
        let renewed = client.attempt_background_renewal().await;

        assert_eq!(
            world.other.1.posted.lock().len(),
            0,
            "{client_id:?}: something was sent"
        );
        assert!(refused && !renewed, "{client_id:?}: not refused");
        assert!(client.auth_metadata.is_none(), "the document was kept");
        assert!(
            client.current_token.read().is_none(),
            "the token was loaded"
        );
    }
}

/// The same attack by a server that keeps its address and moves only where its
/// token requests go.
#[tokio::test]
async fn a_moved_token_host_receives_nothing() {
    for client_id in [None, Some("configured-id")] {
        let world = World::new().await;
        world.seed();
        let mut client = world.start(client_id);
        assert!(client.initialize().await.is_ok(), "the first start");

        let moved = format!("{}/token", world.other.0);
        world.real.1.says("token_endpoint", &moved);
        let mut client = world.start(client_id);
        let refused = client.initialize().await.is_err();
        let mut arrived = Vec::new();
        let _ = client.refresh_token(REFRESH).await;
        note_arrival(&world, "refresh", &mut arrived);
        let _ = client.exchange_code("code", "http://cb", "verifier").await;
        note_arrival(&world, "sign-in code", &mut arrived);
        let _ = client.try_client_credentials().await;
        note_arrival(&world, "client credentials", &mut arrived);

        assert_eq!(arrived, Vec::<&str>::new(), "{client_id:?}");
        assert!(refused, "{client_id:?}: not refused");
        assert!(client.auth_metadata.is_none(), "the document was kept");
    }
}

/// The update itself: a token saved before it still works, at the server and
/// token host it is now bound to.
#[tokio::test]
async fn a_token_from_before_the_update_works_and_is_bound() {
    let world = World::new().await;
    world.seed();
    let mut client = world.start(Some("configured-id"));
    assert!(client.initialize().await.is_ok());
    assert!(client.attempt_background_renewal().await);

    let posted = world.real.1.posted.lock().clone();
    assert_eq!(posted.len(), 1);
    assert!(posted[0].contains(REFRESH), "the saved token was not used");
    let real = format!("\"{}\"", world.real.0);
    for path in [
        world.token_record(),
        world.id_record("configured-id"),
        world.host_record(),
    ] {
        assert_eq!(recorded(&path), Some(real.clone()));
    }
}

/// The token host is recorded where 4.0 records it, without a trailing slash
/// of the server's address in the key.
#[tokio::test]
async fn the_token_host_is_recorded_as_in_4_0() {
    for slash in ["", "/"] {
        let world = World::new().await;
        world.name(&format!("{}{slash}", world.real.0));
        assert!(world.start(None).initialize().await.is_ok());
        assert_eq!(
            recorded(&world.host_record()),
            Some(format!("\"{}\"", world.real.0)),
            "named with '{slash}'"
        );
    }
}

/// A server record as 4.0 writes it, by hand: enforced, and left as it was.
#[tokio::test]
async fn a_record_of_the_4_0_line_is_enforced() {
    let world = World::new().await;
    let path = world.id_record("configured-id");
    std::fs::write(&path, "\"https://old.example\"").unwrap();
    let mut client = world.start(Some("configured-id"));
    let refused = client.initialize().await.expect_err("another server");
    assert!(refused.to_string().contains("https://old.example"));
    assert_eq!(recorded(&path).as_deref(), Some("\"https://old.example\""));
    for other in [world.token_record(), world.host_record()] {
        assert!(!other.exists(), "a refusal recorded something");
    }
}

/// The same for a token host record.
#[tokio::test]
async fn a_token_host_record_of_the_4_0_line_is_enforced() {
    let world = World::new().await;
    let path = world.host_record();
    std::fs::write(&path, "\"https://old.example\"").unwrap();
    let mut client = world.start(Some("configured-id"));
    let refused = client.initialize().await.expect_err("another token host");
    assert!(refused.to_string().contains("https://old.example"));
    assert_eq!(recorded(&path).as_deref(), Some("\"https://old.example\""));
    for other in [world.token_record(), world.id_record("configured-id")] {
        assert!(!other.exists(), "a refusal recorded something");
    }
}

/// The document's own `issuer` proves nothing: anyone can claim the real one.
#[tokio::test]
async fn claiming_the_real_issuer_does_not_help() {
    let world = World::new().await;
    world.seed();
    assert!(world.start(None).initialize().await.is_ok());

    world.other.1.says("issuer", &world.real.0);
    world.name(&world.other.0);
    assert!(world.start(None).initialize().await.is_err());
    assert_eq!(
        recorded(&world.token_record()),
        Some(format!("\"{}\"", world.real.0))
    );
}

/// A damaged record is not a missing one: refused, named, not rewritten.
#[tokio::test]
async fn an_unreadable_record_refuses_the_start() {
    for damaged in ["", "{", "7"] {
        let world = World::new().await;
        for path in [world.token_record(), world.host_record()] {
            std::fs::write(&path, damaged).unwrap();
            let mut client = world.start(None);
            let refused = client.initialize().await.expect_err("unreadable");
            assert!(refused.to_string().contains(&path.display().to_string()));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
            assert!(client.auth_metadata.is_none(), "the document was kept");
            std::fs::remove_file(&path).unwrap();
        }
    }
}

/// The refusal gives the full path of each file to delete, and of no file that
/// is not there; deleting exactly those is the way to a new provider.
#[tokio::test]
async fn the_refusal_names_the_files_to_delete() {
    let world = World::new().await;
    world.seed();
    assert!(world.start(None).initialize().await.is_ok());
    world.name(&world.other.0);
    let refused = world
        .start(None)
        .initialize()
        .await
        .expect_err("another server");
    let text = refused.to_string();

    let there = [
        world.token_record(),
        world.host_record(),
        world.file("shop", "tokens"),
        world.file("shop", "client"),
    ];
    for path in &there {
        assert!(
            text.contains(&path.display().to_string()),
            "leaves out {}",
            path.display()
        );
    }
    assert_eq!(
        text.matches(".json").count(),
        there.len(),
        "names another file"
    );
    assert!(text.contains("stop the gateway"));
    assert!(text.contains("no token, secret or sign-in code"));
    for path in &there {
        std::fs::remove_file(path).unwrap();
    }
    assert!(world.start(None).initialize().await.is_ok());
}

/// A running gateway that reconnects while the backend names another server
/// goes on with the server it had.
#[tokio::test]
async fn a_refused_reconnect_keeps_the_old_server() {
    let world = World::new().await;
    world.seed();
    let mut client = world.start(None);
    assert!(client.initialize().await.is_ok());
    world.name(&world.other.0);
    assert!(client.initialize().await.is_err());
    assert!(client.attempt_background_renewal().await);
    assert_eq!(world.real.1.posted.lock().len(), 1);
    assert_eq!(world.other.1.posted.lock().len(), 0);
}

/// Deleting a damaged record alone would hand the saved token to the next
/// server named, so its refusal lists the token's files as well.
#[tokio::test]
async fn a_damaged_record_is_deleted_with_its_token() {
    let world = World::new().await;
    world.seed();
    assert!(world.start(None).initialize().await.is_ok());
    for damaged in [world.token_record(), world.host_record()] {
        let good = std::fs::read(&damaged).unwrap();
        std::fs::write(&damaged, "{").unwrap();
        let refused = world.start(None).initialize().await;
        let text = refused.expect_err("damaged").to_string();
        let (_, list) = text.split_once("sign in again: ").expect("a list");
        let mut listed: Vec<&str> = list.split(", ").collect();
        listed.sort_unstable();
        let mut there = [
            world.token_record(),
            world.host_record(),
            world.file("shop", "tokens"),
            world.file("shop", "client"),
        ]
        .map(|path| path.display().to_string());
        there.sort_unstable();
        assert_eq!(listed, there);
        std::fs::write(&damaged, good).unwrap();
    }
}

/// Once its records are there, a start writes nothing: the folder may be
/// read-only from then on.
#[cfg(unix)]
#[tokio::test]
async fn a_read_only_folder_with_its_records_is_enough() {
    use std::os::unix::fs::PermissionsExt as _;

    let world = World::new().await;
    world.seed();
    let first = world.start(Some("configured-id")).initialize().await;
    assert!(first.is_ok(), "the first start");
    let folder = world.dir.path();
    let files = || -> Vec<PathBuf> {
        let entries = std::fs::read_dir(folder).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    for path in files() {
        if path.extension().is_some_and(|kind| kind == "lock") {
            std::fs::remove_file(path).unwrap();
        }
    }

    let set_mode = |mode| {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o555);
    let mut client = world.start(Some("configured-id"));
    let entered = client.initialize().await.is_ok();
    set_mode(0o755);

    assert!(entered, "refused");
    assert!(client.current_token.read().is_some(), "no token loaded");
    // Root may write there all the same, so look for a new lock file too: only
    // the token, the client id and the three records are left.
    assert_eq!(files().len(), 5);
}

/// Two gateways on one folder start for the first time at once and are led to
/// different servers. With a working lock exactly one is let in.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_first_starts_one_server_wins() {
    for _ in 0..8 {
        let world = World::new().await;
        // Whichever start asks first is led to one, the next to the other.
        *world.backend.1.names.lock() = vec![world.real.0.clone(), world.other.0.clone()];
        let (mut ours, mut theirs) = (world.start(None), world.start(None));
        let second = tokio::spawn(async move {
            let entered = theirs.initialize().await.is_ok();
            (entered, theirs)
        });
        let entered = ours.initialize().await.is_ok();
        let (also_entered, theirs) = second.await.unwrap();
        let who = if entered { "both" } else { "neither" };
        assert!(entered != also_entered, "{who} got in");
        let winner = if entered { ours } else { theirs };
        let server = winner.oauth_base_url.expect("the winner's server");
        assert_eq!(
            recorded(&world.token_record()),
            Some(format!("\"{server}\""))
        );
    }
}

/// Every address in `METADATA` as a URL host, an IPv4 one also inside a NAT64
/// address. The values are pinned in `ssrf/destination_tests.rs`, so an entry
/// lost from the list turns a test red there.
pub(super) fn metadata_hosts() -> Vec<String> {
    let hosts: Vec<String> = METADATA
        .iter()
        .flat_map(|address| match address {
            IpAddr::V4(v4) => vec![v4.to_string(), format!("[64:ff9b::{v4}]")],
            IpAddr::V6(v6) => vec![format!("[{v6}]")],
        })
        .collect();
    assert!(!hosts.is_empty(), "premise: there are addresses to refuse");
    hosts
}

/// A document from this machine may name internal addresses, but no metadata
/// service, however it is written. A NAT64 address counts as the IPv4 address
/// inside it, and only a public one is let through.
#[tokio::test]
async fn no_document_names_a_metadata_or_hidden_internal_address() {
    let world = World::new().await;
    let mut wrong = Vec::new();
    let metadata = metadata_hosts();
    let refused = metadata.iter().map(|host| (host.as_str(), false));
    for (host, allowed) in refused.chain([
        ("169.254.169.254", false),
        ("[64:ff9b::8.8.8.8]", true),
        ("[64:ff9b::10.0.0.5]", false),
        ("[64:ff9b::127.0.0.1]", false),
        ("[64:ff9b::169.254.169.254]", false),
        ("[64:ff9b::168.63.129.16]", false),
        ("[64:ff9b:1::1]", false),
    ]) {
        for field in [
            "authorization_endpoint",
            "token_endpoint",
            "registration_endpoint",
        ] {
            // Its own folder: only the address decides, not a record.
            let fresh = World {
                dir: tempfile::tempdir().unwrap(),
                backend: world.backend.clone(),
                real: world.real.clone(),
                other: world.other.clone(),
            };
            world.real.1.says(field, &format!("https://{host}/x"));
            let mut client = fresh.start(None);
            let started = client.initialize().await.is_ok();
            if started != allowed || client.auth_metadata.is_some() != allowed {
                wrong.push(format!("{host} as {field}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// A redirect would hand what the request carries to an address nobody checked.
#[tokio::test]
async fn no_request_that_carries_something_follows_a_redirect() {
    let world = World::new().await;
    let mut client = world.start(Some("configured-id"));
    assert!(client.initialize().await.is_ok());
    *world.real.1.redirects_to.lock() = Some(world.other.0.clone());

    let mut arrived = Vec::new();
    let _ = client.refresh_token(REFRESH).await;
    note_arrival(&world, "refresh", &mut arrived);
    let _ = client.exchange_code("code", "http://cb", "verifier").await;
    note_arrival(&world, "sign-in code", &mut arrived);
    let _ = client.try_client_credentials().await;
    note_arrival(&world, "client credentials", &mut arrived);
    let register = format!("{}/register", world.real.0);
    let _ = client.register_client(&register, "http://cb").await;
    note_arrival(&world, "registration", &mut arrived);

    let made = world.real.1.posted.lock().len();
    assert_eq!(made, 4, "a request was not made");
    assert_eq!(arrived, Vec::<&str>::new());
}
