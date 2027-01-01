// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The issuer stays the same and only its token address moves to another host:
//! no refresh token, secret or code may follow it there.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use parking_lot::Mutex;
use serde_json::{Value, json};

use super::super::judged::tests::client;
use super::tests::DAMAGED;
use crate::gateway::test_helpers::write_owner_only;
use crate::oauth::{OAuthClient, TokenInfo, TokenStorage};

const KEPT: &str = "kept-refresh";
const SECRET: &str = "configured-secret";

/// One server: a backend with its own issuer document, a token host, or both.
struct Host {
    at: String,
    /// Where its document sends token requests.
    tokens_at: Mutex<String>,
    /// The forms posted to it.
    forms: Mutex<Vec<HashMap<String, String>>>,
}

impl Host {
    async fn open() -> Arc<Self> {
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await;
        let socket = socket.expect("a free port");
        let at = format!("http://{}", socket.local_addr().expect("its address"));
        let host = Arc::new(Self {
            tokens_at: Mutex::new(format!("{at}/token")),
            at,
            forms: Mutex::default(),
        });
        let service = axum::Router::new()
            .fallback(reply)
            .with_state(Arc::clone(&host));
        drop(tokio::spawn(axum::serve(socket, service).into_future()));
        host
    }

    fn document(&self) -> Value {
        json!({
            "grant_types_supported": ["client_credentials", "authorization_code"],
            "token_endpoint": *self.tokens_at.lock(),
            "revocation_endpoint": *self.tokens_at.lock(),
            "authorization_endpoint": format!("{}/login", self.at),
            "issuer": self.at,
        })
    }

    /// Each request received: its grant, and which of our values it carried.
    fn received(&self) -> Vec<String> {
        let forms = self.forms.lock();
        let line = |form: &HashMap<String, String>| {
            let carried = |value: &str| form.values().any(|v| v == value);
            let grant = form.get("grant_type").map_or("none", String::as_str);
            let (refresh, secret) = (carried(KEPT), carried(SECRET));
            format!("{grant}: refresh token {refresh}, secret {secret}")
        };
        forms.iter().map(line).collect()
    }
}

/// A host's document, a sign-in for a code, a refusal for any other grant (so
/// that every way to renew is tried), and 404 for the rest.
async fn reply(State(host): State<Arc<Host>>, uri: Uri, body: String) -> (StatusCode, Json<Value>) {
    if uri.path().ends_with("/oauth-authorization-server") {
        return (StatusCode::OK, Json(host.document()));
    }
    if !uri.path().ends_with("/token") {
        return (StatusCode::NOT_FOUND, Json(Value::Null));
    }
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let has_code = form.contains_key("code");
    host.forms.lock().push(form);
    if has_code {
        let signed_in = json!({"expires_in": 1, "refresh_token": KEPT, "access_token": "at"});
        (StatusCode::OK, Json(signed_in))
    } else {
        let refused = json!({"error": "invalid_grant"});
        (StatusCode::BAD_REQUEST, Json(refused))
    }
}

/// A finished sign-in: `backend` is its own issuer and `tokens` its token host.
struct World {
    configured: bool,
    backend: Arc<Host>,
    tokens: Arc<Host>,
    store: Arc<TokenStorage>,
    _folder: tempfile::TempDir,
}

impl World {
    async fn signed_in(configured: bool) -> Self {
        let (backend, tokens) = (Host::open().await, Host::open().await);
        let (folder, first) = client(&backend.at, None);
        let world = Self {
            configured,
            backend,
            tokens,
            store: Arc::clone(&first.storage),
            _folder: folder,
        };
        world.move_tokens_to(&world.tokens.at);
        let (owner, resource) = world.owner();
        if !configured {
            let id = world.store.save_client_id(&owner, &resource, "registered");
            id.expect("a registered client id");
        }
        let mut gateway = world.gateway();
        gateway.initialize().await.expect("the first start");
        let token = sign_in(&gateway).await.expect("the first sign-in");
        let saved = world.store.save(&owner, &resource, &token);
        saved.expect("a saved sign-in");
        world
    }

    fn move_tokens_to(&self, host: &str) {
        *self.backend.tokens_at.lock() = format!("{host}/token");
    }

    /// What the saved sign-in is filed under: owner and resource.
    fn owner(&self) -> (String, String) {
        let owner = super::super::storage_key("shop", &self.backend.at);
        (owner, format!("{}/mcp", self.backend.at))
    }

    /// The token host's record: beside the token file, under the same hash.
    fn record(&self) -> PathBuf {
        let (owner, resource) = self.owner();
        let path = self.store.token_path(&owner, &resource);
        let path = path.to_str().expect("a printable path");
        PathBuf::from(path.replace("_tokens.json", "_token_host.json"))
    }

    /// A gateway that starts on this folder.
    fn gateway(&self) -> OAuthClient {
        let (_, mut gateway) = client(&self.backend.at, None);
        gateway.storage = Arc::clone(&self.store);
        if self.configured {
            gateway.client_secret = Some(SECRET.into());
        } else {
            gateway.client_id.write().take();
            gateway.client_id_source.write().take();
        }
        gateway
    }
}

/// What a person's sign-in sends once the browser came back with a code.
async fn sign_in(gateway: &OAuthClient) -> crate::Result<TokenInfo> {
    let allowed = gateway.issuer_current()?.spend(gateway)?;
    let back = "http://localhost/callback";
    gateway
        .exchange_code(allowed, "a-code", back, "a-verifier")
        .await
}

/// The attack, for one kind of client: restart, renew unasked, sign in again.
async fn a_moved_token_host_receives_nothing(configured: bool) {
    let world = World::signed_in(configured).await;
    let elsewhere = Host::open().await;
    world.move_tokens_to(&elsewhere.at);

    let mut gateway = world.gateway();
    let started = gateway.initialize().await;
    let _ = gateway.attempt_background_renewal().await;
    let _ = sign_in(&gateway).await;

    assert_eq!(elsewhere.received(), [""; 0], "configured: {configured}");
    let Err(crate::Error::SignInMoved(refused)) = started else {
        panic!("the start is not refused as moved");
    };
    let record = world.record().display().to_string();
    for part in ["'shop'", &world.tokens.at, &elsewhere.at, &record] {
        assert!(refused.contains(part), "the refusal leaves out {part}");
    }
}

#[tokio::test]
async fn a_configured_client_sends_nothing_to_a_moved_token_host() {
    a_moved_token_host_receives_nothing(true).await;
}

#[tokio::test]
async fn a_registered_client_sends_nothing_to_a_moved_token_host() {
    a_moved_token_host_receives_nothing(false).await;
}

/// Mutant: the issuer's own host counts as known, so a backend could collect
/// the sign-in itself.
#[tokio::test]
async fn the_issuers_own_host_is_another_token_host_too() {
    let world = World::signed_in(true).await;
    world.move_tokens_to(&world.backend.at);
    assert!(world.gateway().initialize().await.is_err());
}

#[tokio::test]
async fn a_token_address_may_change_its_path() {
    let world = World::signed_in(true).await;
    world.move_tokens_to(&format!("{}/v2", world.tokens.at));
    assert!(world.gateway().initialize().await.is_ok());
    let kept: Value = serde_json::from_slice(&std::fs::read(world.record()).unwrap()).unwrap();
    assert_eq!(kept, world.tokens.at);
}

/// A folder from before the record existed.
#[tokio::test]
async fn a_sign_in_without_a_record_gets_one_at_the_next_start() {
    let world = World::signed_in(false).await;
    std::fs::remove_file(world.record()).expect("the record of the first start");
    assert!(world.gateway().initialize().await.is_ok());
    assert!(world.record().exists());
}

/// The new record is gone before it is read back: the start trusts no host.
#[tokio::test]
async fn a_token_host_record_that_does_not_last_stops_the_start() {
    use crate::oauth::storage::Step;

    let world = World::signed_in(false).await;
    let record = world.record();
    std::fs::remove_file(&record).expect("the record of the first start");
    world.store.on_step(move |at| match at {
        Step::RecordSaved => std::fs::remove_file(&record),
        _ => Ok(()),
    });
    let mut gateway = world.gateway();
    let stopped = gateway.initialize().await.expect_err("no host is known");
    let why = "the record of the token host disappeared";
    assert!(stopped.to_string().contains(why), "another reason");
    assert!(gateway.auth_metadata.is_none(), "the document was kept");
}

#[tokio::test]
async fn a_damaged_token_host_record_stops_the_start_and_stays() {
    let world = World::signed_in(false).await;
    write_owner_only(world.record(), "{").unwrap();
    let refused = world.gateway().initialize().await.expect_err("damaged");
    let text = super::tests::repair_of(&refused, &world.record());
    assert!(text.contains(DAMAGED), "refused for another reason");
    assert_eq!(std::fs::read(world.record()).unwrap(), b"{");
}

/// Both records of a configured client's sign-in.
fn both_records(world: &World) -> [PathBuf; 2] {
    let issuer = world.gateway().issuer_record();
    [issuer.expect("a configured client id"), world.record()]
}

/// Whoever can change a record chooses the server that gets the sign-in, so it
/// is not believed. Mutant: the record is read without its mode.
#[cfg(unix)]
#[tokio::test]
async fn a_record_others_can_change_is_refused_and_nothing_is_sent() {
    use std::os::unix::fs::PermissionsExt as _;

    let world = World::signed_in(true).await;
    let before = world.tokens.received();
    for record in both_records(&world) {
        let kept = std::fs::read(&record).unwrap();
        for mode in [0o620, 0o602, 0o664] {
            let loosened = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&record, loosened).unwrap();
            let mut gateway = world.gateway();
            let started = gateway.initialize().await;
            let _ = gateway.attempt_background_renewal().await;
            let _ = sign_in(&gateway).await;

            assert!(started.is_err(), "{mode:o}: the start goes on");
            assert_eq!(world.tokens.received(), before, "{mode:o}");
            let refused = started.expect_err("refused");
            let refused = super::tests::repair_of(&refused, &record);
            for part in ["'shop'", "If others could change it", "chmod go-w"] {
                assert!(refused.contains(part), "{mode:o}: leaves out {part}");
            }
            assert!(!refused.contains(DAMAGED), "{mode:o}: called damaged");
            assert_eq!(std::fs::read(&record).unwrap(), kept);
        }
        let private = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&record, private).unwrap();
    }
}

/// Whatever the default mode of a new file is, the gateway accepts the records
/// it wrote itself. Mutant: they are written with that default.
#[cfg(unix)]
#[tokio::test]
async fn the_gateway_writes_its_records_for_its_own_user_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let world = World::signed_in(true).await;
    for record in both_records(&world) {
        let mode = std::fs::metadata(&record).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{:o}", mode & 0o777);
    }
}

/// A record holds no secret, so others may read it.
#[cfg(unix)]
#[tokio::test]
async fn a_record_others_can_only_read_is_accepted() {
    use std::os::unix::fs::PermissionsExt as _;

    let world = World::signed_in(true).await;
    for record in both_records(&world) {
        let readable = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(&record, readable).unwrap();
    }
    assert!(world.gateway().initialize().await.is_ok());
}

/// Mutant: the parser's own error is shown, which quotes what it found.
#[tokio::test]
async fn a_damaged_record_is_refused_without_showing_its_content() {
    let world = World::signed_in(true).await;
    for record in both_records(&world) {
        let kept = std::fs::read(&record).unwrap();
        write_owner_only(&record, "8675309").unwrap();
        let refused = world.gateway().initialize().await.expect_err("damaged");
        let text = super::tests::repair_of(&refused, &record);
        assert!(text.contains(DAMAGED), "refused for another reason");
        let path = record.display().to_string();
        assert!(!text.replace(&path, "").contains("8675309"), "shows it");
        assert_eq!(std::fs::read(&record).unwrap(), b"8675309");
        write_owner_only(&record, kept).unwrap();
    }
}

/// Nothing moved, so removing the server also ends the access at the provider.
#[cfg(feature = "webui")]
#[tokio::test]
async fn removing_a_server_that_did_not_move_asks_its_provider() {
    use super::super::sign_in::SignInEnd;
    use crate::personal_accounts::GoogleElsewhere;

    for configured in [true, false] {
        let world = World::signed_in(configured).await;
        let mut gateway = world.gateway();
        gateway.listed_private = true;
        let limit = std::time::Duration::from_secs(10);
        let ending = gateway.end_recorded_sign_in(limit, GoogleElsewhere::None);
        assert!(matches!(ending.await, Some(SignInEnd::Deleted(_))));
        let (owner, resource) = world.owner();
        assert!(world.store.load(&owner, &resource).is_none(), "still saved");
        // Only a request to end a sign-in names no grant.
        let asked = world.tokens.received();
        let ends = |form: &String| form.starts_with("none: refresh token true");
        assert!(
            asked.iter().any(ends),
            "configured: {configured}: {asked:?}"
        );
    }
}

/// The user removes the server after its token host moved. The record outlives
/// the sign-in, or adding the server again would trust the new host.
#[cfg(feature = "webui")]
#[tokio::test]
async fn removing_a_server_with_a_moved_token_host_only_deletes_here() {
    use super::super::sign_in::SignInEnd;
    use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};

    for configured in [true, false] {
        let world = World::signed_in(configured).await;
        let elsewhere = Host::open().await;
        world.move_tokens_to(&elsewhere.at);
        let mut gateway = world.gateway();
        // Its document can be fetched again, and names the new host for a
        // revoke too.
        gateway.listed_private = true;
        assert!(gateway.initialize().await.is_err(), "the start goes on");

        let patience = std::time::Duration::from_secs(10);
        let end = gateway
            .end_recorded_sign_in(patience, GoogleElsewhere::None)
            .await;
        let only_here = SignInEnd::Deleted(ProviderOutcome::Unsupported);
        assert!(end == Some(only_here), "configured: {configured}: {end:?}");
        let (owner, resource) = world.owner();
        assert!(world.store.load(&owner, &resource).is_none(), "still saved");
        assert_eq!(elsewhere.received(), [""; 0]);
        assert!(
            world.gateway().initialize().await.is_err(),
            "no record left"
        );
    }
}

/// A document that names an address no sign-in may use still says which server
/// a registered client's sign-in is filed under, so removal can delete it.
#[cfg(feature = "webui")]
#[tokio::test]
async fn removing_a_server_that_names_a_refused_address_deletes_here() {
    use super::super::sign_in::SignInEnd;
    use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};

    let world = World::signed_in(false).await;
    let before = world.tokens.received();
    world.move_tokens_to("https://169.254.169.254");
    let mut gateway = world.gateway();
    gateway.listed_private = true;

    let patience = std::time::Duration::from_secs(10);
    let end = gateway
        .end_recorded_sign_in(patience, GoogleElsewhere::None)
        .await;
    let only_here = SignInEnd::Deleted(ProviderOutcome::Unsupported);
    assert!(end == Some(only_here), "{end:?}");
    let (owner, resource) = world.owner();
    assert!(world.store.load(&owner, &resource).is_none(), "still saved");
    assert_eq!(world.tokens.received(), before, "the old host was asked");
}
