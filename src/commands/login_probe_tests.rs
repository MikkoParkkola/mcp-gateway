// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `login` probe rows L1, L3, L4, L7-L11 (design W1-W3, W9, W1b): the one
//! probe carries exactly the key read from standard input, and the key is
//! stored only when the gateway signed it in. The gateway is a real loopback
//! listener driven through the real client.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use clap::Parser as _;
use mcp_gateway::cli::{Cli, Command};

use super::run_login_with;
use crate::cli::credential::{Backend, read_profile, read_secret};
use crate::commands::cli_exit::saved_login::{PROFILE, fixture::private_dir};
use crate::commands::cli_exit::{CliExit, CliOutcome};
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::secret_store::{SecretStore, StoreError, StoreKind};
use crate::wiped_bytes::WipedBytes;

const SIGNED_IN: &str = r#"{"auth":{"enabled":true,"signed_in":true}}"#;
const CANARY: &str = "canary-key-3b9d71e4a2c80f65";

/// A loopback gateway: answers `/ui/api/status` with `status` and `body`, and
/// records each request's raw `authorization` header and path.
pub(super) struct Gw {
    pub(super) base: String,
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl Gw {
    pub(super) fn requests(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

pub(super) async fn gateway(status: u16, body: &'static str) -> Gw {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let log = seen.clone();
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
            let log = log.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<none>")
                    .to_owned();
                log.lock().unwrap().push((auth, uri.path().to_owned()));
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Gw { base, seen }
}

/// `login --with-token --url <base>` with `input` on standard input.
async fn login(base: &str, input: &[u8], root: &std::path::Path) -> CliOutcome {
    login_into(base, input, root, None).await
}

/// [`login`] on a machine whose keychain is `store`.
async fn login_into(
    base: &str,
    input: &[u8],
    root: &std::path::Path,
    store: Option<&SmallKeychain>,
) -> CliOutcome {
    let full = ["mcp-gateway", "login", "--with-token", "--url", base];
    let Some(Command::Login(args)) = Cli::try_parse_from(full).unwrap().command else {
        panic!("not login")
    };
    let mut stdin = std::io::Cursor::new(input.to_vec());
    let keychain = store.map(|store| Backend::Keychain { store, read: store });
    run_login_with(args, &mut stdin, false, root, keychain).await
}

/// The key the stored profile names, if there is a profile.
fn stored_key(root: &std::path::Path) -> Option<Vec<u8>> {
    let profile = read_profile(root, PROFILE).unwrap()?;
    let key = read_secret(Backend::Files { root }, &profile.entry).unwrap();
    Some(key.expose_bytes().to_vec())
}

fn entries(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join("credentials")).map_or(0, Iterator::count)
}

/// The origin planted by [`seed`].
const OLD_ORIGIN: &str = "https://old.test";

/// A saved login of `old-key` at `OLD_ORIGIN`, so a refused login has
/// something to damage.
fn seed(root: &std::path::Path) {
    crate::commands::cli_exit::saved_login::fixture::files_profile(root, OLD_ORIGIN, b"old-key");
}

/// The saved login is exactly as [`seed`] left it: its profile, its one key,
/// no intent (A3: it names what must be there, not only what must not).
fn seed_untouched(root: &std::path::Path, case: &str) {
    let profile = read_profile(root, PROFILE).unwrap().unwrap();
    assert_eq!(profile.origin, OLD_ORIGIN, "{case}: origin");
    assert_eq!(
        stored_key(root).as_deref(),
        Some(&b"old-key"[..]),
        "{case}: key"
    );
    assert_eq!(entries(root), 1, "{case}: key files");
    let intents = std::fs::read_dir(root.join("intents")).map_or(0, Iterator::count);
    assert_eq!(intents, 0, "{case}: an intent is left");
}

/// L1 and L11: an accepted key is probed once, with that key, and stored whole
/// under the profile for the gateway's origin.
#[tokio::test]
async fn an_accepted_key_is_probed_once_and_stored() {
    let gw = gateway(200, SIGNED_IN).await;
    let root = private_dir();
    let out = login(&gw.base, format!("{CANARY}\n").as_bytes(), root.path()).await;
    assert_eq!(out.exit(), CliExit::Ok, "{}", out.stderr());
    let want = vec![(format!("Bearer {CANARY}"), "/ui/api/status".to_owned())];
    assert_eq!(gw.requests(), want, "L11: one probe, this key");
    assert_eq!(stored_key(root.path()).as_deref(), Some(CANARY.as_bytes()));
    let profile = read_profile(root.path(), PROFILE).unwrap().unwrap();
    assert_eq!(profile.origin, gw.base);
    assert_eq!(entries(root.path()), 1, "one key file");
    // The output names the profile, the origin and the masked key (design item 1).
    let said = String::from_utf8_lossy(out.stdout()).into_owned();
    for part in [PROFILE, gw.base.as_str(), "****0f65"] {
        assert!(said.contains(part), "L1: {part} missing from {said:?}");
    }
}

/// L3 and L4: the key is the input byte for byte, less one trailing line end.
/// (A key with a space at either end is refused instead: the input rows.)
#[tokio::test]
async fn the_key_is_stored_and_probed_byte_for_byte() {
    let inner = "a key with inner spaces";
    let full = "k".repeat(4096);
    let cases: [(&str, String, String); 7] = [
        ("lf", format!("{CANARY}\n"), CANARY.to_owned()),
        ("crlf", format!("{CANARY}\r\n"), CANARY.to_owned()),
        ("no line end", CANARY.to_owned(), CANARY.to_owned()),
        ("inner spaces kept", format!("{inner}\n"), inner.to_owned()),
        ("4096 whole", full.clone(), full.clone()),
        ("4096 and LF", format!("{full}\n"), full.clone()),
        ("4096 and CRLF", format!("{full}\r\n"), full),
    ];
    for (case, input, key) in cases {
        let gw = gateway(200, SIGNED_IN).await;
        let root = private_dir();
        let out = login(&gw.base, input.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::Ok, "{case}: {}", out.stderr());
        let want = vec![(format!("Bearer {key}"), "/ui/api/status".to_owned())];
        assert_eq!(gw.requests(), want, "{case}: the one probe");
        assert_eq!(stored_key(root.path()), Some(key.into_bytes()), "{case}");
    }
}

/// L7: a rejected key (401, 403) stores nothing, exits 3, probes once with the
/// key, and leaves a saved login as it was. The body is one a 200 would be
/// accepted on, so the status alone decides.
#[tokio::test]
async fn a_rejected_key_stores_nothing() {
    for status in [401, 403] {
        let case = format!("{status}");
        let gw = gateway(status, SIGNED_IN).await;
        let root = private_dir();
        let out = login(&gw.base, CANARY.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::AuthRefused, "{case}");
        let want = vec![(format!("Bearer {CANARY}"), "/ui/api/status".to_owned())];
        assert_eq!(gw.requests(), want, "{case}: the one probe");
        assert_eq!(stored_key(root.path()), None, "{case}: profile");
        assert_eq!(entries(root.path()), 0, "{case}: key files");
        let seeded = private_dir();
        seed(seeded.path());
        let out = login(&gw.base, CANARY.as_bytes(), seeded.path()).await;
        assert_eq!(
            out.exit(),
            CliExit::AuthRefused,
            "{case}: over a saved login"
        );
        seed_untouched(seeded.path(), &case);
    }
}

/// A loopback listener that takes each connection and closes it without an
/// answer: "no answer", on a port nothing else owns.
async fn silent() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });
    base
}

/// L8: an answer that did not sign the key in stores nothing and exits 8. Each
/// non-200 case carries the body a signed-in 200 has, and each 200 breaks one
/// fact, so the status or the one fact decides; every case is probed exactly
/// once, and leaves a saved login as it was.
#[tokio::test]
async fn an_unchecked_probe_stores_nothing_and_exits_8() {
    let off_signed = r#"{"auth":{"enabled":false,"signed_in":true}}"#;
    let unsigned = r#"{"auth":{"enabled":true,"signed_in":false}}"#;
    let cases: [(&str, u16, &'static str); 5] = [
        ("auth off, signed_in true", 200, off_signed),
        ("not signed in", 200, unsigned),
        ("no auth facts", 200, "{}"),
        ("server error", 500, SIGNED_IN),
        ("not found", 404, SIGNED_IN),
    ];
    let want = vec![(format!("Bearer {CANARY}"), "/ui/api/status".to_owned())];
    for (case, status, body) in cases {
        let gw = gateway(status, body).await;
        let root = private_dir();
        let out = login(&gw.base, CANARY.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::UncertainOutcome, "{case}");
        assert_eq!(gw.requests(), want, "{case}: the one probe");
        assert_eq!(stored_key(root.path()), None, "{case}: profile");
        assert_eq!(entries(root.path()), 0, "{case}: key files");
        let seeded = private_dir();
        seed(seeded.path());
        let out = login(&gw.base, CANARY.as_bytes(), seeded.path()).await;
        assert_eq!(
            out.exit(),
            CliExit::UncertainOutcome,
            "{case}: over a saved login"
        );
        seed_untouched(seeded.path(), case);
    }
    let base = silent().await;
    let seeded = private_dir();
    seed(seeded.path());
    let out = login(&base, CANARY.as_bytes(), seeded.path()).await;
    assert_eq!(out.exit(), CliExit::UncertainOutcome, "no answer");
    seed_untouched(seeded.path(), "no answer");
}

/// The text of every file under `root` except the key store's own folder.
/// Any read error fails the row (nothing is skipped as "absent").
fn beside_the_keys(root: &std::path::Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name() != Some(std::ffi::OsStr::new("credentials")) {
                    pending.push(path);
                }
            } else {
                found.push(String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned());
            }
        }
    }
    found
}

/// L9 (W1b): the canary is in no printed byte, accepted, rejected or unchecked,
/// nor in any file beside the key store; a short key shows nothing of itself.
#[tokio::test]
async fn the_key_is_in_no_output() {
    for (status, body) in [(200, SIGNED_IN), (401, "{}"), (500, "{}")] {
        let gw = gateway(status, body).await;
        let root = private_dir();
        let out = login(&gw.base, CANARY.as_bytes(), root.path()).await;
        let shown = format!("{}{}", String::from_utf8_lossy(out.stdout()), out.stderr());
        // The premise (A3): something was printed, so an absent key means
        // something. The accepted line shows the mask, the others a reason.
        assert!(!shown.trim().is_empty(), "{status}: nothing printed");
        if status == 200 {
            assert!(
                shown.contains("****0f65"),
                "{status}: no masked key in {shown:?}"
            );
        }
        assert!(!shown.contains(CANARY), "{status}: key in output");
        // Every file the login left outside the key store (profile, intent,
        // lock): the origin is in one exactly when the key was accepted, and
        // the key is in none.
        let files = beside_the_keys(root.path());
        let origin_seen = files.iter().any(|text| text.contains(&gw.base));
        assert_eq!(
            origin_seen,
            status == 200,
            "{status}: profile file in {files:?}"
        );
        assert!(
            files.iter().all(|text| !text.contains(CANARY)),
            "{status}: key in a file"
        );
    }
    let gw = gateway(200, SIGNED_IN).await;
    let root = private_dir();
    let out = login(&gw.base, b"short-k8", root.path()).await;
    let shown = format!("{}{}", String::from_utf8_lossy(out.stdout()), out.stderr());
    assert!(!shown.trim().is_empty(), "short key: nothing printed");
    assert!(shown.contains("****"), "short key: no mask in {shown:?}");
    assert!(!shown.contains("short-k8"), "short key in output");
    assert!(!shown.contains("t-k8"), "a tail of a short key in output");
}

/// An in-memory keychain that keeps values of at most eight bytes.
#[derive(Default)]
struct SmallKeychain(Mutex<BTreeMap<String, Vec<u8>>>);

impl SmallKeychain {
    fn values(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

impl SecretStore for SmallKeychain {
    crate::secret_store::sync_delete_holding!();
    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }
    fn limit(&self) -> usize {
        8
    }
    fn probe(&self) -> Result<(), StoreError> {
        Ok(())
    }
    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        Ok(self.0.lock().unwrap().contains_key(name))
    }
    /// Keeps whatever it is given: refusing by size is the caller's part.
    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        let mut entries = self.0.lock().unwrap();
        if entries.contains_key(name) {
            return Err(StoreError::Exists);
        }
        entries.insert(name.to_owned(), value.to_vec());
        Ok(format!("keychain:{name}"))
    }
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

impl KeychainRead for SmallKeychain {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        let entries = self.0.lock().unwrap();
        let value = entries.get(name).ok_or(KeychainError::Missing)?;
        Ok(WipedBytes::new(value.clone()))
    }
}

/// A key longer than the chosen store keeps is refused with that store's own
/// limit, and leaves nothing behind: no entry, profile, intent or record of
/// the store on a first login, and an earlier login exactly as it was.
#[tokio::test]
async fn a_key_over_the_stores_limit_leaves_nothing_behind() {
    // Every file with something in it: the empty lock file may stay.
    let written = |root: &std::path::Path| {
        let mut files = beside_the_keys(root);
        files.retain(|text| !text.is_empty());
        files.sort();
        files
    };
    let gw = gateway(200, SIGNED_IN).await;
    for earlier in [None, Some("short-k8")] {
        let root = private_dir();
        let store = SmallKeychain::default();
        if let Some(key) = earlier {
            // The premise: a key at the limit is saved, in this store.
            let out = login_into(&gw.base, key.as_bytes(), root.path(), Some(&store)).await;
            assert_eq!(out.exit(), CliExit::Ok, "{}", out.stderr());
            assert_eq!(store.values(), [key.as_bytes()], "saved in the keychain");
        }
        let (files, values) = (written(root.path()), store.values());
        assert_eq!(files.is_empty(), earlier.is_none(), "{earlier:?}: premise");

        let out = login_into(&gw.base, CANARY.as_bytes(), root.path(), Some(&store)).await;
        assert_ne!(out.exit(), CliExit::Ok, "{earlier:?}: saved");
        let shown = format!("{}{}", String::from_utf8_lossy(out.stdout()), out.stderr());
        assert!(shown.contains("8 bytes"), "{earlier:?}: limit in {shown:?}");
        assert!(!shown.contains(CANARY), "{earlier:?}: key in output");
        assert_eq!(store.values(), values, "{earlier:?}: keychain entries");
        assert_eq!(written(root.path()), files, "{earlier:?}: files");
        assert_eq!(entries(root.path()), 0, "{earlier:?}: key files");
    }
}

// L10 (W9, the environment token never decides the login) is
// `tests/cli_login_env.rs`: a unit row cannot set a process variable, so the
// built binary runs with `MCP_GATEWAY_TOKEN` set to another key and then blank.
