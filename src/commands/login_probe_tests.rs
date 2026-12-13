// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `login` probe rows L1, L3, L4, L7-L11 (design W1-W3, W9, W1b): the one
//! probe carries exactly the key read from standard input, and the key is
//! stored only when the gateway signed it in. The gateway is a real loopback
//! listener driven through the real client.

use std::sync::{Arc, Mutex};

use clap::Parser as _;
use mcp_gateway::cli::{Cli, Command};

use super::run_login_with;
use crate::cli::credential::{read_profile, read_secret, Backend};
use crate::commands::cli_exit::saved_login::{PROFILE, fixture::private_dir};
use crate::commands::cli_exit::{CliExit, CliOutcome};

const SIGNED_IN: &str = r#"{"auth":{"enabled":true,"signed_in":true}}"#;
const CANARY: &str = "canary-key-3b9d71e4a2c80f65";

/// A loopback gateway: answers `/ui/api/status` with `status` and `body`, and
/// records each request's raw `authorization` header and path.
struct Gw {
    base: String,
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl Gw {
    fn requests(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

async fn gateway(status: u16, body: &'static str) -> Gw {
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
    let full = ["mcp-gateway", "login", "--with-token", "--url", base];
    let Some(Command::Login(args)) = Cli::try_parse_from(full).unwrap().command else {
        panic!("not login")
    };
    let mut stdin = std::io::Cursor::new(input.to_vec());
    run_login_with(args, &mut stdin, false, root, None).await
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
#[tokio::test]
async fn the_key_is_stored_and_probed_byte_for_byte() {
    let spaced = "  a key with spaces  ";
    let full = "k".repeat(4096);
    let cases: [(&str, String, String); 5] = [
        ("lf", format!("{CANARY}\n"), CANARY.to_owned()),
        ("crlf", format!("{CANARY}\r\n"), CANARY.to_owned()),
        ("no line end", CANARY.to_owned(), CANARY.to_owned()),
        ("spaces kept", format!("{spaced}\n"), spaced.to_owned()),
        ("4096 whole", full.clone(), full),
    ];
    for (case, input, key) in cases {
        let gw = gateway(200, SIGNED_IN).await;
        let root = private_dir();
        let out = login(&gw.base, input.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::Ok, "{case}: {}", out.stderr());
        let sent = gw.requests().first().map(|r| r.0.clone());
        assert_eq!(sent, Some(format!("Bearer {key}")), "{case}: probed");
        assert_eq!(stored_key(root.path()), Some(key.into_bytes()), "{case}");
    }
}

/// L7: a rejected key (401, 403) stores nothing and exits 3.
#[tokio::test]
async fn a_rejected_key_stores_nothing() {
    for status in [401, 403] {
        let gw = gateway(status, r#"{"message":"no"}"#).await;
        let root = private_dir();
        let out = login(&gw.base, CANARY.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::AuthRefused, "{status}");
        assert_eq!(gw.requests().len(), 1, "{status}: one probe");
        assert_eq!(stored_key(root.path()), None, "{status}: profile");
        assert_eq!(entries(root.path()), 0, "{status}: key files");
        assert!(!root.path().join("intents").exists() || std::fs::read_dir(root.path().join("intents")).unwrap().count() == 0);
    }
}

/// L8: an answer that did not sign the key in stores nothing and exits 8.
#[tokio::test]
async fn an_unchecked_probe_stores_nothing_and_exits_8() {
    let off = r#"{"auth":{"enabled":false,"signed_in":false}}"#;
    let unsigned = r#"{"auth":{"enabled":true,"signed_in":false}}"#;
    let cases: [(&str, u16, &'static str); 4] = [
        ("auth off", 200, off),
        ("not signed in", 200, unsigned),
        ("no auth facts", 200, "{}"),
        ("server error", 500, "{}"),
    ];
    for (case, status, body) in cases {
        let gw = gateway(status, body).await;
        let root = private_dir();
        let out = login(&gw.base, CANARY.as_bytes(), root.path()).await;
        assert_eq!(out.exit(), CliExit::UncertainOutcome, "{case}");
        assert_eq!(stored_key(root.path()), None, "{case}: profile");
        assert_eq!(entries(root.path()), 0, "{case}: key files");
    }
    // No answer at all: a closed port.
    let root = private_dir();
    let out = login("http://127.0.0.1:9", CANARY.as_bytes(), root.path()).await;
    assert_eq!(out.exit(), CliExit::UncertainOutcome, "no answer");
    assert_eq!(entries(root.path()), 0, "no answer: key files");
}

/// L9 (W1b): the canary is in no printed byte, accepted, rejected or unchecked,
/// nor in the stored profile's file; a short key shows nothing of itself.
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
            assert!(shown.contains("****0f65"), "{status}: no masked key in {shown:?}");
        }
        assert!(!shown.contains(CANARY), "{status}: key in output");
        let file = std::fs::read(root.path().join("profiles/default.json"));
        // The profile file exists exactly when the key was accepted, so its
        // check below is not true of an empty result.
        assert_eq!(file.is_ok(), status == 200, "{status}: profile file");
        if let Ok(bytes) = file {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            assert!(text.contains(&gw.base), "{status}: profile file {text:?}");
            assert!(!text.contains(CANARY), "{status}: key in the profile file");
        }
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

/// L10 (W9): the login never consults `MCP_GATEWAY_TOKEN`. A row cannot set a
/// process variable safely, so this is a source scan of the login file: it
/// names no selector, no token reader and no environment read. Row L1 proves
/// the other half: the one probe carries the standard-input key.
#[test]
fn the_login_never_reads_the_environment_token() {
    let text = include_str!("login.rs");
    for banned in ["TOKEN_ENV", "env_token", "read_token", "std::env", "credential_for"] {
        assert!(!text.contains(banned), "login.rs names {banned}");
    }
}
