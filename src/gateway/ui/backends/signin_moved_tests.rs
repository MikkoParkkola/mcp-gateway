// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A sign-in that cannot start: a moved sign-in server is told to the
//! administrator with its repair, any other reason only to the log.

use std::time::Duration;

use axum::http::StatusCode;

use super::fixture::{Gw, Reply, Who};
use crate::backend::tests::login_window::{
    Browser, TokenEndpoint, Upstream, issuing_server_with, login_backend,
};
use crate::oauth::{MemoryKeys, TokenInfo, TokenStorage};

const SERVER: &str = "login-window";
const ELSEWHERE: &str = "https://old.example";

/// A gateway with one more server, whose provider answers at the returned
/// address and whose sign-in page would come back on `port`.
async fn gateway(port: Option<u16>) -> (Gw, String) {
    let gw = Gw::new().await;
    let origin = issuing_server_with(3600, Upstream::Plain, TokenEndpoint::Plain).await;
    let limit = Duration::from_secs(20);
    let added = login_backend(&origin, gw.store.path(), &Browser::new(), limit, port);
    assert!(gw.state.backends.register(added));
    (gw, origin)
}

/// Record that the client id was given out by another provider; the answer is
/// the file that says so.
async fn belongs_elsewhere(gw: &Gw, origin: &str) -> String {
    let store = TokenStorage::new(gw.store.path().to_owned()).unwrap();
    let file = store.issuer_path(SERVER, &format!("{origin}/mcp"), "login-window-client");
    let saved = TokenStorage::save_first(&file, ELSEWHERE, "sign-in server").await;
    assert!(saved.is_ok(), "the record is written");
    file.display().to_string()
}

/// How much of a gateway sentence the web page shows.
fn page_limit() -> usize {
    let script = include_str!("../shell/shell.js");
    let (_, rest) = script.split_once("const SERVER_MESSAGE_MAX = ").unwrap();
    rest.split(';').next().unwrap().parse().unwrap()
}

#[tokio::test]
async fn an_administrator_reads_how_to_repair_a_moved_sign_in() {
    let (gw, origin) = gateway(None).await;
    let file = belongs_elsewhere(&gw, &origin).await;
    let reply = gw.start_named(&gw.session(), SERVER).await;
    let body = reply.json();
    assert_eq!(reply.status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sign_in_moved", "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains(&file), "names the file: {message}");
    assert!(message.contains("sign in again"), "{message}");
    assert!(message.len() < page_limit(), "shown in full: {message}");
}

#[tokio::test]
async fn a_caller_without_admin_rights_learns_no_path() {
    let (gw, origin) = gateway(None).await;
    belongs_elsewhere(&gw, &origin).await;
    let Reply { status, body, .. } = gw.start_named(&Who::Standard, SERVER).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let folder = gw.store.path().display().to_string();
    assert!(!body.contains(&folder), "{body}");
    assert!(!body.contains(ELSEWHERE), "{body}");
}

/// The new key opens none of the sign-ins the lost one had encrypted.
#[tokio::test]
async fn a_start_that_replaces_a_lost_key_counts_the_other_sign_ins() {
    let (gw, _) = gateway(None).await;
    let keys = MemoryKeys::ready();
    let store = TokenStorage::with_keys(gw.store.path().to_owned(), keys.clone()).unwrap();
    let token = TokenInfo::from_response("held".to_owned(), None, None, None, None);
    for name in ["one", "two"] {
        store.save(name, "url", &token).unwrap();
    }
    let backend = gw.state.backends.get(SERVER).unwrap();
    backend.seal_with_for_test(keys.clone());
    keys.lose();

    let reply = gw.start_named(&gw.session(), SERVER).await;
    let body = reply.json();
    assert_eq!(reply.status, StatusCode::OK, "the start is refused");
    assert_eq!(body["other_sign_ins_lost"], 2);
    let page = include_str!("../shell/server-page.js");
    assert!(page.contains("answer?.other_sign_ins_lost"), "not shown");
}

/// While the key cannot be had nothing is started, and the page says what to
/// do. A caller without admin rights is refused before that.
#[tokio::test]
async fn a_start_without_a_key_tells_an_administrator_how_to_set_one() {
    let (gw, _) = gateway(None).await;
    let backend = gw.state.backends.get(SERVER).unwrap();
    let keys = MemoryKeys::ready();
    keys.lock();
    backend.seal_with_for_test(keys);

    let reply = gw.start_named(&gw.session(), SERVER).await;
    let body = reply.json();
    assert_eq!(reply.status, StatusCode::CONFLICT, "not refused");
    assert_eq!(body["error"], "sign_in_key_needed");
    let message = body["message"].as_str().unwrap_or_default();
    for part in [
        "openssl rand -base64 32",
        "secrets.sign_in_key",
        "sign-in folder",
    ] {
        assert!(message.contains(part), "the message lacks {part:?}");
    }
    assert!(message.len() < page_limit(), "cut off on the page");

    let other = gw.start_named(&Who::Standard, SERVER).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    assert!(!other.body.contains("sign_in_key"), "told to anyone");
}

// The port is taken, so the sign-in ends before it has a link. The address
// stands in for a configured secret that a reason might repeat.
#[test]
fn another_reason_is_logged_once_and_answered_in_general_terms() {
    let attempt = async {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = taken.local_addr().unwrap();
        let (gw, _) = gateway(Some(address.port())).await;
        let secret = address.to_string();
        gw.state.backends.mark_for_test(SERVER, &secret);
        (gw.start_named(&gw.session(), SERVER).await, secret)
    };
    let mut answer = None;
    let log = crate::test_log_capture::records(|| {
        let mut one_thread = tokio::runtime::Builder::new_current_thread();
        answer = Some(one_thread.enable_all().build().unwrap().block_on(attempt));
    });
    let (reply, secret) = answer.unwrap();
    let body = reply.json();
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "sign_in_unavailable", "{body}");
    assert_eq!(body["message"], "the sign-in could not be started");

    let reasons: Vec<&str> = log
        .iter()
        .filter(|line| line["level"] == "WARN")
        .filter_map(|line| line["fields"]["reason"].as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "one warning gives the reason");
    assert!(reasons[0].contains("Failed to bind callback server"));
    assert!(!reasons[0].contains(&secret), "the secret is left out");
}
