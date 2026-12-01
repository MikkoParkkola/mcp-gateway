// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::e5_dashboard_session_tests::link::session_handle;
use super::e5_dashboard_session_tests::{Reply, send, with_audit};

/// An admin UI route the E1-f layer records; a grant write there is refused
/// (503 without a control-plane store, 409 with one), so a replay changes nothing.
const GRANTS: &str = "/ui/api/control-plane/grants";
use super::signin_form_tests::{
    ADMIN_SECRET, assert_mint, fixture, fixture_keys, http_origin, post_signin,
};

/// gateway.yaml holding the sign-in fixture's keys, as the running table has them.
fn keys_file() -> String {
    use std::fmt::Write as _;
    let mut text = String::from("auth:\n  enabled: true\n  api_keys:\n");
    for key in fixture_keys() {
        let digest = key.key_sha256.as_deref().expect("a digest");
        let _ = write!(
            text,
            "    - name: {}\n      key_sha256: \"{digest}\"\n      backends: [\"*\"]\n      admin: {}\n",
            key.name, key.admin
        );
    }
    text
}

/// The audit records `dir`'s log holds, oldest first.
fn logged(dir: &tempfile::TempDir) -> Vec<serde_json::Value> {
    // No file yet means no record yet; any other read error is the test's
    // failure, never an empty log that lets a "no flagged record" assert pass.
    let text = match std::fs::read_to_string(dir.path().join("audit.jsonl")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("the audit log cannot be read: {error}"),
    };
    text.split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("a record"))
        .collect()
}

/// W3u (ROTATE.2, the flag-route delta): a sign-in made with the admin key's
/// old secret in the grace writes its record flagged, since the sign-in
/// builds its client on the same token path as any call; one made with the
/// current secret writes none. The session the sign-in opens, replayed on an
/// audited admin route, is judged with the dashboard-session client and its
/// record is never flagged, whichever secret opened it (the unit row in
/// `gateway/auth_caller_agreement_tests.rs` pins that client alone).
#[tokio::test]
async fn w3u_the_sign_in_is_flagged_and_its_session_is_not() {
    let (mut state, _store) = fixture().await;
    let (_log, audit) = with_audit(&mut state);
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("gateway.yaml");
    let old = crate::config::api_key_digest_spec(ADMIN_SECRET.as_bytes());
    let new = crate::config::api_key_digest_spec(b"w3u-admin-rotated-secret-0123456789");
    let rotated = keys_file().replace(
        &format!("key_sha256: \"{old}\""),
        &format!(
            "key_sha256: \"{new}\"\n      previous_key_sha256: \"{old}\"\n      \
             previous_expires_at: \"2099-01-01T00:00:00Z\""
        ),
    );
    assert_ne!(rotated, keys_file(), "premise: the admin entry was rotated");
    crate::gateway::test_helpers::write_owner_only(&path, &rotated).expect("gateway.yaml");
    crate::test_reload::reloader(&state, &path)
        .reload_outcome()
        .await
        .expect("the hand rotation applies");

    let origin = http_origin(&state, "127.0.0.1");
    for (secret, flagged) in [
        (ADMIN_SECRET, true),
        ("w3u-admin-rotated-secret-0123456789", false),
    ] {
        let at_signin = logged(&audit).len();
        let body = format!("key={secret}");
        let minted = send(&state, post_signin(Some(&origin), &body, None, true)).await;
        assert_mint(&minted);
        let signin: Vec<_> = logged(&audit)
            .into_iter()
            .skip(at_signin)
            .filter(|record| record["event"] == "admin_action" && record["surface"] == "ui_signin")
            .collect();
        assert!(
            !signin.is_empty(),
            "premise ({flagged}): the sign-in wrote its record"
        );
        for record in &signin {
            assert_eq!(
                record["who"]["credential_kind"], "api_key",
                "premise: the sign-in is judged by its key: {record}"
            );
            if flagged {
                assert_eq!(
                    record["who"]["previous_secret"], true,
                    "unflagged: {record}"
                );
            } else {
                assert!(
                    record["who"].get("previous_secret").is_none(),
                    "the current secret's sign-in is flagged: {record}"
                );
            }
        }

        // The session that sign-in opened, replayed on an admin route the
        // E1-f layer records: its record names the client the cookie attach
        // gave the request, never flagged, whichever secret opened it.
        let record = replayed_session_record(&state, &audit, &origin, &minted).await;
        assert_eq!(
            record["who"]["credential_kind"], "dashboard_session",
            "the replay is not judged by the dashboard-session client: {record}"
        );
        assert!(
            record["who"].get("previous_secret").is_none(),
            "a session opened with the {} secret is flagged: {record}",
            if flagged { "old" } else { "current" }
        );
    }
}

/// Replays the session `minted` opened on [`GRANTS`] with its cookie and
/// returns the one `admin_action` record the E1-f layer wrote for it. This
/// fixture has no control-plane store, so the grant write is refused before
/// anything is written (503); with a store it would be the always-409
/// refusal, since grants live in config. Either way nothing changes.
async fn replayed_session_record(
    state: &std::sync::Arc<super::AppState>,
    audit: &tempfile::TempDir,
    origin: &str,
    minted: &Reply,
) -> serde_json::Value {
    let at_replay = logged(audit).len();
    let cookie = format!(
        "{}={}",
        crate::gateway::auth::SESSION_COOKIE,
        session_handle(minted)
    );
    let grant = serde_json::json!({
        "grant": {"grant_id": "w3u", "subject_id": "w3u", "server_id": "w3u", "status": "approved"},
        "reason": "w3u",
        "rollback": {"summary": "revoke w3u", "step": "revoke"},
    });
    let replay = axum::http::Request::builder()
        .method("POST")
        .uri(GRANTS)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            52_344,
        ))))
        .header(axum::http::header::ORIGIN, origin)
        .header(axum::http::header::COOKIE, cookie)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(grant.to_string()))
        .expect("the replay builds");
    let replayed = send(state, replay).await;
    assert_eq!(
        replayed.status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "premise: the replay is refused and changes nothing: {}",
        replayed.body
    );
    assert_eq!(
        replayed.json()["reason_code"],
        "CONTROL_STORE_UNAVAILABLE",
        "premise: refused for want of a store: {}",
        replayed.body
    );
    let mut session: Vec<_> = logged(audit)
        .into_iter()
        .skip(at_replay)
        .filter(|record| record["event"] == "admin_action" && record["route"] == GRANTS)
        .collect();
    assert_eq!(
        session.len(),
        1,
        "premise: the replay wrote one record: {session:?}"
    );
    let record = session.remove(0);
    assert_eq!(
        record["http_status"], 503,
        "premise: the record is the refused replay's: {record}"
    );
    record
}
