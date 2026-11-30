// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::e5_dashboard_session_tests::link::session_handle;
use super::e5_dashboard_session_tests::{get, request, send, with_audit};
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
    let text = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    text.split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("a record"))
        .collect()
}

/// W3u (ROTATE.2, the flag-route delta): a sign-in made with the admin key's
/// old secret in the grace writes its record flagged, since the sign-in
/// builds its client on the same token path as any call. The session it
/// opens is the dashboard-session kind, so the record that session's logout
/// writes carries no flag: a key match is flagged, a session it opened is not.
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

    let at_signin = logged(&audit).len();
    let origin = http_origin(&state, "127.0.0.1");
    let body = format!("key={ADMIN_SECRET}");
    let minted = send(&state, post_signin(Some(&origin), &body, None, true)).await;
    assert_mint(&minted);
    let signin: Vec<_> = logged(&audit).into_iter().skip(at_signin).collect();
    assert!(!signin.is_empty(), "premise: the sign-in wrote a record");
    for record in &signin {
        assert_eq!(
            record["who"]["previous_secret"], true,
            "unflagged: {record}"
        );
    }

    let at_logout = logged(&audit).len();
    let session = session_handle(&minted);
    let route = crate::gateway::routes::DASHBOARD_LOGOUT;
    let _ = send(&state, request("POST", route, Some(&session), None, false)).await;
    let logout: Vec<_> = logged(&audit).into_iter().skip(at_logout).collect();
    assert!(!logout.is_empty(), "premise: the logout wrote a record");
    for record in &logout {
        assert!(
            record["who"].get("previous_secret").is_none(),
            "the session's record is flagged: {record}"
        );
    }
}
