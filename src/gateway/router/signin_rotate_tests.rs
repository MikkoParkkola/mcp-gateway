// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::e5_dashboard_session_tests::{send, with_audit};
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
/// current secret writes none. The session the sign-in opens is judged with
/// the dashboard-session client, which takes nothing from the opening key: its
/// half is pinned in `gateway/auth_caller_agreement_tests.rs`.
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
    }
}
