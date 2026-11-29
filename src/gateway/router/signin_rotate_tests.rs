// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};

use super::e5_dashboard_session_tests::link::session_handle;
use super::e5_dashboard_session_tests::{get, send, with_audit};
use super::signin_form_tests::{
    ADMIN_NAME, ADMIN_SECRET, assert_mint, fixture, fixture_keys, http_origin, post_signin,
};

// R10, the dashboard-session leg: a session signed in with a key's old value
// lives or ends by the rotation's reason, the rotation made through the
// key-rotate route on the sign-in rows' own gateway.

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

#[tokio::test]
async fn r10_a_session_opened_with_the_old_value_follows_the_reason() {
    for (reason, after) in [
        ("leaked", StatusCode::UNAUTHORIZED),
        ("routine", StatusCode::OK),
    ] {
        let (mut state, _store) = fixture().await;
        let (_log, _audit) = with_audit(&mut state);
        let dir = crate::test_dir_keep::kept_tempdir();
        let path = dir.path().join("gateway.yaml");
        let text = keys_file();
        crate::gateway::test_helpers::write_owner_only(&path, &text).expect("gateway.yaml");
        Arc::get_mut(&mut state)
            .expect("the state is unique")
            .config_path = Some(path.clone());
        let context = crate::test_reload::reloader(&state, &path);
        state.meta_mcp.set_reload_context(Arc::new(context));

        let origin = http_origin(&state, "127.0.0.1");
        let body = format!("key={ADMIN_SECRET}");
        let minted = send(&state, post_signin(Some(&origin), &body, None, true)).await;
        assert_mint(&minted);
        let session = session_handle(&minted);
        let before = send(&state, get("/ui/api/status", Some(&session))).await;
        assert_eq!(
            before.status,
            StatusCode::OK,
            "{reason}: control: {}",
            before.body
        );

        let revision = crate::config_reload::FileRevision::of(text.as_bytes());
        let rotate = Request::builder()
            .method("POST")
            .uri(format!("/ui/api/keys/{ADMIN_NAME}/rotate"))
            .header("authorization", format!("Bearer {ADMIN_SECRET}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"reason": reason, "revision": revision.as_str()}).to_string(),
            ))
            .expect("a request");
        let rotated = send(&state, rotate).await;
        assert_eq!(
            rotated.status,
            StatusCode::OK,
            "{reason}: the rotation: {}",
            rotated.body
        );

        let next = send(&state, get("/ui/api/status", Some(&session))).await;
        assert_eq!(
            next.status, after,
            "{reason}: the session after: {}",
            next.body
        );
    }
}
