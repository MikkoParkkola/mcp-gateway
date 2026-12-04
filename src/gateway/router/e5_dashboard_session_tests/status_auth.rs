// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8786.AUTH.1 / AUTH.5: `/ui/api/status` states the auth facts the page
//! decides from (`auth: {enabled, signed_in, admin}`), in both views, for
//! every caller kind. Through `create_router`, so the real `auth_middleware`
//! chooses the caller.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    ADMIN_KEY, STANDARD_KEY, STATUS, fixture, fixture_with, get, is_admin_view, issue, reload,
    request, send,
};
use crate::config::AuthConfig;

/// The status answer's `auth` member.
fn auth_facts(reply: &super::Reply) -> Value {
    reply.json().get("auth").cloned().unwrap_or(Value::Null)
}

/// The redacted view: counts, no server inventory (AUTH.5).
fn assert_redacted(row: &str, reply: &super::Reply) {
    assert!(
        reply.json().get("servers").is_none(),
        "{row}: a non-admin caller got the server inventory: {}",
        reply.body
    );
}

/// S1 (D2): auth on, signed in through the dashboard link. The session cookie
/// alone makes the caller an admin, so the page must be told it is signed in,
/// never that authentication is off.
#[tokio::test]
async fn s1_a_dashboard_session_is_stated_as_a_signed_in_admin() {
    let (state, _dir) = fixture().await;
    let handle = issue(&state);
    let reply = send(&state, get(STATUS, Some(&handle))).await;
    assert!(
        is_admin_view(&reply),
        "S1: the session sees the full view: {}",
        reply.body
    );
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": true, "signed_in": true, "admin": true}),
        "S1: {}",
        reply.body
    );
}

/// S2 (D3): auth on with a public path covering the status route. The anonymous
/// caller gets the redacted view, stated as signed out on a secured gateway.
#[tokio::test]
async fn s2_an_anonymous_caller_on_a_public_status_path_is_stated_as_signed_out() {
    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    let reply = send(&state, get(STATUS, None)).await;
    assert_eq!(reply.status, StatusCode::OK, "S2: {}", reply.body);
    assert_redacted("S2", &reply);
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": true, "signed_in": false, "admin": false}),
        "S2: {}",
        reply.body
    );
}

/// S3 (D1): auth off. The anonymous caller is not an admin by design, and the
/// page must be told authentication is off.
#[tokio::test]
async fn s3_auth_off_is_stated_as_off() {
    let (state, _dir) =
        super::test_router_app_state_with_auth_and_key_server(&AuthConfig::default(), None).await;
    let reply = send(&state, get(STATUS, None)).await;
    assert_eq!(reply.status, StatusCode::OK, "S3: {}", reply.body);
    assert_redacted("S3", &reply);
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": false, "signed_in": false, "admin": false}),
        "S3: {}",
        reply.body
    );
}

/// S4: auth on, an admin API key.
#[tokio::test]
async fn s4_an_admin_key_is_stated_as_a_signed_in_admin() {
    let (state, _dir) = fixture().await;
    let reply = send(&state, request("GET", STATUS, None, Some(ADMIN_KEY), false)).await;
    assert!(is_admin_view(&reply), "S4: {}", reply.body);
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": true, "signed_in": true, "admin": true}),
        "S4: {}",
        reply.body
    );
}

/// S5: auth on, a key without the admin role: signed in, not an admin, and
/// still the redacted view.
#[tokio::test]
async fn s5_a_standard_key_is_stated_as_signed_in_without_admin() {
    let (state, _dir) = fixture().await;
    let reply = send(
        &state,
        request("GET", STATUS, None, Some(STANDARD_KEY), false),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "S5: {}", reply.body);
    assert_redacted("S5", &reply);
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": true, "signed_in": true, "admin": false}),
        "S5: {}",
        reply.body
    );
}

/// S6 (control): auth on with the default public paths, anonymous: refused
/// before the route, unchanged by MIK-8786.
#[tokio::test]
async fn s6_an_anonymous_caller_is_refused_when_status_is_not_public() {
    let (state, _dir) = fixture().await;
    let reply = send(&state, get(STATUS, None)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "S6: {}", reply.body);
}

/// S7 (MIK-8821.FOLLOW.2): auth on with a public path covering the status
/// route, and a valid key without the admin role presented. A public path
/// skips the credential requirement, not the credential, so the caller is
/// stated as signed in, not as the anonymous public identity.
#[tokio::test]
async fn s7_a_standard_key_on_a_public_status_path_is_stated_as_signed_in() {
    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    let reply = send(
        &state,
        request("GET", STATUS, None, Some(STANDARD_KEY), false),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "S7: {}", reply.body);
    assert_redacted("S7", &reply);
    assert_eq!(
        auth_facts(&reply),
        json!({"enabled": true, "signed_in": true, "admin": false}),
        "S7: {}",
        reply.body
    );
}

/// `GET` of the status route carrying `authorization` as its whole value.
fn presenting(authorization: axum::http::HeaderValue) -> axum::http::Request<axum::body::Body> {
    let mut request = get(STATUS, None);
    request
        .headers_mut()
        .insert(axum::http::header::AUTHORIZATION, authorization);
    request
}

fn bearer(token: &str) -> axum::http::HeaderValue {
    axum::http::HeaderValue::from_str(&format!("Bearer {token}")).expect("a header value")
}

/// The protected path's answer to a credential that does not validate
/// (`invalid_token`, built by `bearer_unauthorized_response`).
fn assert_invalid_token(row: &str, reply: &super::Reply) {
    assert_eq!(
        reply.status,
        StatusCode::UNAUTHORIZED,
        "{row}: {}",
        reply.body
    );
    assert_eq!(
        reply
            .header(axum::http::header::WWW_AUTHENTICATE)
            .as_deref(),
        Some("Bearer"),
        "{row}: {}",
        reply.body
    );
    assert_eq!(
        reply.json()["error"]["code"],
        -32000,
        "{row}: {}",
        reply.body
    );
    assert_eq!(
        reply.json()["error"]["message"],
        "Invalid token",
        "{row}: {}",
        reply.body
    );
}

/// Reload with exactly `keys`: the fixture seeds its keys into the startup
/// key table, so a reload states the whole list for it to be rebuilt.
fn reload_keys(state: &crate::gateway::router::AppState, keys: Vec<crate::config::ApiKeyConfig>) {
    reload(state, |config| config.auth.api_keys = keys);
}

/// The fixture's standard key, changed by `edit`, beside its admin key.
fn standard_key_as(
    edit: impl FnOnce(&mut crate::config::ApiKeyConfig),
) -> Vec<crate::config::ApiKeyConfig> {
    let mut standard = super::api_key(STANDARD_KEY, false);
    edit(&mut standard);
    vec![super::api_key(ADMIN_KEY, true), standard]
}

/// R1 (status path): the standard key, then expired by a reload, and the
/// previous secret of a key that rotated and then expired, are refused on a
/// public status path.
#[tokio::test]
async fn r1_an_expired_key_and_its_previous_secret_are_refused_on_a_public_status_path() {
    let past = crate::clock::utc_now().expect("the test host clock reads")
        - crate::duration_bound::delta!(seconds, 5);
    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    reload_keys(&state, standard_key_as(|key| key.expires_at = Some(past)));
    let reply = send(&state, presenting(bearer(STANDARD_KEY))).await;
    assert_invalid_token("R1 expired key", &reply);

    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    let grace_end = crate::clock::utc_now().expect("the test host clock reads")
        + crate::duration_bound::delta!(hours, 1);
    let rotated = |expires_at| {
        standard_key_as(|key| {
            key.previous_key_sha256 = key.key_sha256.take();
            key.key_sha256 = Some(crate::config::api_key_digest_spec(b"e5-rotated-key"));
            key.previous_expires_at = Some(grace_end);
            key.expires_at = Some(expires_at);
        })
    };
    // Premise: while the key and its grace are both live, the old secret signs
    // in, so the 401 below comes from the expiry and not from a secret the
    // gateway never knew.
    reload_keys(&state, rotated(grace_end));
    let reply = send(&state, presenting(bearer(STANDARD_KEY))).await;
    assert_eq!(reply.status, StatusCode::OK, "R1 premise: {}", reply.body);
    assert_eq!(
        auth_facts(&reply)["signed_in"],
        true,
        "R1 premise: {}",
        reply.body
    );
    reload_keys(&state, rotated(past));
    let reply = send(&state, presenting(bearer(STANDARD_KEY))).await;
    assert_invalid_token("R1 previous secret", &reply);
}

/// R2 (status path): a key that is served, then removed by a reload: the same
/// bearer is refused afterwards, never served as the public caller.
#[tokio::test]
async fn r2_a_removed_key_is_refused_on_a_public_status_path() {
    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    // One router across the reload, as a running gateway keeps one: what it
    // captured when built must not keep the removed key alive.
    let router = super::super::create_router(std::sync::Arc::clone(&state));
    let reply = super::send_to(router.clone(), presenting(bearer(STANDARD_KEY))).await;
    assert_eq!(
        auth_facts(&reply)["signed_in"],
        true,
        "R2 premise: the key is served: {}",
        reply.body
    );
    reload_keys(&state, vec![super::api_key(ADMIN_KEY, true)]);
    let reply = super::send_to(router, presenting(bearer(STANDARD_KEY))).await;
    assert_invalid_token("R2 removed key", &reply);
}

/// R3 and R7 (status path, no key server): a malformed bearer and every
/// other scheme are refused, each with the body `Bearer not-a-token` gets
/// here. A header that is not UTF-8 is a header, never an absent one.
#[tokio::test]
async fn r3_r7_any_unvalidated_authorization_is_refused_on_a_public_status_path() {
    let (state, _dir) = fixture_with(&["/health", STATUS]).await;
    let twin = send(&state, presenting(bearer("not-a-token"))).await;
    assert_invalid_token("R3 garbage", &twin);
    for (row, presented) in [
        ("R3 empty bearer", bearer("")),
        ("R3 three dotted parts", bearer("x.y.z")),
        (
            "R7 Basic",
            axum::http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        ),
        (
            "R7 Digest",
            axum::http::HeaderValue::from_static("Digest x"),
        ),
        (
            "R7 Bearer, no space",
            axum::http::HeaderValue::from_static("Bearer"),
        ),
        (
            "R7 not UTF-8",
            axum::http::HeaderValue::from_bytes(b"Bearer \xff").expect("a header value"),
        ),
    ] {
        let reply = send(&state, presenting(presented)).await;
        assert_invalid_token(row, &reply);
        assert_eq!(
            reply.body, twin.body,
            "{row}: the body differs from the twin's"
        );
    }
}
