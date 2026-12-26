// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D4 (MIK-7570.METRICS.2): authentication failures and authorization
//! denials are counted by kind and route, with constant labels only.
//! A child of `direct_audit_tests`, whose fixture drives the real router.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use super::*;

use crate::security::metrics_scrape::{samples, scrape, series, sum_where};

const AUTH: &str = "mcp_auth_failures_total";
const DENY: &str = "mcp_authz_denials_total";

fn expiring_key(expires_at: Option<chrono::DateTime<chrono::Utc>>, rate_limit: u32) -> AuthConfig {
    let mut auth = key_for_alpha(None);
    auth.api_keys[0].expires_at = expires_at;
    auth.api_keys[0].rate_limit = rate_limit;
    auth
}

async fn raw(fx: &Fixture, method: &str, uri: &str, bearer: Option<&str>) -> StatusCode {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(bearer) = bearer {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    let request = builder
        .body(axum::body::Body::from(tools_call("t")))
        .unwrap();
    fx.router.clone().oneshot(request).await.unwrap().status()
}

/// D4-T1. No credential, then a wrong one, each counted once by kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_and_invalid_credential_are_counted_by_kind() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    let ((none, wrong), text) = scrape(async {
        (
            raw(&fx, "POST", "/mcp/alpha", None).await,
            raw(&fx, "POST", "/mcp/alpha", Some("wrong")).await,
        )
    });
    assert_eq!(
        (none, wrong),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        series(&text, AUTH, r#"kind="missing_credential""#),
        1,
        "{text}"
    );
    assert_eq!(
        series(&text, AUTH, r#"kind="invalid_credential""#),
        1,
        "{text}"
    );
}

/// An expired key is its own kind, and not also an invalid credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_api_key_is_counted_once_as_expired() {
    let past = chrono::Utc::now() - crate::duration_bound::delta!(seconds, 5);
    let fx = fixture(Setup {
        auth: Some(expiring_key(Some(past), 0)),
        ..Setup::default()
    })
    .await;
    let (status, text) = scrape(raw(&fx, "POST", "/mcp/alpha", Some("k")));
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        series(&text, AUTH, r#"kind="expired_api_key""#),
        1,
        "{text}"
    );
    assert_eq!(
        series(&text, AUTH, r#"kind="invalid_credential""#),
        0,
        "{text}"
    );
}

/// D4-T3 (positive control). A rate-limited key authenticated; it is not an
/// auth failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limit_is_not_an_auth_failure() {
    let fx = fixture(Setup {
        auth: Some(expiring_key(None, 1)),
        ..Setup::default()
    })
    .await;
    let (statuses, text) = scrape(async {
        let mut out = Vec::new();
        for _ in 0..3 {
            out.push(raw(&fx, "POST", "/mcp/alpha", Some("k")).await);
        }
        out
    });
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
    assert_eq!(sum_where(&text, AUTH, ""), 0, "{text}");
}

/// A credential that was not checked, because its address has too many
/// failures, is not also an invalid one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_429_counts_only_too_many_failures() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    for n in 0..10 {
        let guess = format!("wrong-{n}");
        let status = raw(&fx, "POST", "/mcp/alpha", Some(&guess)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, text) = scrape(raw(&fx, "POST", "/mcp/alpha", Some("wrong")));
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let limited = series(&text, AUTH, r#"kind="too_many_failures""#);
    assert_eq!(limited, 1, "{text}");
    assert_eq!(sum_where(&text, AUTH, ""), 1, "{text}");
}

/// A refused dashboard bootstrap link is an auth failure of its own kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_bootstrap_is_counted() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    // No connect info: not a local peer, so the link is refused (401).
    let (status, text) = scrape(raw(&fx, "GET", "/dashboard?bootstrap=nope", None));
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        series(&text, AUTH, r#"kind="bootstrap_refused""#),
        1,
        "{text}"
    );
}

/// D4-T2. Token-exchange refusals are counted where they are emitted, and an
/// issued token is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_exchange_refusals_are_counted() {
    use crate::key_server::audit::{AuditEvent, emit};
    let ((), text) = scrape(async {
        emit(&AuditEvent::denied("policy miss", None));
        emit(&AuditEvent::invalid("bad jwt", None));
        emit(&AuditEvent::revoked("jti-1", None));
    });
    assert_eq!(
        sum_where(&text, AUTH, ""),
        2,
        "only the refusals count: {text}"
    );
    assert_eq!(
        series(&text, AUTH, r#"kind="token_exchange_denied""#),
        1,
        "{text}"
    );
    assert_eq!(
        series(&text, AUTH, r#"kind="token_exchange_invalid""#),
        1,
        "{text}"
    );
}

/// D4-T5. A direct-route scope refusal is one `direct` denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_scope_denial_counted() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    let ((status, _), text) = scrape(post(&fx, "beta", &tools_call("t"), &Caller::Key));
    // The wire answers the backend miss (MIK-8387 S4); the count keeps the scope.
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        series(&text, DENY, r#"reason="backend_scope",route="direct""#),
        1,
        "{text}"
    );
    assert_eq!(
        sum_where(&text, DENY, ""),
        1,
        "one denial, one count: {text}"
    );
}

fn deny_all_caller() -> MetaMcpCallerContext<'static> {
    MetaMcpCallerContext {
        authorizer: &crate::gateway::authz::DenyAll,
        is_modern: false,
        era: crate::protocol::meta::Era::Legacy,
        ..anonymous_caller()
    }
}

async fn meta_invoke(meta: &MetaMcp) {
    let _ = meta
        .handle_tools_call(
            RequestId::Number(1),
            "gateway_invoke",
            json!({"server": "alpha", "tool": "t", "arguments": {}}),
            None,
            deny_all_caller(),
        )
        .await;
}

/// D4-T4 shape: a meta-route refusal is counted exactly once, beside its
/// `denied` record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn meta_denial_counted_once() {
    let fx = fixture(Setup::default()).await;
    let ((), text) = scrape(meta_invoke(&fx.state.meta_mcp));
    assert_eq!(only_invocation(&fx)["outcome"], "denied");
    assert_eq!(
        series(&text, DENY, r#"reason="backend_scope",route="meta""#),
        1,
        "{text}"
    );
    assert_eq!(sum_where(&text, DENY, ""), 1, "{text}");
}

/// D4-T6. With auth off and no audit log, a refusal is still counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denial_counted_with_auth_off_and_no_log() {
    let fx = fixture(Setup::default()).await;
    let meta = MetaMcp::new(Arc::clone(&fx.state.backends));
    let ((), text) = scrape(meta_invoke(&meta));
    assert_eq!(sum_where(&text, DENY, r#"route="meta""#), 1, "{text}");
}

/// The admin meta-tool gate counts a refusal, with or without a log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_gate_refusal_counted_without_a_log() {
    let (verdict, text) = scrape(super::super::authorization::require_admin_tool_access(
        None,
        None,
        None,
        "gateway_kill_server",
        &crate::gateway::record_principal::test_record_key(),
    ));
    assert!(verdict.is_err());
    assert_eq!(
        series(&text, DENY, r#"reason="admin_required",route="admin""#),
        1,
        "{text}"
    );
}

/// An admin UI mutation by a non-admin is a `ui` denial; a control-plane
/// refusal is its own route, never also `ui`.
#[cfg(feature = "webui")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_ui_and_control_plane_denials_counted_by_route() {
    let fx = fixture(Setup::default()).await;
    let ((reload, grants), text) = scrape(async {
        (
            raw(&fx, "POST", "/ui/api/reload", None).await,
            raw(&fx, "POST", "/ui/api/control-plane/grants", None).await,
        )
    });
    assert!(
        matches!(reload, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{reload}"
    );
    assert!(
        matches!(grants, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{grants}"
    );
    assert_eq!(
        series(&text, DENY, r#"reason="admin_required",route="ui""#),
        1,
        "{text}"
    );
    assert_eq!(
        series(&text, DENY, r#"reason="rbac",route="control_plane""#),
        1,
        "{text}"
    );
    assert_eq!(sum_where(&text, DENY, ""), 2, "each refusal once: {text}");
}

/// D4-T7. Labels are constants: no key name, backend, tool or path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metric_labels_carry_no_caller_data() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    let ((), text) = scrape(async {
        let _ = post(&fx, "beta", &tools_call("t"), &Caller::Key).await;
        let _ = raw(&fx, "POST", "/mcp/alpha", Some("wrong-SECRET")).await;
    });
    assert!(
        sum_where(&text, DENY, "") > 0 && sum_where(&text, AUTH, "") > 0,
        "nothing counted: {text}"
    );
    for line in samples(&text, DENY).chain(samples(&text, AUTH)) {
        for leak in ["alpha-client", "beta", "SECRET", "/mcp", "\"t\""] {
            assert!(!line.contains(leak), "{leak} in {line}");
        }
    }
}

/// A scope refusal on `POST /mcp`: MIK-8361 answers it as a missing step,
/// and it is still one `meta` denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_meta_scope_refusal_counted_once() {
    let fx = fixture(Setup {
        auth: Some(key_for_alpha(None)),
        ..Setup::default()
    })
    .await;
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "gateway_execute",
                   "arguments": {"tool": "beta:t", "arguments": {}}}});
    let (status, text) = scrape(async {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("content-type", "application/json")
            .header("authorization", "Bearer k")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        fx.router.clone().oneshot(request).await.unwrap().status()
    });
    // MIK-8361: the withheld step answers as a missing step (200); its
    // denial is still counted once, on the meta route.
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(sum_where(&text, DENY, r#"route="meta""#), 1, "{text}");
    assert_eq!(sum_where(&text, DENY, ""), 1, "{text}");
}

/// A whole answer: status, `WWW-Authenticate`, and the body's bytes.
type Answered = (StatusCode, Option<String>, Vec<u8>);

/// `method uri` carrying `authorization` as its whole `Authorization` value.
async fn answered(
    fx: &Fixture,
    method: &str,
    uri: &str,
    authorization: axum::http::HeaderValue,
) -> Answered {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", authorization)
        .body(axum::body::Body::from(tools_call("t")))
        .unwrap();
    let response = fx.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let challenge = response
        .headers()
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, challenge, body.to_vec())
}

fn header(value: &'static str) -> axum::http::HeaderValue {
    axum::http::HeaderValue::from_static(value)
}

/// The refusal `bearer_unauthorized_response("Invalid token")` builds, the
/// protected path's answer to a credential that does not validate.
fn assert_invalid_token((status, challenge, body): &Answered) {
    let text = String::from_utf8_lossy(body);
    assert_eq!(*status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(challenge.as_deref(), Some("Bearer"), "{text}");
    let body: Value = serde_json::from_slice(body).expect("a JSON-RPC body");
    assert_eq!(body["error"]["code"], -32000, "{text}");
    assert_eq!(body["error"]["message"], "Invalid token", "{text}");
}

/// The counts of the three kinds a public-path refusal can land in.
fn kinds(text: &str) -> [u64; 3] {
    [
        r#"kind="expired_api_key""#,
        r#"kind="invalid_credential""#,
        r#"kind="bootstrap_refused""#,
    ]
    .map(|kind| series(text, AUTH, kind))
}

const EXPIRED: [u64; 3] = [1, 0, 0];
const INVALID: [u64; 3] = [0, 1, 0];

fn with_public(mut auth: AuthConfig, path: &str) -> AuthConfig {
    auth.public_paths = vec![path.to_string()];
    auth
}

/// Five seconds ago: an expiry already past.
fn moments_ago() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() - crate::duration_bound::delta!(seconds, 5)
}

/// `alpha-client` rotated from secret "k" to "k2", then expired five seconds
/// ago; "k" is the previous secret, accepted until `grace_end`.
fn rotated_then_expired(grace_end: chrono::DateTime<chrono::Utc>) -> AuthConfig {
    let mut auth = key_for_alpha(None);
    let key = &mut auth.api_keys[0];
    key.key_sha256 = Some(crate::config::api_key_digest_spec(b"k2"));
    key.previous_key_sha256 = Some(crate::config::api_key_digest_spec(b"k"));
    key.previous_expires_at = Some(grace_end);
    key.expires_at = Some(moments_ago());
    auth
}

/// R1: on public `/mcp`, an expired configured key, and the previous secret of
/// a key that rotated and then expired, get the protected path's refusal and
/// are counted once as expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1_public_mcp_refuses_an_expired_key_and_its_previous_secret() {
    let in_an_hour = chrono::Utc::now() + crate::duration_bound::delta!(hours, 1);
    for auth in [
        expiring_key(Some(moments_ago()), 0),
        rotated_then_expired(in_an_hour),
    ] {
        let fx = fixture(Setup {
            auth: Some(with_public(auth, "/mcp")),
            ..Setup::default()
        })
        .await;
        let (answer, text) = scrape(answered(&fx, "POST", "/mcp", header("Bearer k")));
        assert_invalid_token(&answer);
        assert_eq!(kinds(&text), EXPIRED, "{text}");
    }
}

/// R16: on a protected path the previous secret of a key that rotated and
/// then expired is still refused, and is counted as the expired key's, inside
/// its grace and after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r16_a_protected_path_counts_an_expired_keys_previous_secret_as_expired() {
    let hour = crate::duration_bound::delta!(hours, 1);
    for grace_end in [chrono::Utc::now() + hour, chrono::Utc::now() - hour] {
        let fx = fixture(Setup {
            auth: Some(rotated_then_expired(grace_end)),
            ..Setup::default()
        })
        .await;
        let (answer, text) = scrape(answered(&fx, "POST", "/mcp/alpha", header("Bearer k")));
        assert_invalid_token(&answer);
        assert_eq!(kinds(&text), EXPIRED, "grace ending {grace_end}: {text}");
    }
}

/// R7: on public `/mcp` any `Authorization` header that does not authenticate
/// is refused, whatever its scheme, with the body `Bearer not-a-token` gets
/// there, and is counted as an invalid credential. A header that is not
/// UTF-8 is a header, never an absent one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r7_public_mcp_answers_every_scheme_as_an_invalid_token() {
    let fx = fixture(Setup {
        auth: Some(with_public(key_for_alpha(None), "/mcp")),
        ..Setup::default()
    })
    .await;
    let (twin, text) = scrape(answered(&fx, "POST", "/mcp", header("Bearer not-a-token")));
    assert_invalid_token(&twin);
    assert_eq!(kinds(&text), INVALID, "{text}");
    for presented in [
        header("Basic dXNlcjpwYXNz"),
        header("Digest x"),
        header("Bearer"),
        axum::http::HeaderValue::from_bytes(b"Bearer \xff").expect("a header value"),
    ] {
        let (answer, text) = scrape(answered(&fx, "POST", "/mcp", presented.clone()));
        assert_eq!(
            answer, twin,
            "{presented:?} is answered as `Bearer not-a-token`"
        );
        assert_eq!(kinds(&text), INVALID, "{presented:?}: {text}");
    }
}

/// R9: on a public `/dashboard`, a request that carries the live link and a
/// bad bearer is refused by the bearer, not by the link code: the link code's
/// own answer and count are absent, and the link is still unspent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_a_refused_public_dashboard_request_leaves_the_link_unspent() {
    let fx = fixture(Setup {
        auth: Some(with_public(key_for_alpha(None), "/dashboard")),
        ..Setup::default()
    })
    .await;
    let link = fx
        .state
        .dashboard_bootstrap
        .peek()
        .expect("premise: a live link");
    let uri = format!("/dashboard?bootstrap={link}");
    let (answer, text) = scrape(answered(&fx, "GET", &uri, header("Bearer not-a-token")));
    assert_invalid_token(&answer);
    assert_eq!(kinds(&text), INVALID, "{text}");
    assert_eq!(
        fx.state.dashboard_bootstrap.peek(),
        Some(link),
        "the link is unspent"
    );
}

/// R2 (`/mcp`): the key is served on public `/mcp`, then a reload removes
/// it: the same bearer is refused and counted as an invalid credential, never
/// served as the public caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_a_removed_key_is_refused_on_public_mcp() {
    let fx = fixture(Setup {
        auth: Some(with_public(key_for_alpha(None), "/mcp")),
        ..Setup::default()
    })
    .await;
    let (served, text) = scrape(answered(&fx, "POST", "/mcp", header("Bearer k")));
    assert_eq!(served.0, StatusCode::OK, "premise: the key is served");
    assert_eq!(sum_where(&text, AUTH, ""), 0, "premise: {text}");
    // The fixture seeds its keys into the startup key table, so the reload
    // states the whole new list: the same client, its secret "k" gone.
    let mut replaced = key_for_alpha(None);
    replaced.api_keys[0].key_sha256 = Some(crate::config::api_key_digest_spec(b"k-new"));
    fx.state
        .live_config
        .edit(|config| config.auth.api_keys = replaced.api_keys);
    let (answer, text) = scrape(answered(&fx, "POST", "/mcp", header("Bearer k")));
    assert_invalid_token(&answer);
    assert_eq!(kinds(&text), INVALID, "{text}");
}

/// R6: a valid key whose own rate limit is used up is refused on a public
/// path, as on a protected one: the public branch runs the same per-client
/// preflight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r6_a_rate_limited_key_is_refused_on_a_public_path() {
    let fx = fixture(Setup {
        auth: Some(with_public(expiring_key(None, 1), "/mcp")),
        ..Setup::default()
    })
    .await;
    for (attempt, expected) in [
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::TOO_MANY_REQUESTS,
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, body) = answered(&fx, "POST", "/mcp", header("Bearer k")).await;
        assert_eq!(
            status,
            expected,
            "attempt {attempt}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}
