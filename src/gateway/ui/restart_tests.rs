// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! PR1: restart refuses honestly through the real router, guard and audit layer.

use crate::security::{TransparencyLogConfig, TransparencyLogger};
use crate::{
    config::AuthConfig,
    gateway::router::{create_router, tests::audience_state},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const URI: &str = "/ui/api/gateway/restart";
const ADMIN: &str = "restart-admin";
const CONFIRM: &str = "confirm-8867-must-never-escape";
#[cfg(not(windows))]
const REASON: &str = "restart_not_available";
#[cfg(windows)]
const REASON: &str = "windows_manual_restart";

struct Fixture {
    router: Router,
    audit: Arc<tempfile::TempDir>,
    _store: crate::gateway::router::tests::FixtureDir,
    who: Value,
}
async fn fixture() -> Fixture {
    let keys: Vec<_> = [
        (ADMIN, true, "*"),
        ("user", false, "*"),
        ("scoped", true, "alpha"),
    ]
    .into_iter()
    .map(|(name, admin, backend)| {
        json!({
            "key_sha256": crate::config::api_key_digest_spec(name.as_bytes()),
            "name": name, "admin": admin, "backends": [backend]
        })
    })
    .collect();
    let auth: AuthConfig =
        serde_json::from_value(json!({"enabled": true, "api_keys": keys})).unwrap();
    let audit = crate::test_dir_keep::kept_tempdir();
    let file = audit.path().join("audit.jsonl");
    let path = file.display().to_string();
    let config = TransparencyLogConfig {
        enabled: true,
        path,
        ..Default::default()
    };
    let log = Arc::new(TransparencyLogger::open(Arc::new(config)).expect("audit log"));
    log.keep_test_dir(Arc::clone(&audit));
    let (mut state, store) = audience_state(&auth, (None, None), |meta| meta).await;
    Arc::get_mut(&mut state)
        .expect("unique state")
        .transparency_log = Some(log);
    let generation = state.live_config.generation();
    let client = generation.auth().validate_token(ADMIN).unwrap();
    let who = serde_json::to_value(crate::security::audit::AuditWho::from_request(
        Some(&client),
        None,
        generation.auth().record_key(),
    ))
    .expect("who");
    Fixture {
        router: create_router(state),
        audit,
        _store: store,
        who,
    }
}
fn request(method: &str, uri: &str, key: Option<&str>, body: Option<&str>) -> Request<Body> {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(key) = key {
        req = req.header("authorization", format!("Bearer {key}"));
    }
    if body.is_some() {
        req = req.header("content-type", "application/json");
    }
    req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
        .expect("request")
}
async fn send(fx: &Fixture, req: Request<Body>, want: u16) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let response = fx.router.clone().oneshot(req).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        assert_eq!(status.as_u16(), want, "{}", String::from_utf8_lossy(&bytes));
        let body: Value = serde_json::from_slice(&bytes).expect("handler JSON");
        assert!(!body.to_string().contains(CONFIRM));
        body
    })
    .await
    .expect("router responds within 10 seconds")
}
fn valid() -> String {
    json!({"confirm": CONFIRM}).to_string()
}
fn audit(fx: &Fixture) -> String {
    std::fs::read_to_string(fx.audit.path().join("audit.jsonl")).expect("read audit")
}
fn refusal(body: &Value, available: bool) {
    assert_eq!(body["reason"], REASON);
    let recovery = body["recovery"].as_str().expect("recovery sentence");
    #[cfg(not(windows))]
    {
        for phrase in [
            "service manager",
            "example",
            "systemctl",
            "brew services",
            "docker restart",
            "start command",
            // A gateway started by hand is told to stop it before starting again.
            "stop",
        ] {
            assert!(recovery.contains(phrase), "{body}");
        }
        let sentences = recovery
            .split(['.', '!', '?'])
            .filter(|s| !s.trim().is_empty());
        assert_eq!(sentences.count(), 1, "one recovery sentence: {body}");
    }
    #[cfg(windows)]
    for phrase in ["service", "process", "manager"] {
        assert!(recovery.contains(phrase), "{body}");
    }
    let expected = if available {
        json!({"available": false, "reason": REASON, "recovery": recovery})
    } else {
        json!({"reason": REASON, "recovery": recovery})
    };
    // The admin's recent-write sample is S4's; here only the refusal itself.
    let mut shown = body.clone();
    if let Some(members) = shown.as_object_mut() {
        members.remove("recent_writes");
    }
    assert_eq!(shown, expected, "no token, success flag or extra promise");
    for promise in
        "success|succeeded|restarting|restarted|will restart|restart scheduled".split('|')
    {
        assert!(!body.to_string().to_lowercase().contains(promise), "{body}");
    }
}
#[tokio::test]
async fn admin_get_is_unavailable_without_a_token_in_gateway_actions() {
    use super::access_table::{AdminShape, Need, Page, ROWS, Tab, Verb};
    let fx = fixture().await;
    let body = send(&fx, request("GET", URI, Some(ADMIN), None), 200).await;
    refusal(&body, true);
    for method in [Verb::Get, Verb::Post] {
        let row = ROWS
            .iter()
            .find(|r| r.path == URI && r.method == method)
            .expect("guard row");
        assert!(matches!(row.need, Need::Admin(AdminShape::AdminRequired)));
        assert_eq!(row.tabs, &[(Page::Gateway, Tab::Actions)]);
    }
}
#[tokio::test]
async fn anonymous_non_admin_and_backend_scoped_get_and_post_are_refused() {
    let fx = fixture().await;
    for (key, want) in [(None, 401), (Some("user"), 403), (Some("scoped"), 403)] {
        for method in ["GET", "POST"] {
            // Malformed POST also pins admit-before-body, as with create-key.
            for body in [valid(), "{}".into()] {
                let payload = (method == "POST").then_some(body.as_str());
                let value = send(&fx, request(method, URI, key, payload), want).await;
                if want == 403 {
                    assert_eq!(value, json!({"error": "Admin authentication required"}));
                }
            }
        }
    }
}
async fn invalid(body: Option<&str>) {
    let fx = fixture().await;
    let value = send(&fx, request("POST", URI, Some(ADMIN), body), 422).await;
    assert_eq!(value, json!({"error": "invalid_body"}));
    assert!(!audit(&fx).contains(CONFIRM));
}
#[tokio::test]
async fn no_body_is_fixed_422_json() {
    invalid(None).await;
}
#[tokio::test]
async fn non_json_is_fixed_422_json() {
    invalid(Some(CONFIRM)).await;
}
#[tokio::test]
async fn extra_field_is_fixed_422_json() {
    let body = json!({"confirm": CONFIRM, "extra": CONFIRM}).to_string();
    invalid(Some(&body)).await;
}
#[tokio::test]
async fn non_string_confirm_is_fixed_422_json() {
    invalid(Some(&json!({"confirm": [CONFIRM]}).to_string())).await;
}
#[tokio::test]
async fn empty_object_is_fixed_422_json() {
    invalid(Some("{}")).await;
}
#[tokio::test]
async fn well_formed_post_is_409_and_keeps_status_and_tools_call_serving() {
    let fx = fixture().await;
    let body = send(&fx, request("POST", URI, Some(ADMIN), Some(&valid())), 409).await;
    refusal(&body, false);
    let status = request("GET", "/ui/api/status", Some(ADMIN), None);
    send(&fx, status, 200).await;
    let call = json!({"jsonrpc":"2.0", "id":7, "method":"tools/call",
        "params":{"name":"gateway_list_servers", "arguments":{}}})
    .to_string();
    let body = send(&fx, request("POST", "/mcp", Some(ADMIN), Some(&call)), 200).await;
    assert_eq!(body["id"], 7);
    assert!(
        body.get("error").is_none() && body["result"]["content"].is_array(),
        "{body}"
    );
    assert_ne!(body["result"]["isError"], true, "{body}");
}
#[tokio::test]
async fn refused_post_is_attributed_without_confirm_or_success_wording() {
    let fx = fixture().await;
    let body = send(&fx, request("POST", URI, Some(ADMIN), Some(&valid())), 409).await;
    refusal(&body, false);
    let text = audit(&fx); // append_admin_action completes before the response; no sleep.
    assert!(!text.contains(CONFIRM));
    let actions: Vec<Value> = text
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).expect("record"))
        .filter(|r| r["event"] == "admin_action" && r["route"] == URI)
        .collect();
    assert_eq!(actions.len(), 1, "must audit restart: {text}");
    let r = &actions[0];
    assert_eq!(r["who"], fx.who);
    for (field, value) in [
        ("action", "restart"),
        ("stage", "refused"),
        ("reason", REASON),
        ("method", "POST"),
        ("outcome", "error"),
    ] {
        assert_eq!(r[field], value, "{r}");
    }
    assert_eq!(r["http_status"], 409);
    assert_eq!(r["error_code"], -32603);
}
#[tokio::test]
async fn cross_origin_valid_post_is_refused_before_auth_and_audit() {
    let fx = fixture().await;
    let before = audit(&fx);
    for key in [None, Some("invalid-credential"), Some(ADMIN)] {
        let mut req = request("POST", URI, key, Some(&valid()));
        req.headers_mut()
            .insert("origin", "https://foreign.example".parse().unwrap());
        let body = send(&fx, req, 403).await;
        assert!(body.to_string().contains("Origin not allowed"), "{body}");
        assert_eq!(audit(&fx), before, "origin gate precedes audit");
    }
    // A missing route must not pass merely because the outer origin gate works.
    send(&fx, request("POST", URI, Some(ADMIN), Some(&valid())), 409).await;
}

/// S4: over HTTP the unscoped admin's restart GET carries `recent_writes`
/// with `count` and `complete_secs` only; the scoped admin stays 403.
#[tokio::test]
async fn s4_admin_restart_get_carries_recent_writes() {
    let fx = fixture().await;
    let body = send(&fx, request("GET", URI, Some(ADMIN), None), 200).await;
    let writes = body["recent_writes"]
        .as_object()
        .unwrap_or_else(|| panic!("recent_writes: {body}"));
    let mut keys: Vec<&str> = writes.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["complete_secs", "count"], "{body}");
    assert_eq!(writes["count"], 0, "no call ran: {body}");
    assert!(
        writes["complete_secs"].as_u64().is_some_and(|s| s <= 60),
        "{body}"
    );
    let scoped = send(&fx, request("GET", URI, Some("scoped"), None), 403).await;
    assert!(scoped.get("recent_writes").is_none(), "{scoped}");
}

/// B6: the restart GET body carries `recent_writes {count, complete_secs}` in
/// the full view only, and nothing else of the sample. Scoped admins map to
/// the counts-only view; over HTTP their 403 would hide this, hence a unit row.
#[test]
fn b6_restart_body_carries_recent_writes_only_in_the_full_view() {
    use super::restart::availability_body;
    use super::restart_confirm::{Readiness, Reason};
    const OFF: Readiness = Readiness::Unavailable(Reason::PLATFORM);
    use super::status::StatusView;
    use crate::gateway::recent_writes::WriteSample;
    let sample = WriteSample {
        count: 7,
        complete_secs: 42,
        taken_at_mono: std::time::Instant::now(),
        writes_total: 99,
    };
    // The legs that must carry nothing run first.
    for (view, sample) in [
        (StatusView::CountsOnly, Some(sample)),
        (StatusView::CountsOnly, None),
        (StatusView::Full, None),
    ] {
        let body = availability_body(view, sample, OFF);
        assert!(body.get("recent_writes").is_none(), "{body}");
    }
    let full = availability_body(StatusView::Full, Some(sample), OFF);
    assert_eq!(
        full["recent_writes"],
        json!({"count": 7, "complete_secs": 42}),
        "{full}"
    );
    let mut rest = full.clone();
    rest.as_object_mut()
        .expect("an object")
        .remove("recent_writes");
    let base = availability_body(StatusView::CountsOnly, None, OFF);
    assert_eq!(rest, base, "the sample adds one member and nothing else");
}

/// The status builder's two views, from the router fixture with auth off: the full view and the counts-only view.
async fn status_views() -> (Value, Value) {
    use super::status::{StatusView, status_body};
    use crate::gateway::authz::BackendGrant;
    let auth: AuthConfig = serde_json::from_value(json!({"enabled": false})).unwrap();
    let (state, _store) = audience_state(&auth, (None, None), |meta| meta).await;
    let full = status_body(&state, StatusView::Full, BackendGrant::Unscoped, None);
    let counts = status_body(&state, StatusView::CountsOnly, BackendGrant::Unscoped, None);
    (full, counts)
}

/// V3 (MIK-9681.CLIUX.20): `status_body` puts `"ui_api_version": 1` in both views, the builder the route and the live
/// stream's two payloads share.
#[tokio::test]
async fn v3_both_status_views_carry_the_ui_api_version() {
    let (full, counts) = status_views().await;
    assert_eq!(full["ui_api_version"], 1, "{full}");
    assert_eq!(counts["ui_api_version"], 1, "{counts}");
}

/// V4 (MIK-9681.CLIUX.20): the number `--version` prints after `UI API ` is the number a counts-only status body
/// carries, so the CLI and the server cannot drift apart.
#[tokio::test]
async fn v4_the_version_line_and_the_status_builder_agree() {
    use clap::CommandFactory;
    let line = crate::cli::Cli::command().render_version();
    let printed: u64 = line
        .split("(UI API ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no UI API version in {line:?}"));
    let (_, counts) = status_views().await;
    assert_eq!(counts["ui_api_version"].as_u64(), Some(printed), "{counts}");
}
