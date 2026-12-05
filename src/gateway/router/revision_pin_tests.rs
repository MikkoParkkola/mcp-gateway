// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A record names the revision of the generation its request was pinned to,
//! when a publish lands between the request's gate and its record: driven
//! through the real router, with the decision pause publishing a grants
//! change after the gate ran.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::config_reload::LiveConfig;
use crate::config_reload::revision::RawInputs;
use crate::gateway::router::create_router;
use crate::gateway::router::tests::{
    full_admin_auth_config, scoped_auth_config, test_router_app_state_with_auth_and_config,
};
use crate::security::TransparencyLogger;
use crate::security::transparency_log::TransparencyLogConfig;

struct Fixture {
    router: axum::Router,
    live: Arc<LiveConfig>,
    audit_path: std::path::PathBuf,
    _dirs: (
        Arc<tempfile::TempDir>,
        crate::gateway::router::tests::FixtureDir,
    ),
}

/// A router whose live config publishes revisions, with an audit log, and
/// a decision pause that lands a grants change before any record reads a
/// revision.
async fn fixture(auth: crate::config::AuthConfig) -> Fixture {
    let audit = crate::test_dir_keep::kept_tempdir();
    let audit_path = audit.path().join("audit.jsonl");
    let log = Arc::new(
        TransparencyLogger::open(Arc::new(TransparencyLogConfig {
            enabled: true,
            path: audit_path.to_string_lossy().into_owned(),
            key_id: "pin".to_string(),
            ..TransparencyLogConfig::default()
        }))
        .expect("open log"),
    );
    let config = crate::config::Config::default();
    let (mut state, store) =
        test_router_app_state_with_auth_and_config(&auth, config.clone()).await;
    let live = Arc::new(
        LiveConfig::with_auth(
            crate::config_reload::flags_off(config),
            Arc::clone(state.live_config.generation().auth()),
        )
        .with_revision_key(
            crate::gateway::record_principal::test_record_key().config_revision_key(),
        )
        .with_applied(RawInputs {
            gateway_yaml: b"server:\n  port: 1\n".to_vec().into(),
            ..RawInputs::default()
        }),
    );
    let weak = Arc::downgrade(&live);
    live.set_decision_pause(Arc::new(move || {
        if let Some(live) = weak.upgrade() {
            live.set_grants(Some(b"grants: []\n"));
        }
    }));
    {
        let state = Arc::get_mut(&mut state).expect("state is unique");
        state.transparency_log = Some(log);
        state.live_config = Arc::clone(&live);
    }
    state.meta_mcp.set_live_config(Arc::clone(&live));
    Fixture {
        router: create_router(state),
        live,
        audit_path,
        _dirs: (audit, store),
    }
}

async fn post(fx: &Fixture, uri: &str, body: Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", "Bearer scoped-key")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = fx.router.clone().oneshot(request).await.unwrap();
    let _ = axum::body::to_bytes(response.into_body(), usize::MAX).await;
}

fn revision(live: &LiveConfig) -> String {
    live.applied_now()
        .published
        .expect("a revision is published")
        .revision
        .clone()
}

/// Every decision the log holds names `pinned`, and at least one was written.
fn assert_records_name(fx: &Fixture, pinned: &str) {
    let now = revision(&fx.live);
    assert_ne!(now, pinned, "premise: the pause published a new revision");
    let written = std::fs::read_to_string(&fx.audit_path).unwrap_or_default();
    let decisions: Vec<Value> = written
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|entry| entry.get("decision").cloned())
        .collect();
    assert!(!decisions.is_empty(), "a record with a decision: {written}");
    for decision in decisions {
        assert_eq!(decision["config_revision"], json!(pinned), "{decision}");
    }
}

fn invoke(server: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "gateway_invoke",
            "arguments": {"server": server, "tool": "t", "arguments": {}}
        }
    })
}

/// K2/K3, router refusal: a caller whose grant reaches no backend is refused
/// by the router; the refusal record names the pinned revision.
#[tokio::test]
async fn k3_router_refusal_names_the_pinned_revision() {
    let mut auth = scoped_auth_config(false);
    auth.api_keys[0].backends = Vec::new();
    let fx = fixture(auth).await;
    let pinned = revision(&fx.live);
    post(&fx, "/mcp", invoke("elsewhere")).await;
    assert_records_name(&fx, &pinned);
}

/// K2/K3, an admin's `/mcp` call naming a server nothing serves: refused by
/// tool scope before any dispatch, so not the dispatch writer's (its rows are
/// `audit_record_tests::pin_replay`); the refusal's record names the pinned
/// revision.
#[tokio::test]
async fn k3_a_scope_refusal_on_mcp_names_the_pinned_revision() {
    let fx = fixture(full_admin_auth_config()).await;
    let pinned = revision(&fx.live);
    post(&fx, "/mcp", invoke("missing")).await;
    assert_records_name(&fx, &pinned);
}

/// K2/K3, direct route: a call on `/mcp/{name}` is recorded by the direct
/// writer, naming the pinned revision.
#[tokio::test]
async fn k3_direct_route_record_names_the_pinned_revision() {
    let fx = fixture(full_admin_auth_config()).await;
    let pinned = revision(&fx.live);
    post(
        &fx,
        "/mcp/missing",
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "t", "arguments": {}}
        }),
    )
    .await;
    assert_records_name(&fx, &pinned);
}
