// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7630 I5, design §11 D2/D3 (lead ruling): a backend that cannot offer
//! upstream-notification events answers a subscription to one of them with a
//! typed refusal naming why, never a silent no-op. The three names are
//! `backend.<x>.resource_updated|resources_changed|prompts_changed`.
//!
//! Refused: A2A (it has no resource or prompt capabilities; its
//! `tools_changed` is offered, MIK-8835) and a backend reached with one
//! person's own login on a multi-user gateway (`per_user_credential`). An
//! identity-propagating backend is observed per subscriber, so it is offered.
//! The SSE-handshake HTTP transport offers the events since MIK-8835. An unset key
//! is judged at connect, so an unreachable one answers the backend error. The refusal is
//! `-32026` with `data.feature = "backendEvents"` and `data.reason`; it is
//! answered only to a caller who may reach the backend, so it cannot be used
//! to probe the config, and before any callback traffic.

#[path = "mik_7630_events/gateway.rs"]
#[allow(dead_code, reason = "shared harness; each binary uses a subset")]
mod gateway;

#[path = "mik_7630_events/audit_stall.rs"]
mod audit_stall;

use std::path::Path;

use gateway::{ALICE, CAROL, Gateway, config, error};
use serde_json::{Value, json};

/// Nothing listens here: a callback POST would fail with `-32027`, so a row
/// that reaches the callback cannot pass by accident.
const CALLBACK: &str = "https://127.0.0.1:9/hook";
const SECRET: &str = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
/// A port with no listener: the backends are never reached by a refusal.
const DEAD: &str = "http://127.0.0.1:9";

fn key(name: &str, key: &str, backends: &[&str]) -> Value {
    json!({
        "name": name,
        "key_sha256": mcp_gateway::config::api_key_digest_spec(key.as_bytes()),
        "backends": backends,
    })
}

/// The fixture config plus one backend per refusal reason and one
/// streamable HTTP backend; alice may reach all of them, carol only `hooks`.
fn refusal_config(root: &Path) -> Value {
    let mut cfg = config(root, &json!({}));
    cfg["backends"] = json!({
        "sse": {"http_url": format!("{DEAD}/sse"), "streamable_http": false},
        "plain": {"http_url": format!("{DEAD}/mcp")},
        "agent": {"a2a_url": DEAD},
        "idp": {
            "http_url": format!("{DEAD}/mcp"),
            "streamable_http": true,
            "identity_propagation": {"strategy": "passthrough",
                "audience": "https://idp.example", "session_mode": "per_user"},
        },
        "fine": {"http_url": format!("{DEAD}/mcp"), "streamable_http": true},
        "personal": {
            "http_url": format!("{DEAD}/mcp"),
            "streamable_http": true,
            "oauth": {"enabled": true},
        },
        "off": {"http_url": format!("{DEAD}/sse"), "enabled": false},
    });
    cfg["auth"]["api_keys"] = json!([
        key(
            "alice",
            ALICE,
            &[
                "hooks", "sse", "plain", "agent", "idp", "fine", "personal", "off"
            ]
        ),
        key("carol", CAROL, &["hooks"]),
    ]);
    cfg
}

/// The gateway's answer to one subscription. A stalled audit log on a loaded
/// runner is waited out, never judged: these rows are not about the log (see
/// `audit_stall`).
async fn subscribe(gw: &Gateway, key: &str, name: &str) -> Value {
    audit_stall::past_audit_stall(|| {
        gw.rpc(
            Some(key),
            "events/subscribe",
            json!({
                "name": name,
                "arguments": {},
                "delivery": {"mode": "webhook", "url": CALLBACK, "secret": SECRET},
            }),
        )
    })
    .await
}

/// What a row that got an unexpected answer prints: the answer first, then the
/// gateway log, then a best-effort readiness snapshot (the readiness body names
/// a degraded audit log). The answer and the log go to the test's output before
/// the readiness request, so they survive a request that stalls. The HTTP
/// status is in the answer's `data.gateway_http_status` when the gateway sets
/// one.
async fn mismatch_report(gw: &Gateway, name: &str, answer: &Value) -> String {
    let head = format!(
        "{name}: unexpected answer {answer}\n--- gateway log ---\n{}",
        gw.stall_report()
    );
    eprintln!("{head}");
    let (status, body) = gw.admin(None, "GET", "/readyz").await;
    format!("{head}\n--- /readyz {status} ---\n{body}")
}

#[tokio::test]
async fn ineligible_backends_refuse_upstream_events_with_the_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gw = Gateway::start(dir.path(), refusal_config(dir.path())).await;
    let cases = [
        ("agent", "a2a_no_such_capability"),
        // Two keys make this gateway multi-user: a backend reached with one
        // person's own OAuth login still cannot be observed for anyone else.
        ("personal", "per_user_credential"),
    ];
    for (backend, reason) in cases {
        for kind in ["resource_updated", "resources_changed", "prompts_changed"] {
            let name = format!("backend.{backend}.{kind}");
            let answer = subscribe(&gw, ALICE, &name).await;
            let err = error(&answer);
            assert_eq!(err["code"], -32026, "{name}: typed refusal, got {answer}");
            assert_eq!(
                err["data"],
                json!({"feature": "backendEvents", "value": name, "reason": reason}),
                "{name}: the refusal names the reason"
            );
        }
    }
    // An identity-propagating backend is observed per subscriber,
    // so it is no longer refused for its credential; this one cannot connect.
    for kind in ["resource_updated", "resources_changed", "prompts_changed"] {
        let name = format!("backend.idp.{kind}");
        let answer = subscribe(&gw, ALICE, &name).await;
        // Neither the typed refusal nor the audit-unavailable answer: this
        // backend must reach its own connect failure, not a gateway that has
        // stopped admitting calls.
        let code = error(&answer)["code"].clone();
        assert!(
            code != -32026 && code != -32005,
            "{}",
            mismatch_report(&gw, &name, &answer).await
        );
    }
    // MIK-7969: an unset key that cannot connect was never learned to be
    // SSE; it answers the backend error, as `tools/call` would.
    for kind in ["resource_updated", "resources_changed", "prompts_changed"] {
        let name = format!("backend.plain.{kind}");
        let answer = subscribe(&gw, ALICE, &name).await;
        assert!(
            error(&answer)["code"] == -32000,
            "{}",
            mismatch_report(&gw, &name, &answer).await
        );
    }
}

#[tokio::test]
async fn the_refusal_is_not_a_probe() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gw = Gateway::start(dir.path(), refusal_config(dir.path())).await;
    // carol may not reach `sse`: the same answer as an unknown name.
    let answer = subscribe(&gw, CAROL, "backend.sse.resources_changed").await;
    assert_eq!(error(&answer)["code"], -32023, "invisible: {answer}");
    let unknown = subscribe(&gw, ALICE, "backend.nosuch.resources_changed").await;
    assert_eq!(error(&unknown)["code"], -32023, "unknown: {unknown}");
    // An eligible backend is never refused for a reason it does not have: an
    // explicit streamable one waits for a connect, as an unset key does, so on
    // a dead port it answers the backend error.
    let fine = subscribe(&gw, ALICE, "backend.fine.resources_changed").await;
    assert!(
        error(&fine)["code"] == -32000,
        "{}",
        mismatch_report(&gw, "backend.fine.resources_changed", &fine).await
    );
    // A disabled backend is absent, whatever it would be refused for.
    let off = subscribe(&gw, ALICE, "backend.off.resources_changed").await;
    assert_eq!(error(&off)["code"], -32023, "disabled: {off}");
    // Some other suffix on an ineligible backend is not one of the three.
    let other = subscribe(&gw, ALICE, "backend.sse.something_else").await;
    assert_eq!(error(&other)["code"], -32023, "other suffix: {other}");
}
