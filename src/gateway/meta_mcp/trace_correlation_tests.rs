// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7215.CONTROL.3 — the transparency log's correlation key must survive
//! the removal of sessions.
//!
//! Plan: `docs/requirements/RELEASE-4.0.0-test-plan.md` §"Increment 7".
//!
//! The defect this guards: `invoke_tool_traced` had a `trace_id` in scope
//! (used in its own `debug!`/`warn!` calls) and logged `session_id.unwrap_or
//! ("unknown")` anyway, so every stateless call's audit entry correlated as
//! the literal string `"unknown"` — indistinguishable from every other
//! stateless call in the same window.

use crate::security::transparency_log::temp::TempLog;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::backend::{Backend, BackendRegistry};
use crate::config::{BackendConfig, FailsafeConfig};
use crate::gateway::authz::AllowAll;
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::protocol::RequestId;
use crate::security::TransparencyLogger;
use crate::security::transparency_log::TransparencyLogConfig;
use crate::transport::Transport;

/// A backend transport that always answers with a fixed, successful result —
/// the log entry is what these tests examine, not the backend's reply.
struct OkTransport;

#[async_trait::async_trait]
impl Transport for OkTransport {
    async fn request(
        &self,
        method: &str,
        _params: Option<Value>,
    ) -> crate::Result<crate::protocol::JsonRpcResponse> {
        // F13: a cold call lists the backend before R2 judges it (closed by
        // default), so the fixture serves the one tool its calls name.
        if method == "tools/list" {
            return Ok(crate::protocol::JsonRpcResponse::success_serialized(
                RequestId::Number(1),
                json!({"tools": [{"name": "read", "inputSchema": {"type": "object"}}]}),
            ));
        }
        Ok(crate::protocol::JsonRpcResponse::success_serialized(
            RequestId::Number(1),
            json!({"content": [{"type": "text", "text": "ok"}], "isError": false}),
        ))
    }
    async fn notify(&self, _method: &str, _params: Option<Value>) -> crate::Result<()> {
        Ok(())
    }
    fn is_connected(&self) -> bool {
        true
    }
    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

/// A `MetaMcp` with one backend and a real, file-backed transparency logger.
/// Returns the log's [`TempLog`] first, so a caller's `let (_log, ..)` drops it
/// last, and its path, so a test can read back what was actually written.
fn meta_with_transparency_log() -> (TempLog, MetaMcp, std::path::PathBuf) {
    let registry = Arc::new(BackendRegistry::new());
    let backend = Arc::new(Backend::new(
        "srv",
        BackendConfig::default(),
        &FailsafeConfig::default(),
        std::time::Duration::from_secs(300),
    ));
    backend.set_transport_for_test(Arc::new(OkTransport));
    let _ = registry.register(backend);

    let log = TempLog::new();
    let path = log.path().to_path_buf();

    let cfg = Arc::new(TransparencyLogConfig {
        enabled: true,
        path: path.to_string_lossy().to_string(),
        key_id: "test".to_string(),
        ..TransparencyLogConfig::default()
    });
    let logger = Arc::new(TransparencyLogger::open(cfg).expect("logger opens"));

    let mut meta = MetaMcp::new(registry);
    meta.enable_transparency_log(logger);
    (log, meta, path)
}

fn ctx() -> MetaMcpCallerContext<'static> {
    MetaMcpCallerContext {
        previous_secret: false,
        signing: None,
        execution: None,
        credential_principal: None,
        record_principal: crate::gateway::record_principal::RecordPrincipal::none(),
        authentication: crate::gateway::meta_mcp::Authentication::Anonymous,
        credential_kind: crate::security::audit::CredentialKind::None,
        is_modern: false,
        protocol_revision: None,
        authorizer: &AllowAll,
        api_key_name: Some("test-caller"),
        agent_id: None,
        agent_declared: None,
        grant_subject: None,
        stdio_nonce: None,
        caller_key: None,
        verified_identity: None,
        admin: crate::gateway::authz::AdminStanding::None,
        surface_request: crate::gateway::recovery::SurfaceRequest::Configured,
        input_capabilities: crate::protocol::meta::Declared::NONE,
        retry: &crate::protocol::mrtr::NO_RETRY,
        confirmation: crate::gateway::destructive_confirmation::ConfirmationChannel::Unavailable,
        task: None,
        era: crate::protocol::meta::Era::Legacy,
        channel: &crate::gateway::input_bridge::NoClientChannel,
        generation: None,
    }
}

/// A syntactically valid W3C `traceparent`: `version-traceid-spanid-flags`,
/// all lower-hex, trace id not all-zero (`TraceContext::from_meta`'s rules).
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

#[tokio::test]
async fn ac_control_3_a_trace_id_in_meta_is_the_correlation_key_not_the_session() {
    let (_log, meta, log_path) = meta_with_transparency_log();
    let args = json!({
        "server": "srv",
        "tool": "read",
        "arguments": {},
        "_meta": { "traceparent": TRACEPARENT },
    });

    meta.invoke_tool(&args, Some("legacy-session-1"), &ctx())
        .await
        .expect("invoke ok");

    let raw = std::fs::read_to_string(&log_path).expect("read log");
    assert!(
        raw.contains(TRACE_ID),
        "the OTel trace id must be the log's correlation key when present: {raw}"
    );
    assert!(
        !raw.contains("legacy-session-1"),
        "the session id must not be used once a trace id is present: {raw}"
    );
    assert!(
        !raw.contains("\"session_id\":\"unknown\""),
        "a present trace id must never fall through to the 'unknown' sentinel: {raw}"
    );
}

#[tokio::test]
async fn ac_control_3_no_trace_id_falls_back_to_the_session_id() {
    // Regression guard for a legacy caller that never sends `_meta.traceparent`:
    // the fallback this control replaces must keep working.
    let (_log, meta, log_path) = meta_with_transparency_log();
    let args = json!({ "server": "srv", "tool": "read", "arguments": {} });

    meta.invoke_tool(&args, Some("legacy-session-2"), &ctx())
        .await
        .expect("invoke ok");

    let raw = std::fs::read_to_string(&log_path).expect("read log");
    // Keyed by the session's fingerprint: the id itself is a credential (F9).
    let fp = crate::gateway::session_id::session_fp("legacy-session-2");
    assert!(
        raw.contains(&format!("\"session_id\":\"{fp}\"")) && !raw.contains("legacy-session-2"),
        "with no trace id, the session fingerprint must be the correlation key: {raw}"
    );
}

#[tokio::test]
async fn ac_control_3a_minted_trace_id_is_the_key_when_nothing_else_is() {
    // MIK-7215.CONTROL.3a: the correlation key must survive the removal of
    // sessions. A caller carrying neither `_meta` nor a session id is the
    // ordinary case after MCP 2026-07-28, and it is exactly the case the
    // placeholder erases: every such invocation correlates as one string, so
    // the log cannot tell one caller's call from another's.
    //
    // The invoke path already mints a trace id for its own tracing scope, so a
    // real key is in hand at the moment the placeholder used to fire.
    let (_log, meta, log_path) = meta_with_transparency_log();
    let args = json!({ "server": "srv", "tool": "read", "arguments": {} });

    let result = meta
        .invoke_tool(&args, None, &ctx())
        .await
        .expect("invoke ok");

    // The same minted id is stamped into the response by `augment_with_trace`,
    // which is what lets an operator join a response to its log entry at all.
    let minted = result
        .get("_trace_id")
        .and_then(|v| v.as_str())
        .expect("the invoke path stamps its minted trace id into the response")
        .to_string();

    let raw = std::fs::read_to_string(&log_path).expect("read log");
    assert!(
        raw.contains(&minted),
        "with neither a trace id nor a session id, the minted trace id must be the correlation key: minted={minted} log={raw}"
    );
    assert!(
        raw.contains("\"correlation_source\":\"trace_id\""),
        "the log must name which rung supplied the key: {raw}"
    );
}

#[tokio::test]
async fn ac_control_3a_empty_modern_session_is_not_a_correlation_key() {
    // The modern HTTP route mints no session and hands the meta layer
    // `Some("")`, not `None` (`router/handlers.rs`, `declares_modern_by_header`).
    // Keyed on that, every stateless call without `_meta` correlates as the one
    // fingerprint of "", which is the shared placeholder CONTROL.3a removed.
    let (_log, meta, log_path) = meta_with_transparency_log();
    let args = json!({ "server": "srv", "tool": "read", "arguments": {} });

    let result = meta
        .invoke_tool(&args, Some(""), &ctx())
        .await
        .expect("invoke ok");

    let minted = result
        .get("_trace_id")
        .and_then(|v| v.as_str())
        .expect("the invoke path stamps its minted trace id into the response")
        .to_string();
    let raw = std::fs::read_to_string(&log_path).expect("read log");
    let entry: Value = raw
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|entry| entry.get("correlation_source").is_some())
        .expect("one correlated invocation entry");
    assert_eq!(
        (
            entry["session_id"].as_str(),
            entry["correlation_source"].as_str()
        ),
        (Some(minted.as_str()), Some("trace_id")),
        "an empty session id must fall through to the minted trace id: {raw}"
    );
}
