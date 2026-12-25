// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D2 (MIK-7570.AUDIT.2): one invocation record per direct-route `tools/call`,
//! written by the outer handler around whatever the inner one answered.

use std::sync::Arc;

use axum::{Json, http::StatusCode};
use serde_json::Value;

use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::delivery_facts;
use crate::gateway::meta_mcp::invoke::audit::DispatchNotes;
use crate::gateway::meta_mcp::response_security::DeliveryCredential;
use crate::identity_grants::GrantSubject;
use crate::protocol::RequestId;
use crate::security::audit::{
    AuditEnvelope, AuditFailurePolicy, AuditOutcome, AuditWho, InvocationRoute, InvocationTarget,
};
use crate::security::transparency_log::CorrelationKey;

use super::super::AppState;
use super::super::helpers::{RpcHttp, build_http_error_response};

type Answer = RpcHttp;

/// The slot the inner handler fills once the body is JSON with
/// `"method": "tools/call"`, before the envelope is validated (D2-a), so a
/// malformed call is still recorded.
pub(super) struct DirectCall {
    tool: Option<String>,
    who: AuditWho,
    /// What only a log entry reads: `None` on a call with no log to write to.
    entry: Option<EntryParts>,
    /// The id of the incoming request: a refusal answers `id: null`, and the
    /// `FailClosed` 503 must still echo what the caller sent.
    request_id: Option<RequestId>,
    /// The revision stamp of the generation the call's gates judge under,
    /// set where the route pins it; the record names it.
    pin: Option<crate::config_reload::Stamp>,
}

/// The parts of a call its log entry is written from, taken as the caller
/// sent them.
struct EntryParts {
    request_hash: String,
    otel_trace_id: Option<String>,
    /// The tool's `arguments` as sent, for request tenants.
    arguments: Value,
}

impl EntryParts {
    fn of(params: &Value) -> Self {
        Self {
            request_hash: sha256_of(params),
            otel_trace_id: params
                .get("_meta")
                .and_then(crate::protocol::trace::TraceContext::from_meta)
                .and_then(|tc| tc.trace_id().map(str::to_string)),
            // The firewall's own fallback (`handle_backend_call`): a call with
            // no `arguments` member is scanned over `params`, so attribute it
            // the same way.
            arguments: params.get("arguments").unwrap_or(params).clone(),
        }
    }
}

impl DirectCall {
    /// `Some` only for a `tools/call`: D1 audits invocations, nothing else.
    /// `pin` is the generation the call's gates judge under; the record
    /// names its revision.
    pub(super) fn of(
        request: &Value,
        client: Option<&AuthenticatedClient>,
        grant_subject: Option<&GrantSubject>,
        record_key: &crate::gateway::record_principal::RecordPrincipalKey,
        pin: Option<&crate::config_reload::Generation>,
    ) -> Option<Self> {
        let mut call = Self::counted(request, client, grant_subject, record_key, pin)?;
        // As the caller sent them, before sanitisation (D2-e).
        call.entry = Some(EntryParts::of(
            request.get("params").unwrap_or(&Value::Null),
        ));
        Some(call)
    }

    /// [`Self::of`] when there is a log to write the call to, else
    /// [`Self::counted`].
    pub(super) fn taken(
        logged: bool,
        request: &Value,
        client: Option<&AuthenticatedClient>,
        grant_subject: Option<&GrantSubject>,
        record_key: &crate::gateway::record_principal::RecordPrincipalKey,
        pin: Option<&crate::config_reload::Generation>,
    ) -> Option<Self> {
        let take = if logged { Self::of } else { Self::counted };
        take(request, client, grant_subject, record_key, pin)
    }

    /// [`Self::of`] for a gateway with no log: the call is counted and never
    /// written down, so its arguments are neither hashed nor copied.
    pub(super) fn counted(
        request: &Value,
        client: Option<&AuthenticatedClient>,
        grant_subject: Option<&GrantSubject>,
        record_key: &crate::gateway::record_principal::RecordPrincipalKey,
        pin: Option<&crate::config_reload::Generation>,
    ) -> Option<Self> {
        if request.get("method").and_then(Value::as_str) != Some("tools/call") {
            return None;
        }
        let params = request.get("params").unwrap_or(&Value::Null);
        Some(Self {
            tool: params
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map(str::to_string),
            who: AuditWho::from_request(client, grant_subject, record_key),
            entry: None,
            request_id: request
                .get("id")
                .and_then(|id| serde_json::from_value(id.clone()).ok()),
            pin: pin.map(|pinned| pinned.stamp().clone()),
        })
    }
}

fn sha256_of(value: &Value) -> String {
    format!("sha256:{}", crate::hashing::canonical_json_sha256(value))
}

/// The only classifier for a direct-route answer (D2-c). A 200 is read from
/// its body; any other status goes through the shared status table, never
/// through the JSON-RPC code, because `-32600` is both a refusal and a
/// malformed envelope on this route.
pub(super) fn direct_outcome(status: StatusCode, body: &Value) -> AuditOutcome {
    let code = body
        .pointer("/error/code")
        .and_then(Value::as_i64)
        .and_then(|code| i32::try_from(code).ok());
    if status != StatusCode::OK {
        return AuditOutcome::from_http_status(status, code);
    }
    match code {
        Some(code) => AuditOutcome::Error(code),
        None if body.pointer("/result/isError") == Some(&Value::Bool(true)) => {
            AuditOutcome::ToolError
        }
        None => AuditOutcome::Ok,
    }
}

/// The call's audit input: a response-firewall refusal noted at the scan is
/// classed as `from_result` classes `Err(ResponseFirewallRefused)`: `denied`
/// with its code. Otherwise the answer's class.
fn answered_outcome(status: StatusCode, body: &Value, notes: &DispatchNotes) -> AuditOutcome {
    if notes.response_refused() {
        return AuditOutcome::Denied(crate::Error::ResponseFirewallRefused.to_rpc_code());
    }
    direct_outcome(status, body)
}

/// Whether a firewall refused this call's answer: noted at the scan, or (a
/// stored replay) marked in the answer's body.
fn firewall_refused(notes: &DispatchNotes, body: &Value) -> bool {
    notes.response_refused()
        || body
            .get("error")
            .is_some_and(crate::gateway::meta_mcp::invoke::dispatch_guards::is_firewall_refusal)
}

/// What the inner handler learns that the read verdict needs (MIK-7116.MIN.2):
/// the caller, formed only when the verdict is on, and the request params.
/// Also the caller's name and the tool the delivery record names (MIK-7669),
/// empty when the request was refused before its body was read.
#[derive(Default)]
pub(super) struct DirectReads {
    key: Option<String>,
    params: Option<Value>,
    caller: Option<String>,
    /// The caller's verified grant subject, for the delivery record (MIK-7938).
    subject: Option<GrantSubject>,
    tool: String,
}

impl DirectReads {
    /// The resolved caller's name and verified subject, kept as soon as they
    /// are known, so even an answer refused before the body is read names its
    /// caller.
    pub(super) fn name_caller(
        &mut self,
        client: Option<&AuthenticatedClient>,
        subject: Option<&GrantSubject>,
    ) {
        self.caller = client.map(|client| client.name.clone());
        self.subject = subject.cloned();
    }

    /// Capture the caller (`key` forms it) and the request params, only when
    /// the verdict is on, so the default config copies nothing. The tool is
    /// always kept: every answer is recorded.
    pub(super) fn capture(
        &mut self,
        state: &AppState,
        request: &Value,
        key: impl FnOnce() -> String,
    ) {
        // As on the meta route: the tool a `tools/call` names, else the method.
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        self.tool = if method == "tools/call" {
            request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        } else {
            method.to_string()
        };
        if crate::gateway::outbound::judges(super::super::helpers::read_guard(state).as_deref()) {
            self.key = Some(key()).filter(|key| !key.is_empty());
            self.params = request.get("params").cloned();
        }
    }
}

/// D2: one write per tools/call, with the notes of its dispatch scope. Then
/// every answer, whatever the method, is judged for the caller (H9) and
/// written through the outbound sink.
/// [`audited_call_judged`] inside one relay-receipt collector, which spans the
/// dispatch, the audit write and the judge (COLLUDE.1). With relay detection
/// off there is nothing to collect.
pub(super) async fn audited_call(
    state: Arc<AppState>,
    name: String,
    request: axum::http::Request<axum::body::Body>,
) -> crate::gateway::outbound::OutboundReply {
    // MIK-8176: the slots this call's mints take are owned here, outside the
    // audits and the judge, whether or not relay detection is on.
    // One delivery's facts: the dispatch, its judge and its record.
    let judged = crate::gateway::delivery_facts::scope(audited_call_judged(
        Arc::clone(&state),
        name,
        request,
    ));
    #[cfg(feature = "firewall")]
    if state.firewall.as_ref().is_some_and(|fw| fw.relay_active()) {
        let collected = crate::gateway::meta_mcp::invoke::relay::collecting(Box::pin(judged));
        return crate::gateway::meta_mcp::sealed_hold::scoped(collected).await;
    }
    crate::gateway::meta_mcp::sealed_hold::scoped(Box::pin(judged)).await
}

/// The credential `request` presented, as the delivery record names it, with
/// the request's own previous-secret match.
fn presented_credential(
    request: &axum::http::Request<axum::body::Body>,
) -> (
    crate::security::audit::CredentialKind,
    crate::gateway::record_principal::InternalPrincipal,
    bool,
) {
    let client = request
        .extensions()
        .get::<crate::gateway::auth::AuthenticatedClient>();
    (
        crate::security::audit::CredentialKind::of(client),
        client.map(|c| c.principal.clone()).unwrap_or_default(),
        client.is_some_and(|c| c.previous_secret),
    )
}

async fn audited_call_judged(
    state: Arc<AppState>,
    name: String,
    request: axum::http::Request<axum::body::Body>,
) -> crate::gateway::outbound::OutboundReply {
    // MIK-8672: captured before the request moves on, so a refusal in any later stage still names the
    // presented credential; a local, not an Option, so the writer below cannot be reached without it.
    let (credential_kind, principal, previous_secret) = presented_credential(&request);
    let mut call = None;
    let mut reads = DirectReads::default();
    let guard = super::super::helpers::read_guard(&state);
    // One memo spans the guard and the record, so a withheld call's one
    // record names its refusal (MIK-8361).
    let ((answer, hidden), trace) =
        crate::gateway::meta_mcp::visible::memo::with_visibility_memo(async {
            let inner = Box::pin(crate::gateway::outbound::read_scoped(
                guard.clone(),
                super::backend_handler_inner(
                    Arc::clone(&state),
                    name.clone(),
                    request,
                    &mut call,
                    &mut reads,
                ),
            ));
            let ((answer, hidden), notes) =
                crate::gateway::meta_mcp::invoke::audit::with_dispatch_scope(inner).await;
            let (answer, trace) = record_traced(&state, &name, call.take(), answer, notes).await;
            ((answer, hidden), trace)
        })
        .await;
    if answer.status == StatusCode::ACCEPTED {
        // An accepted notification: the gateway's own placeholder, sent
        // with no body (MIK-7759), carries nothing to judge.
        return crate::gateway::outbound::gateway_reply(super::super::helpers::bodiless_accepted(
            answer,
        ));
    }
    let RpcHttp {
        mut status,
        body: Json(body),
        origin,
        folded,
    } = answer;
    let mut frame = crate::gateway::outbound::answer_value(
        guard.as_deref(),
        reads.key.as_deref(),
        body,
        reads.params.as_ref(),
        hidden.as_ref(),
        origin,
    )
    .folded_by(folded);
    // MIK-7669: the delivery record the meta route writes (`judged_answer`),
    // after the judge and with the answer's `tenant_read` fields in it. The
    // direct route keeps no session, so the session fingerprint is empty.
    let correlation = crate::security::response_policy::ResponseCorrelation {
        session_id: "",
        caller: reads.caller.as_deref().unwrap_or("anonymous"),
        external_server: &name,
        external_tool: &reads.tool,
        subject: reads.subject.as_ref(),
        trace_id: trace.as_deref(),
        key: crate::security::response_policy::KeyOf::NotKnown,
    };
    // No log, nothing to record: the answer is not copied to be hashed.
    let document = state
        .transparency_log
        .as_ref()
        .and_then(|_| frame.answer_document());
    let recorded = match document {
        Some(document) => {
            let read = frame.take_record_fields();
            // The HTTP status decides as for the invocation record: a 403 or
            // 429 refusal carries the body `{}` and no error code (L1254).
            let body = document.as_ref().unwrap_or(&Value::Null);
            let outcome = direct_outcome(status, body);
            // A gateway refusal, classed as the invocation record classes it.
            if matches!(outcome, AuditOutcome::Denied(_)) {
                delivery_facts::raise(delivery_facts::ResponseEffect::Refused);
            }
            crate::gateway::meta_mcp::response_security::record_answer_delivery(
                state.transparency_log.as_ref(),
                document,
                outcome,
                &correlation,
                DeliveryCredential {
                    kind: credential_kind,
                    principal: principal.record_form(&state.record_key()),
                    previous_secret,
                },
                read,
            )
            .await
        }
        None => true,
    };
    if !recorded {
        let refusal =
            crate::gateway::meta_mcp::MetaMcp::audit_unavailable_refusal(frame.answer_id());
        frame = frame.replaced_by(refusal);
        status = StatusCode::SERVICE_UNAVAILABLE;
    }
    // COLLUDE.1 x MIN.2: receipts record only an answer that was delivered, so
    // they follow the judge, the audit write and the delivery record (which
    // carries the read verdict), as each can still replace the answer.
    let delivers = frame.delivers_result();
    let response = with_deferred_receipts(
        &state,
        crate::gateway::outbound::to_http(frame, status, ""),
        delivers,
    );
    crate::gateway::outbound::judged_reply(response, state.transparency_log.as_ref()).await
}

/// [`record`] for `call`, when the inner handler made one, under a trace
/// decided here: the answer, and the trace its delivery record names.
async fn record_traced(
    state: &AppState,
    server: &str,
    call: Option<DirectCall>,
    answer: Answer,
    notes: DispatchNotes,
) -> (Answer, Option<String>) {
    let Some(call) = call else {
        return (answer, None);
    };
    // D2-f: the caller's W3C trace id, else a trace id; no session rung.
    let id = crate::gateway::trace::current().unwrap_or_else(crate::gateway::trace::generate);
    (
        record(state, (server, &id), call, answer, notes).await,
        Some(id),
    )
}

/// Write the record for `call`, traced `trace_id`, and hand `answer` on, or
/// withhold it when the write fails under [`AuditFailurePolicy::FailClosed`]
/// (D1-f, D2-g).
pub(super) async fn record(
    state: &AppState,
    (server, trace_id): (&str, &str),
    call: DirectCall,
    answer: Answer,
    notes: DispatchNotes,
) -> Answer {
    let (status, Json(body)) = (&answer.status, &answer.body);
    // MIK-8361: a withheld call's one record is `denied` with its refusal's
    // code, whatever it answered the caller (the missing name's answer).
    let outcome = call
        .tool
        .as_deref()
        .and_then(|tool| crate::gateway::meta_mcp::visible::memo::denial_code(server, tool))
        .filter(|_| !notes.response_refused())
        // D2.1: a refusal by the scan is the audit input over the memo's
        // code; the memo's check stays in the notes below.
        .map_or_else(
            || answered_outcome(*status, body, &notes),
            AuditOutcome::Denied,
        );
    // A withheld call's record carries the memo's code, so its check.
    let mut notes = notes;
    if let Some(refusal) = call
        .tool
        .as_deref()
        .and_then(|tool| crate::gateway::meta_mcp::visible::memo::denial(server, tool))
    {
        notes.refused_by_memo(refusal);
    }
    // The meta writer's refusal rule, before either count, so
    // the counters, the metric and the record take one class.
    let answered = outcome;
    let outcome = notes.outcome(outcome);
    // D4: counted before the log check, so auth off still counts.
    let firewall = firewall_refused(&notes, body);
    if let Some(reason) = crate::security::security_metrics::direct_denial(outcome, body, firewall)
    {
        use crate::security::security_metrics::{DenialReason, DenialRoute, denied};
        // A refusal the rule reclassified answered a code the reason table
        // does not read as a refusal, so it is `other`; the record names the
        // check.
        let reason = if matches!(answered, AuditOutcome::Denied(_)) {
            reason
        } else {
            DenialReason::Other
        };
        denied(DenialRoute::Direct, reason);
    }
    // The web UI's counters move here too, once per call.
    state.meta_mcp.count_call(
        server,
        call.tool.as_deref(),
        &call.who,
        notes.counted(outcome, firewall),
        notes.backend_sample(),
    );
    let Some(log) = state.transparency_log.as_ref() else {
        return answer;
    };
    // The intake takes these whenever the log exists; a call without them
    // cannot be written down, which is answered as a failed write.
    let Some(entry) = call.entry else {
        let lost = "the call was read without its log entry";
        return unwritten(log, server, (call.request_id, answer), &lost);
    };
    // D1-d.1: a failed call has no response hash.
    let response_hash = body.get("result").is_some().then(|| sha256_of(body));
    // MIK-7116.MIN.1: what the gates saw, or the delivered value on a replay.
    let tenants = state.meta_mcp.request_tenants(&entry.arguments);
    let kind = call
        .who
        .credential_kind
        .unwrap_or(crate::security::audit::CredentialKind::None);
    let decision = Box::new(notes.decided(&state.meta_mcp, call.pin.as_ref(), outcome, kind));
    let attribution = notes.attribution(&state.meta_mcp, tenants, body.get("result"));
    let trace_id = trace_id.to_owned();
    let envelope = AuditEnvelope {
        trace_id: Some(trace_id.clone()),
        otel_trace_id: entry.otel_trace_id.clone(),
        outcome,
        who: call.who,
    };
    let (srv, tool, request_hash, otel) = (
        server.to_string(),
        call.tool,
        entry.request_hash,
        entry.otel_trace_id,
    );
    // F20: on the blocking pool under the append bound, so a stalled disk
    // answers 503 instead of pinning a runtime worker.
    let written = log
        .append_bounded(move |log| {
            let key = CorrelationKey::ladder(otel.as_deref(), None, &trace_id);
            let target = InvocationTarget {
                route: InvocationRoute::Direct,
                server: &srv,
                tool: tool.as_deref(),
            };
            log.log_invocation_attributed(
                key,
                &envelope,
                target,
                &request_hash,
                response_hash.as_deref(),
                attribution,
                Some(decision.as_ref()),
            )
        })
        .await;
    match written {
        Ok(()) => answer,
        Err(error) => unwritten(log, server, (call.request_id, answer), &error),
    }
}

/// The answer to a call whose record was not written: withheld when the log
/// is `FailClosed`, else delivered with a warning.
fn unwritten(
    log: &crate::security::TransparencyLogger,
    server: &str,
    (request_id, answer): (Option<RequestId>, Answer),
    error: &dyn std::fmt::Display,
) -> Answer {
    if log.failure_policy() != AuditFailurePolicy::FailClosed {
        tracing::warn!(server, %error, "Transparency log write failed (non-fatal)");
        return answer;
    }
    tracing::error!(server, %error, "direct-route audit write failed; result withheld");
    let error = crate::Error::AuditUnavailable;
    build_http_error_response(
        request_id,
        error.to_rpc_code(),
        error.to_string(),
        StatusCode::SERVICE_UNAVAILABLE,
    )
}

/// `response` carrying what this call staged, recorded when the server
/// takes its body's first chunk under the generation current then, as the
/// meta route's answers are (`emit_http`). `delivers`: the answer as written
/// delivers a result.
fn with_deferred_receipts(
    state: &AppState,
    #[cfg_attr(not(feature = "firewall"), allow(unused_mut))]
    mut response: axum::response::Response,
    delivers: bool,
) -> axum::response::Response {
    #[cfg(feature = "firewall")]
    if state.firewall.is_some() {
        let staged =
            crate::gateway::meta_mcp::invoke::relay::take_staged_now(state.firewall.clone());
        response.extensions_mut().insert(
            crate::gateway::meta_mcp::invoke::relay::DeferredReceipts::new(
                staged,
                delivers,
                Some(std::sync::Arc::clone(&state.live_config)),
            ),
        );
    }
    #[cfg(not(feature = "firewall"))]
    let _ = (state, delivers);
    response
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// D2-T4. One `(status, body)` per D2-c row; codes come from the body.
    #[test]
    fn direct_outcome_table_covers_every_row() {
        let err = |code: i32| json!({"error": {"code": code, "message": "m"}});
        let rows = [
            (200, json!({"result": {"content": []}}), AuditOutcome::Ok),
            (
                200,
                json!({"result": {"isError": true}}),
                AuditOutcome::ToolError,
            ),
            (200, err(-32005), AuditOutcome::Error(-32005)),
            (200, err(-32600), AuditOutcome::Error(-32600)),
            (401, err(-32600), AuditOutcome::Denied(-32600)),
            (403, err(-32600), AuditOutcome::Denied(-32600)),
            (403, err(-32003), AuditOutcome::Denied(-32003)),
            (400, err(-32600), AuditOutcome::Invalid(-32600)),
            (400, err(-32700), AuditOutcome::Invalid(-32700)),
            (404, err(-32001), AuditOutcome::Invalid(-32001)),
            (409, err(409), AuditOutcome::Error(409)),
            (500, err(-32603), AuditOutcome::Error(-32603)),
            (503, err(-32005), AuditOutcome::Error(-32005)),
        ];
        for (status, body, expected) in rows {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(direct_outcome(status, &body), expected, "{status} {body}");
        }
    }
}
