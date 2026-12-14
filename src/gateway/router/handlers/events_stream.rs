// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The HTTP arm of `events/stream`: the request's caller and headers handed
//! to the hub, and what the hub borrows back for as long as the stream is
//! open: the caller's live view and the egress judge.

use std::collections::HashSet;
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::Value;

use crate::error::rpc_codes::INTERNAL_ERROR;
use crate::events::{EventsHub, Judged, RpcError, StreamGate, StreamOpen};
use crate::gateway::auth::live::HeldCredential;
use crate::gateway::outbound::{StreamJudge, sse_data};
use crate::gateway::router::AppState;
use crate::gateway::streaming::ViewSubject;
use crate::protocol::era::HEADER_MISMATCH;
use crate::protocol::{JsonRpcResponse, RequestId};
use crate::security::tenant_reads::ReadAttribution;

/// What an open stream asks the router: the credential and identities the
/// request carried, resolved again each time, and the request's judge.
struct Gate {
    state: Arc<AppState>,
    hub: Arc<EventsHub>,
    credential: Option<HeldCredential>,
    subject: ViewSubject,
    session_id: String,
    judge: StreamJudge,
}

#[async_trait::async_trait]
impl StreamGate for Gate {
    async fn visible(&self) -> Option<HashSet<String>> {
        crate::gateway::router::view_judge::live_backends(
            &self.state,
            (self.credential.as_ref(), &self.subject),
            &self.session_id,
            self.hub.scope_backends(),
        )
        .await
    }

    async fn judge(&self, frame: Value, hidden: Option<ReadAttribution>) -> Option<Judged> {
        let judged = self.judge.judge_frame(frame, hidden.as_ref())?;
        let recorded = self.judge.record(judged).await;
        if recorded.is_withheld() {
            return None;
        }
        // Committed as it is handed to the transport, never earlier.
        Some(Judged(Box::new(move || sse_data(&recorded))))
    }

    async fn admits(&self, frame: Value, hidden: Option<ReadAttribution>) -> bool {
        // Judged and dropped unwritten: no record, and nothing committed.
        self.judge.judge_frame(frame, hidden.as_ref()).is_some()
    }
}

/// The request's `Mcp-Param-*` headers, as sent.
fn param_headers(headers: &axum::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| crate::protocol::param_headers::is_param_header(name.as_str()))
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.as_str().to_owned(), value)
        })
        .collect()
}

/// A refusal as plain JSON: never a stream, whatever the client accepts.
fn refuse(id: RequestId, error: RpcError, session_id: &str) -> axum::response::Response {
    let status = if error.code == HEADER_MISMATCH {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let rpc = match error.data {
        Some(data) => JsonRpcResponse::error_with_data(Some(id), error.code, error.message, data),
        None => JsonRpcResponse::error(Some(id), error.code, error.message),
    };
    let mut response = crate::gateway::router::helpers::build_response(rpc, session_id, status);
    response
        .extensions_mut()
        .insert(crate::gateway::streaming::Unframed);
    response
}

/// Serve one `events/stream`: a refusal as JSON, or the stream's response.
/// `read` is the request's read guard and reader key, which its judge is
/// built from. Only reached while events are on.
pub(in crate::gateway::router::handlers) async fn serve(
    state: &Arc<AppState>,
    intake: &super::super::dispatch_intake::Intake<'_>,
    id: RequestId,
    invoke_scope: crate::gateway::meta_mcp::InvokeScope<'_>,
    (read_guard, read_key): (Option<Arc<crate::gateway::outbound::Guard>>, Option<String>),
) -> axum::response::Response {
    let session_id = intake.session_id.as_str();
    let Some(hub) = state.meta_mcp.events().map(Arc::clone) else {
        return refuse(id, RpcError::method_not_found(), session_id);
    };
    let hub = &hub;
    let judge = state.meta_mcp.stream_judge(read_guard, read_key.clone());
    let caller = match super::request_caller(state, hub, intake, invoke_scope, read_key) {
        Ok(caller) => caller,
        Err(why) => {
            let rpc = JsonRpcResponse::error(Some(id), INTERNAL_ERROR, why);
            let mut response =
                crate::gateway::router::helpers::build_response(rpc, session_id, StatusCode::OK);
            // Plain JSON like every other refusal here, never framed as SSE.
            response
                .extensions_mut()
                .insert(crate::gateway::streaming::Unframed);
            return response;
        }
    };
    let open = StreamOpen {
        id: serde_json::to_value(&id).unwrap_or(Value::Null),
        params: intake.params().cloned(),
        param_headers: param_headers(&intake.headers),
    };
    let gate = Arc::new(Gate {
        state: Arc::clone(state),
        hub: Arc::clone(hub),
        credential: crate::gateway::auth::live::held_credential(&intake.headers),
        subject: intake.view_subject(),
        session_id: session_id.to_owned(),
        judge,
    });
    let stop = state.subscriptions.stopped();
    match hub.open_stream(caller, open, gate, stop).await {
        Ok(opened) => crate::gateway::streaming::events_stream_response(opened),
        Err(refusal) => refuse(id, refusal, session_id),
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "events_stream_tests.rs"]
mod tests;
