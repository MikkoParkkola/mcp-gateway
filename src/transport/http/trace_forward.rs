// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The W3C trace headers an HTTP send carries: none unless derived from the
//! caller's own `_meta` for this one attempt
//! ([`onward_for_attempt`](crate::protocol::trace::onward_for_attempt)).

use reqwest::header::{HeaderMap, HeaderValue};

use crate::protocol::JsonRpcRequest;
use crate::protocol::trace::{Onward, onward_for_attempt};

/// The trace headers this gateway owns on the wire.
const TRACE_HEADERS: [&str; 3] = ["traceparent", "tracestate", "baggage"];

/// Remove every trace header, whoever set it: an operator's static header, a
/// call's own, or a lender's. The last mutation of every header build, so a
/// configured value never reaches a backend on an untraced call.
pub(super) fn clear(headers: &mut HeaderMap) {
    for name in TRACE_HEADERS {
        headers.remove(name);
    }
}

/// The last writer on a send carrying caller params: clear, then install this
/// attempt's pair, the same value its `_meta` carries.
pub(super) fn install(headers: &mut HeaderMap, onward: Option<&Onward>) {
    clear(headers);
    let Some(onward) = onward else {
        return;
    };
    // Both values passed the W3C grammar (visible ASCII, space and tab), so
    // they are valid header values; a failure would drop, never send, them.
    if let Ok(value) = HeaderValue::from_str(&onward.traceparent) {
        headers.insert("traceparent", value);
    }
    if let Some(value) = onward
        .tracestate
        .as_deref()
        .and_then(|state| HeaderValue::from_str(state).ok())
    {
        headers.insert("tracestate", value);
    }
}

/// This attempt's request (a rewritten copy only when the caller's `_meta`
/// held a trace key) and its pair. `request` itself is never changed, so a
/// resend derives again from the caller's original parent.
pub(super) fn attempt(request: &JsonRpcRequest) -> (Option<JsonRpcRequest>, Option<Onward>) {
    let (params, onward) = onward_for_attempt(request.params.as_ref());
    let copy = params.map(|params| JsonRpcRequest {
        jsonrpc: request.jsonrpc.clone(),
        id: request.id.clone(),
        method: request.method.clone(),
        params: Some(params),
    });
    (copy, onward)
}
