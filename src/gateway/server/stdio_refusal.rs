// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Admission and refusal for the stdio read loop, none of which may wait:
//! the reader that calls them is the only thing that reads EOF and cancels.

use crate::error::rpc_codes::{INVALID_REQUEST, PARSE_ERROR};
use crate::gateway::outbound::OutboundFrame;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tracing::warn;

/// The read loop's log target, kept for the lines that moved here from it.
const LOOP_TARGET: &str = "mcp_gateway::gateway::server::stdio_loop";

/// Take a slot for one accepted stdio request, or refuse.
///
/// Deliberately not `async`. The read loop is the only thing that can deliver
/// a bridged reply, so a wait here is woken only by work that is itself
/// waiting on this loop — the deadlock the concurrent-dispatch package exists
/// to remove, relocated from the first request to the cap-plus-first. A
/// synchronous signature makes "the reader never parks on admission" a
/// property of the type rather than of review.
pub(super) fn admit_stdio_request(
    inflight: &Arc<tokio::sync::Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    Arc::clone(inflight).try_acquire_owned().ok()
}

/// The refusal a saturated gateway owes the client, or `None` when the frame
/// is a notification: no id means nothing to answer, and answering anyway is a
/// protocol violation the client cannot correlate.
pub(super) fn stdio_busy_response(request: &serde_json::Value) -> Option<serde_json::Value> {
    let id = request.get("id").filter(|id| !id.is_null())?.clone();
    Some(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": "server busy: too many stdio requests in flight, retry this request"
        }
    }))
}

/// The refusal a saturated gateway owes a batch (JSON-RPC 2.0 §6), or `None`
/// when no element can be answered. An empty batch is one invalid-request
/// error; an element with an id is refused busy; a well-formed notification
/// gets nothing; any other element is an invalid request.
pub(super) fn stdio_busy_batch_response(batch: &serde_json::Value) -> Option<serde_json::Value> {
    let invalid = || {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": INVALID_REQUEST, "message": "Invalid Request"}
        })
    };
    let items = batch.as_array()?;
    if items.is_empty() {
        return Some(invalid());
    }
    let answers: Vec<serde_json::Value> = items
        .iter()
        .filter_map(|item| {
            if !item.is_object() {
                return Some(invalid());
            }
            // An id a response can echo (JSON-RPC 2.0 §4) is refused busy; any
            // other id makes the element an invalid request.
            match item.get("id") {
                Some(id) if id.is_string() || id.is_number() => {
                    return stdio_busy_response(item);
                }
                Some(id) if !id.is_null() => return Some(invalid()),
                _ => {}
            }
            // No id: a well-formed notification is not answered; anything
            // else is an invalid request, and the client is owed that.
            let notification = item.get("jsonrpc").and_then(serde_json::Value::as_str)
                == Some("2.0")
                && item.get("method").is_some_and(serde_json::Value::is_string);
            (!notification).then(invalid)
        })
        .collect();
    (!answers.is_empty()).then_some(serde_json::Value::Array(answers))
}

/// Answer a line that is not JSON.
pub(super) fn answer_parse_error(writer: &Sender<OutboundFrame>, e: &serde_json::Error) {
    // `try_send`: the reader never waits for stdout
    // room, or a client that stops reading parks it before EOF.
    // A full queue drops the answer, as for the busy refusal;
    // it has no id, so the client could not match it anyway.
    let parse_error = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {"code": PARSE_ERROR, "message": format!("Parse error: {e}")}
    });
    if writer
        .try_send(OutboundFrame::gateway_stdio(parse_error))
        .is_err()
    {
        warn!(target: LOOP_TARGET, "stdio: a parse error could not be queued, dropped");
    }
}

/// Refuse a batch the in-flight cap has no slot for.
pub(super) fn refuse_busy_batch(writer: &Sender<OutboundFrame>, request: &serde_json::Value) {
    warn!(target: LOOP_TARGET, "stdio: refusing a batch, too many requests already in flight");
    if let Some(refusal) = stdio_busy_batch_response(request)
        && writer
            .try_send(OutboundFrame::gateway_stdio(refusal))
            .is_err()
    {
        warn!(
            target: LOOP_TARGET,
            "stdio: the batch refusal itself could not be queued, ids unanswered"
        );
    }
}

/// Refuse a single request the in-flight cap has no slot for.
pub(super) fn refuse_busy(writer: &Sender<OutboundFrame>, request: &serde_json::Value) {
    warn!(target: LOOP_TARGET, "stdio: refusing a request, too many already in flight");
    if let Some(refusal) = stdio_busy_response(request) {
        // `try_send`, not `send`: the refusal exists to avoid
        // parking the reader, and awaiting a full stdout queue
        // parks it just the same. A queue with no room is
        // already telling the client to slow down.
        if writer
            .try_send(OutboundFrame::gateway_stdio(refusal))
            .is_err()
        {
            // Dropped, not buffered: any wait here is the
            // parked reader again. Logged because the client
            // is then holding an id that will never be
            // answered, and the drop is the only record of
            // why.
            warn!(
                target: LOOP_TARGET,
                "stdio: the refusal itself could not be queued, id unanswered"
            );
        }
    }
}
