// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's gate: which messages of a client may go on.

use serde_json::{Value, json};

use super::stdio_delivery::StdioAnswer;
use crate::demo::answer::fit;
use crate::demo::check::Demo;
use crate::demo::run::BACKEND;
use crate::error::rpc_codes::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND};
use crate::gateway::meta_mcp_helpers::parse_code_mode_tool_ref;
use crate::protocol::JsonRpcResponse;

/// The longest request id the demo repeats, in bytes as it is sent.
const MAX_ID_BYTES: usize = 1024;

/// What becomes of one message.
pub(super) enum Verdict {
    /// It goes on, and runs these tools of the pack.
    Go(Vec<String>),
    /// A notification the demo has no use for: no answer, no effect.
    Dropped,
    /// Answered with this error; nothing runs.
    Refused(Value),
}

/// Judge `message`. Whatever is not named here is refused.
pub(super) fn judge(demo: &Demo, message: &Value) -> Verdict {
    // Every answer repeats its id, which nothing can shorten.
    if message["id"].to_string().len() > MAX_ID_BYTES {
        let refusal = JsonRpcResponse::error(None, INVALID_REQUEST, "The id is too long.");
        return Verdict::Refused(refusal.to_value_lossy());
    }
    // Without a method it is no request; the dispatch says so and runs nothing.
    let Some(method) = message["method"].as_str() else {
        return Verdict::Go(Vec::new());
    };
    let Some(id) = message.get("id") else {
        let known = ["notifications/initialized", "notifications/cancelled"];
        return if known.contains(&method) {
            Verdict::Go(Vec::new())
        } else {
            Verdict::Dropped
        };
    };
    let (code, what) = match method {
        "initialize" | "ping" | "server/discover" | "tools/list" => {
            return Verdict::Go(Vec::new());
        }
        "tools/call" => match called(demo, &message["params"]) {
            Some(tools) => return Verdict::Go(tools),
            None => (INVALID_PARAMS, "tool"),
        },
        _ => (METHOD_NOT_FOUND, "method"),
    };
    // Only a text or a number can be sent back as an id.
    let id = Some(id).filter(|id| id.is_string() || id.is_number());
    Verdict::Refused(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": format!("This {what} is not part of this demo.") },
    }))
}

/// `answer`, made with `tools`, within the size the demo sends.
pub(super) fn limited(demo: &Demo, tools: &[String], answer: StdioAnswer) -> StdioAnswer {
    let (credits, shorten) = demo.owed(tools);
    answer.changed(|message| fit(message, &credits, shorten))
}

/// The pack's tools that a call would run; `None` when it wants any other.
/// A reference is read by the same parser that later runs it.
fn called(demo: &Demo, params: &Value) -> Option<Vec<String>> {
    let given = &params["arguments"];
    match params["name"].as_str()? {
        "gateway_search" => return Some(Vec::new()),
        "gateway_execute" => {}
        _ => return None,
    }
    let steps = match given["chain"].as_array() {
        Some(chain) => chain.iter().collect(),
        None => vec![given],
    };
    let listed = |step: &Value| {
        let (tool, server) = parse_code_mode_tool_ref(step["tool"].as_str()?);
        (server == Some(BACKEND) && demo.lists(tool)).then(|| tool.to_owned())
    };
    steps.into_iter().map(listed).collect()
}
