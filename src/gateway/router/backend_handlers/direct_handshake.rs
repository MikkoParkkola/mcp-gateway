// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an old client's `initialize` or `ping` is answered from a modern
//! server's `server/discover`. The answer is built here and leaves as a
//! forwarded one does, through the same scans.

use serde_json::{Map, Value, json};

use crate::backend::OldClientMethod;
use crate::gateway::meta_mcp_helpers::extract_client_version;
use crate::protocol::era::names_a_modern_version;
use crate::protocol::meta::KEY_SERVER_INFO;
use crate::protocol::{JsonRpcResponse, negotiate_version};

/// The capabilities this route can serve an old client when the server has
/// them. Not `logging` or resource subscriptions, whose methods 2026-07-28
/// removed, and no extension, which an old client cannot speak.
const SERVED: [&str; 4] = ["completions", "prompts", "resources", "tools"];

/// Turn the answer to `server/discover` into the answer to `method`. A refusal
/// stays as the server sent it.
pub(super) fn answer(
    method: OldClientMethod,
    server: &str,
    params: Option<&Value>,
    mut discovery: JsonRpcResponse,
) -> crate::Result<JsonRpcResponse> {
    if discovery.error.is_some() {
        return Ok(discovery);
    }
    // The rule the era verdict uses: an object that names no modern revision
    // is no sign that the server is well.
    let Some(document) = discovery.result.take().filter(names_a_modern_version) else {
        return Err(crate::Error::Protocol(format!(
            "backend '{server}' answered server/discover with no document"
        )));
    };
    discovery.result = Some(match method {
        OldClientMethod::Ping => json!({}),
        OldClientMethod::Initialize => initialize_result(server, params, &document),
    });
    Ok(discovery)
}

/// The version is settled between the client and the gateway, which speaks to
/// both sides: the server's own list names no revision the client has.
fn initialize_result(server: &str, params: Option<&Value>, document: &Value) -> Value {
    // Presence alone: a flag such as `listChanged` promises a notice that this
    // route has no stream to send on.
    let capabilities: Map<String, Value> = SERVED
        .into_iter()
        .filter(|name| {
            document
                .get("capabilities")
                .and_then(|offered| offered.get(name))
                .is_some_and(Value::is_object)
        })
        .map(|name| (name.to_owned(), json!({})))
        .collect();
    let info = document
        .get("_meta")
        .and_then(|meta| meta.get(KEY_SERVER_INFO));
    let named = |field: &str| {
        info.and_then(|info| info.get(field))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let mut result = json!({
        "protocolVersion": negotiate_version(extract_client_version(params)),
        "capabilities": capabilities,
        "serverInfo": {
            "name": named("name").unwrap_or(server),
            "version": named("version").unwrap_or("unknown"),
        },
    });
    if let Some(instructions) = document.get("instructions").and_then(Value::as_str) {
        result["instructions"] = json!(instructions);
    }
    result
}
