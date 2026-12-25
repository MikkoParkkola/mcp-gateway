// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The MCP server behind every gateway: small, stateless and predictable.
//!
//! `--stdio` speaks the same protocol over standard input and output, for a
//! gateway that starts its servers itself.
//!
//! - `echo` returns its arguments; `lookup` is the same tool declared
//!   read-only, which lets a gateway cache its answers.
//! - `blob` returns `bytes` of text, `wait` answers after `ms`, `fail` answers
//!   with a tool error.

use std::fmt::Write as _;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::options::Options;

/// Revisions the server speaks; an unknown one is answered with the newest.
const REVISIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
/// The largest answer `blob` makes and the longest `wait` waits.
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WAIT_MS: u64 = 60_000;

/// Serves until killed.
pub fn run(options: &Options) -> Result<(), String> {
    let listen = options
        .text("listen")
        .unwrap_or("127.0.0.1:29001")
        .to_owned();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(options.number("threads", 2)?)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    if options.text("stdio") == Some("yes") {
        return runtime.block_on(over_stdio());
    }
    runtime.block_on(async {
        let app = Router::new()
            .route(
                "/mcp",
                post(answer)
                    .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                    .delete(|| async { StatusCode::OK }),
            )
            .route("/health", get(|| async { "ok" }));
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .map_err(|e| format!("{listen}: {e}"))?;
        axum::serve(
            axum::serve::ListenerExt::tap_io(listener, |stream| {
                let _ = stream.set_nodelay(true);
            }),
            app,
        )
        .await
        .map_err(|e| e.to_string())
    })
}

/// One JSON message a line, answered in order.
async fn over_stdio() -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        if let Ok(Some(mut reply)) = reply_to(line.as_bytes()).await {
            reply.push('\n');
            let sent = out.write_all(reply.as_bytes()).await;
            sent.map_err(|e| e.to_string())?;
            out.flush().await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

async fn answer(body: Bytes) -> Response {
    match reply_to(&body).await {
        Err(()) => StatusCode::BAD_REQUEST.into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Ok(Some(reply)) => ([(header::CONTENT_TYPE, "application/json")], reply).into_response(),
    }
}

/// The reply to one message; none to a notification, and an error to a body
/// that is not JSON.
async fn reply_to(message: &[u8]) -> Result<Option<String>, ()> {
    let request: Value = serde_json::from_slice(message).map_err(|_| ())?;
    let Some(id) = request.get("id").filter(|id| !id.is_null()) else {
        return Ok(None);
    };
    let params = &request["params"];
    let outcome = match request["method"].as_str().unwrap_or_default() {
        "initialize" => Ok(initialize(params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => call(params).await,
        method => Err(json!({"code": -32601, "message": format!("no method {method}")})),
    };
    let reply = match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    };
    Ok(Some(reply.to_string()))
}

fn initialize(params: &Value) -> Value {
    let asked = params["protocolVersion"].as_str().unwrap_or_default();
    let spoken = REVISIONS.iter().find(|known| **known == asked);
    json!({
        "protocolVersion": spoken.unwrap_or(&REVISIONS[0]),
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "race-tool", "version": env!("CARGO_PKG_VERSION")},
    })
}

fn tools() -> Value {
    let text = json!({"type": "object", "properties": {"text": {"type": "string"}}});
    let number = |name: &str| {
        json!({"type": "object", "properties": {
            name: {"type": "integer"}, "text": {"type": "string"}
        }, "required": [name]})
    };
    json!([
        {"name": "echo", "description": "Returns its arguments.", "inputSchema": text},
        {"name": "lookup", "description": "Returns its arguments; changes nothing.",
         "inputSchema": text, "annotations": {"readOnlyHint": true}},
        {"name": "blob", "description": "Returns that many bytes of text.",
         "inputSchema": number("bytes")},
        {"name": "wait", "description": "Answers after that many milliseconds.",
         "inputSchema": number("ms")},
        {"name": "fail", "description": "Always answers with a tool error.",
         "inputSchema": text},
    ])
}

async fn call(params: &Value) -> Result<Value, Value> {
    let arguments = &params["arguments"];
    let mut text = arguments.to_string();
    let mut failed = false;
    match params["name"].as_str().unwrap_or_default() {
        "echo" | "lookup" => {}
        "fail" => failed = true,
        "wait" => {
            let ms = arguments["ms"].as_u64().unwrap_or(0).min(MAX_WAIT_MS);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        "blob" => {
            let bytes = arguments["bytes"].as_u64().unwrap_or(0).min(MAX_BYTES);
            fill(&mut text, usize::try_from(bytes).unwrap_or(0));
        }
        name => return Err(json!({"code": -32602, "message": format!("no tool {name}")})),
    }
    let mut result = json!({"content": [{"type": "text", "text": text}]});
    if failed {
        result["isError"] = Value::Bool(true);
    }
    Ok(result)
}

/// Pads `text` to `bytes` with lines that look like a listing, not one letter
/// repeated: a scanner does realistic work on them.
fn fill(text: &mut String, bytes: usize) {
    let mut row = 0_u32;
    while text.len() < bytes {
        let _ = write!(
            text,
            "\n{row}: src/module_{}/file_{row}.rs line {} value={}",
            row % 17,
            row * 31 % 997,
            row.wrapping_mul(2_654_435_761)
        );
        row += 1;
    }
    text.truncate(bytes.max(1));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn echo_returns_the_arguments_it_was_given() {
        let params = json!({"name": "echo", "arguments": {"text": "race-1"}});
        let result = call(&params).await.unwrap();
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("race-1")
        );
        assert!(result.get("isError").is_none());
    }

    #[tokio::test]
    async fn a_notification_gets_no_reply_and_a_broken_message_is_refused() {
        let note = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(reply_to(note).await, Ok(None));
        assert_eq!(reply_to(b"{").await, Err(()));
        let ping = br#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#;
        assert!(reply_to(ping).await.unwrap().unwrap().contains(r#""id":4"#));
    }

    #[tokio::test]
    async fn blob_answers_with_the_size_asked_for_and_the_callers_text() {
        let params = json!({"name": "blob", "arguments": {"bytes": 5000, "text": "race-2"}});
        let result = call(&params).await.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(text.len(), 5000);
        assert!(text.contains("race-2"));
    }

    #[tokio::test]
    async fn fail_is_a_tool_error_and_an_unknown_tool_is_a_protocol_error() {
        let failed = call(&json!({"name": "fail", "arguments": {}}))
            .await
            .unwrap();
        assert_eq!(failed["isError"], true);
        assert!(call(&json!({"name": "none"})).await.is_err());
    }
}
