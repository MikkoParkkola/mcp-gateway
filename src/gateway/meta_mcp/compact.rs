// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `meta_mcp.compact_results`: each answer reaches the model once, and small
//! (ADR-031).
//!
//! The ordinary `gateway_invoke` reply prints the tool's whole MCP result, its
//! own text block included, as indented JSON inside another text block. Here
//! the tool's blocks are the reply's blocks. JSON text loses its whitespace
//! and nothing else: it is never parsed and printed again, so key order and
//! every digit of a number stay as the tool sent them.

use serde::de::IgnoredAny;
use serde_json::{Map, Value, json};

use super::{MetaMcp, ResultShape};
use crate::gateway::meta_mcp::invoke::relay::AnswerShape;

impl MetaMcp {
    /// How a synchronous meta-tool reply is presented on this gateway.
    pub(super) fn reply_shape(&self) -> ResultShape {
        if self.compact_results {
            ResultShape::Compact
        } else {
            ResultShape::Wrapped
        }
    }

    /// How an answer to `external_tool` is read back for its receipt: as
    /// delivered, unless it is the printed wrapper.
    pub(crate) fn answer_shape(&self, external_tool: &str) -> AnswerShape {
        match AnswerShape::of(external_tool) {
            AnswerShape::InvokeWrapped if self.compact_results => AnswerShape::Literal,
            shape => shape,
        }
    }
}

/// The compact reply for a meta-tool's `result`.
pub(super) fn reply(result: Value, has_output_schema: bool) -> Value {
    match result {
        Value::Object(result) if result.get("content").is_some_and(Value::is_array) => {
            Value::Object(tool_result(result))
        }
        bare => {
            let mut reply = json!({
                "content": [{ "type": "text", "text": bare.to_string() }],
                "isError": bare.get("isError") == Some(&Value::Bool(true)),
            });
            if has_output_schema {
                reply["structuredContent"] = bare;
            }
            reply
        }
    }
}

/// An MCP tool result with its JSON text made small, and with its structured
/// content in the text only: these meta-tools declare no output schema, so no
/// client can ask for the field by contract.
fn tool_result(mut result: Map<String, Value>) -> Map<String, Value> {
    let structured = result.remove("structuredContent");
    let Some(blocks) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return result;
    };
    let mut said = false;
    for block in &mut *blocks {
        let Some(Value::String(text)) = block.get_mut("text") else {
            continue;
        };
        said |= structured
            .as_ref()
            .is_some_and(|value| serde_json::from_str::<Value>(text).is_ok_and(|t| t == *value));
        if let Some(small) = without_whitespace(text) {
            *text = small;
        }
    }
    if let Some(structured) = structured.filter(|value| !said && !value.is_null()) {
        blocks.push(json!({ "type": "text", "text": structured.to_string() }));
    }
    result
}

/// `text` without the whitespace between its JSON tokens; `None` when it is
/// not a JSON object or array, or already has none.
pub(super) fn without_whitespace(text: &str) -> Option<String> {
    if !text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str::<IgnoredAny>(text).ok()?;
    let (mut in_string, mut escaped) = (false, false);
    let small: String = text
        .chars()
        .filter(|&c| {
            if in_string {
                in_string = escaped || c != '"';
                escaped = c == '\\' && !escaped;
                return true;
            }
            in_string = c == '"';
            !matches!(c, ' ' | '\n' | '\r' | '\t')
        })
        .collect();
    (small.len() < text.len()).then_some(small)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_goes_and_nothing_else_does() {
        let text =
            "{ \"b\" : 12345678901234567890123.4500,\n\t\"a\": [ \"x \\\" y\\\\\", \" { } \" ] }";
        let small = without_whitespace(text).unwrap();
        assert_eq!(
            small,
            "{\"b\":12345678901234567890123.4500,\"a\":[\"x \\\" y\\\\\",\" { } \"]}"
        );
        let read = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        assert_eq!(read(text), read(&small));
        for kept in [
            "plain words",
            "{ not json }",
            "{\"a\":1}",
            "12 ",
            "\"a b\"",
            "",
        ] {
            assert_eq!(without_whitespace(kept), None, "{kept}");
        }
    }

    #[test]
    fn a_result_is_said_once() {
        let value = json!({"id": 7, "name": "a b"});
        let pretty = serde_json::to_string_pretty(&value).unwrap();
        let sent = json!({
            "content": [{"type": "text", "text": pretty}],
            "structuredContent": value, "isError": false, "_trace_id": "t"
        });
        assert_eq!(
            reply(sent, false),
            json!({
                "content": [{"type": "text", "text": "{\"id\":7,\"name\":\"a b\"}"}],
                "isError": false, "_trace_id": "t"
            })
        );
    }

    #[test]
    fn structured_content_the_text_does_not_say_is_added_to_it() {
        let sent = json!({
            "content": [{"type": "text", "text": "One row"}],
            "structuredContent": {"rows": [1]}, "isError": true
        });
        let got = reply(sent, false);
        assert_eq!(got["content"][0]["text"], "One row");
        assert_eq!(got["content"][1]["text"], "{\"rows\":[1]}");
        assert_eq!(got["isError"], true);
        assert!(got.get("structuredContent").is_none());
    }

    #[test]
    fn a_bare_value_is_wrapped_small() {
        let bare = json!({"matches": [{"tool": "a:b"}]});
        let got = reply(bare.clone(), true);
        assert_eq!(
            got["content"][0]["text"],
            "{\"matches\":[{\"tool\":\"a:b\"}]}"
        );
        assert_eq!(got["structuredContent"], bare);
        assert_eq!(got["isError"], false);
        assert!(reply(bare, false).get("structuredContent").is_none());
    }
}
