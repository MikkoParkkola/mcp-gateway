// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a program is told about a call, and what the client is told about a
//! program.

use serde_json::{Value, json};

/// The value a tool answered, out of the JSON-RPC response around it, or the
/// text of its failure.
pub(super) fn of_response(response: &Value) -> Result<Value, String> {
    if let Some(error) = response.get("error") {
        let message = error.get("message").and_then(Value::as_str);
        return Err(message.unwrap_or("the call was refused").to_owned());
    }
    match response.get("result") {
        Some(result) => of_result(result, 0),
        None => Err("the call had no answer".to_owned()),
    }
}

/// Whether a response asks the client something instead of answering.
pub(super) fn is_question(response: &Value) -> bool {
    response
        .get("result")
        .is_some_and(crate::protocol::mrtr::InputRequired::claims_input_required)
}

/// Unwrap a tool result. A `gateway_execute` answer may carry the tool's own
/// result as JSON text, so one result can sit inside another.
fn of_result(result: &Value, depth: usize) -> Result<Value, String> {
    let failed = result.get("isError").and_then(Value::as_bool) == Some(true);
    let blocks = result.get("content").and_then(Value::as_array);
    let texts: Vec<&str> = blocks
        .into_iter()
        .flatten()
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect();
    if let Some(structured) = result.get("structuredContent")
        && !failed
    {
        return Ok(structured.clone());
    }
    let Some(blocks) = blocks else {
        // A bare value, not an MCP result.
        return if failed {
            Err(result.to_string())
        } else {
            Ok(result.clone())
        };
    };
    let text = texts.join("\n");
    if texts.len() == 1
        && let Ok(value) = serde_json::from_str::<Value>(&text)
    {
        if depth < 2 && value.get("content").is_some_and(Value::is_array) {
            return of_result(&value, depth + 1);
        }
        return if failed { Err(text) } else { Ok(value) };
    }
    if failed {
        return Err(if text.is_empty() {
            "the tool reported an error".to_owned()
        } else {
            text
        });
    }
    // Pictures and the like have no text; the program gets the blocks.
    Ok(if texts.len() == blocks.len() {
        Value::String(text)
    } else {
        Value::Array(blocks.clone())
    })
}

/// A program that did not finish, as a tool error the model reads.
pub(super) fn failed(error: &str, printed: &str, done: &[String], kit: Option<&str>) -> Value {
    use std::fmt::Write as _;
    let mut text = match kit {
        Some(kit) => format!("The kit '{kit}' failed: {error}"),
        None => format!("The program failed: {error}"),
    };
    if !printed.is_empty() {
        let _ = write!(text, "\nPrinted before that:\n{}", printed.trim_end());
    }
    if !done.is_empty() {
        const SHOWN: usize = 20;
        let more = done.len().saturating_sub(SHOWN);
        let _ = write!(
            text,
            "\nCalls that had finished, and are not undone: {}",
            done[..done.len().min(SHOWN)].join(", ")
        );
        if more > 0 {
            let _ = write!(text, " and {more} more");
        }
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_read_out_of_every_wrapping() {
        let payload = json!({"id": 5, "tags": ["a"]});
        let text = |v: &Value| json!({"content": [{"type": "text", "text": v.to_string()}]});
        let native = text(&payload);
        for result in [
            native.clone(),
            text(&native),
            json!({"content": [{"type": "text", "text": "x"}], "structuredContent": payload}),
            text(&json!({"content": [], "structuredContent": payload, "_trace_id": "t"})),
            payload.clone(),
        ] {
            assert_eq!(
                of_response(&json!({"result": result})),
                Ok(payload.clone()),
                "{result}"
            );
        }
        let words = json!({"content": [{"type": "text", "text": "just words"}]});
        assert_eq!(
            of_response(&json!({"result": words})),
            Ok(json!("just words"))
        );
    }

    #[test]
    fn a_failure_is_read_out_of_every_wrapping() {
        let failure = json!({"content": [{"type": "text", "text": "no such id"}], "isError": true});
        let wrapped = json!({
            "content": [{"type": "text", "text": failure.to_string()}],
            "isError": true
        });
        for result in [failure, wrapped] {
            let got = of_response(&json!({"result": result}));
            assert_eq!(got, Err("no such id".to_owned()));
        }
        let refused = json!({"error": {"code": -32600, "message": "not allowed"}});
        assert_eq!(of_response(&refused), Err("not allowed".to_owned()));
    }
}
