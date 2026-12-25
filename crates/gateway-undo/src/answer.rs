// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a tool's answer: the payload inside the MCP envelope, and whether
//! an item is there.

use serde_json::Value;

use crate::door::Reply;
use crate::rule::Is;
use crate::value;

/// What a read says about an item.
#[derive(Clone, PartialEq)]
pub enum Sight {
    /// It is there, and this is its state.
    Here(Value),
    /// It is not there.
    Absent,
    /// The read failed: nothing is known.
    Unknown(String),
    /// The product says it may not be seen. Some say so of an item that is
    /// gone, so it counts as gone only where the asker saw it just before and
    /// then removed it.
    Hidden(String),
}

/// The payload of a tool's answer: its structured content, the JSON in its
/// one text, or that text. A bare value is its own payload.
pub fn payload(answer: &Value) -> Value {
    let Some(map) = answer.as_object() else {
        return answer.clone();
    };
    if let Some(structured) = map.get("structuredContent").filter(|v| !v.is_null()) {
        return unwrap_list(structured);
    }
    let Some(content) = map.get("content").and_then(Value::as_array) else {
        return answer.clone();
    };
    // Only an MCP envelope: an item may have a field called `content`.
    if !content
        .iter()
        .all(|part| part.get("type").and_then(Value::as_str).is_some())
    {
        return answer.clone();
    }
    let texts: Vec<&str> = content
        .iter()
        .filter_map(|part| part.get("text").and_then(Value::as_str))
        .collect();
    match texts.as_slice() {
        [] => Value::Null,
        [text] => parse(text),
        many => Value::Array(many.iter().map(|text| parse(text)).collect()),
    }
}

/// A server that must answer with an object wraps a list as `items` or
/// `result`: read through it.
fn unwrap_list(structured: &Value) -> Value {
    if let Some(map) = structured.as_object()
        && map.len() == 1
        && let Some(inner) = map.get("items").or_else(|| map.get("result"))
    {
        return inner.clone();
    }
    structured.clone()
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
}

/// Whether a tool's answer says the call failed.
pub fn says_failed(answer: &Value) -> bool {
    answer.get("isError").and_then(Value::as_bool) == Some(true)
}

/// The words of a failed answer.
pub fn words(answer: &Value) -> String {
    match payload(answer) {
        Value::String(text) => text,
        other => other.to_string(),
    }
}

/// What the reply to a read says. `gone` is how the product shows an item it
/// has removed but still answers for.
pub fn sight(reply: &Reply, gone: Option<&Is>) -> Sight {
    match reply {
        Reply::Answer(answer) if says_failed(answer) => failed(&words(answer), None),
        Reply::Answer(answer) => {
            let item = payload(answer);
            if gone.is_some_and(|g| {
                // Null is also "the answer has no such field".
                value::same(
                    &value::at(&item, &g.path).unwrap_or(Value::Null),
                    &g.is,
                    false,
                )
            }) {
                return Sight::Absent;
            }
            // Some servers answer a missing item with a sentence, not an
            // error. A sentence is no item.
            match &item {
                Value::String(text) if says_missing(text) => Sight::Absent,
                Value::Object(map)
                    if map.len() <= 3
                        && map
                            .get("error")
                            .or_else(|| map.get("message"))
                            .and_then(Value::as_str)
                            .is_some_and(says_missing) =>
                {
                    Sight::Absent
                }
                _ => Sight::Here(item),
            }
        }
        Reply::Error { message, status } => failed(message, *status),
        Reply::NotSent(why) | Reply::Lost(why) => Sight::Unknown(why.clone()),
    }
}

fn failed(message: &str, status: Option<u16>) -> Sight {
    if matches!(status, Some(404 | 410)) || (status.is_none() && says_missing(message)) {
        Sight::Absent
    } else if status == Some(403) || (status.is_none() && says_forbidden(message)) {
        Sight::Hidden(short(message))
    } else {
        Sight::Unknown(short(message))
    }
}

/// Whether a product's words say the item does not exist.
fn says_missing(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    if text.contains("tool not found") || text.contains("unknown tool") {
        return false;
    }
    [
        "not found",
        "not_found",
        "does not exist",
        "doesn't exist",
        "no such",
        "notfound",
    ]
    .iter()
    .any(|words| text.contains(words))
        || has_word(&text, "404")
        || has_word(&text, "410")
}

fn says_forbidden(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    has_word(&text, "403") || has_word(&text, "forbidden")
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == word)
}

/// The first line of a message, cut to a size fit for a report.
pub fn short(message: &str) -> String {
    let line = message.lines().next().unwrap_or("").trim();
    if line.chars().count() <= 160 {
        line.to_owned()
    } else {
        format!("{}...", line.chars().take(157).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(body: &str) -> Value {
        json!({"content": [{"type": "text", "text": body}]})
    }

    #[test]
    fn the_payload_is_found_in_each_envelope() {
        assert_eq!(payload(&text("{\"id\": 1}")), json!({"id": 1}));
        assert_eq!(payload(&text("done")), json!("done"));
        assert_eq!(
            payload(&json!({"structuredContent": {"items": [1]}})),
            json!([1])
        );
        assert_eq!(payload(&json!({"id": 3})), json!({"id": 3}));
        assert_eq!(
            payload(&json!({"content": "body text"})),
            json!({"content": "body text"})
        );
    }

    #[test]
    fn a_missing_item_is_absent_and_a_failure_is_unknown() {
        let error = |message: &str, status| {
            sight(
                &Reply::Error {
                    message: message.to_owned(),
                    status,
                },
                None,
            )
        };
        assert!(error("nope", Some(404)) == Sight::Absent);
        assert!(error("API returned 404 Not Found: {}", None) == Sight::Absent);
        assert!(matches!(error("x not found", Some(500)), Sight::Unknown(_)));
        assert!(matches!(
            error("Tool not found: get_issue", None),
            Sight::Unknown(_)
        ));
        assert!(matches!(
            sight(&Reply::Lost("timeout".into()), None),
            Sight::Unknown(_)
        ));
        assert!(sight(&Reply::Answer(text("Item 4 does not exist")), None) == Sight::Absent);
    }

    #[test]
    fn a_soft_deleted_item_is_absent() {
        let gone = Is {
            path: "state".into(),
            is: json!("closed"),
        };
        let reply = Reply::Answer(text("{\"state\": \"closed\"}"));
        assert!(sight(&reply, Some(&gone)) == Sight::Absent);
        assert!(matches!(sight(&reply, None), Sight::Here(_)));
    }
}
