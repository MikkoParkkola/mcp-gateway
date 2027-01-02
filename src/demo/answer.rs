// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The size of what the demo tells its client.

use serde_json::{Value, json};

/// The most one message to the client may weigh, in bytes.
pub(crate) const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Whether a service lets its text be shortened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Shorten {
    /// A long answer is cut.
    #[default]
    Allowed,
    /// A long answer is refused whole.
    Forbidden,
}

/// `message`, the finished answer to a `tools/call`, within
/// [`MAX_MESSAGE_BYTES`] as it is sent, apart from the request's own id. A
/// longer one is replaced by a notice with `credits` and the first part of the
/// text. An error stays an error with its code; its `data` is dropped.
///
/// Credits are never shortened: when they alone do not fit, the answer is
/// refused whole, as for [`Shorten::Forbidden`].
pub(crate) fn fit(message: Value, credits: &[&str], shorten: Shorten) -> Value {
    let size = weight(&message);
    if size <= MAX_MESSAGE_BYTES {
        return message;
    }
    let (id, result) = (&message["id"], &message["result"]);
    let error = message.get("error");
    let sizes = format!(
        "this answer makes a message of {} KB, and {} KB is the most this demo sends. \
         Narrow the question, or fetch it in smaller parts.",
        size.div_ceil(1024),
        MAX_MESSAGE_BYTES / 1024
    );
    let kept = protocol_fields(result);
    let answer = |text: &str, failed: bool| {
        if let Some(error) = error {
            let error = json!({ "code": error["code"], "message": text });
            return json!({ "jsonrpc": "2.0", "id": id, "error": error });
        }
        let mut result = kept.clone();
        result["content"] = json!([{ "type": "text", "text": text }]);
        result["isError"] = json!(failed);
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    };
    let refused = || answer(&format!("Answer refused: {sizes}"), true);
    let text = match error {
        Some(error) => error["message"].as_str().unwrap_or_default().to_owned(),
        None => service_text(whole_text(result)),
    };
    if shorten == Shorten::Forbidden || text.is_empty() {
        return refused();
    }
    let cut = |end: usize| {
        let notice = format!(
            "Answer cut: {sizes}\n{}\nFirst part:\n{}",
            credits.join("\n"),
            &text[..end]
        );
        answer(&notice, result["isError"] == true)
    };
    // The longest first part that fits, by halves: more text never weighs
    // less. One longer than the limit cannot fit, so it is not tried.
    // The whole text is one of them: other fields may have been what was long.
    let ends: Vec<usize> = (text.char_indices().map(|(at, _)| at))
        .chain(std::iter::once(text.len()))
        .take_while(|at| *at <= MAX_MESSAGE_BYTES)
        .collect();
    let fitting = ends.partition_point(|end| weight(&cut(*end)) <= MAX_MESSAGE_BYTES);
    fitting
        .checked_sub(1)
        .map_or_else(refused, |last| cut(ends[last]))
}

/// The bytes `message` takes on its way to the client.
fn weight(message: &Value) -> usize {
    message.to_string().len()
}

/// Every text part of `result`, in order.
fn whole_text(result: &Value) -> String {
    let parts = result["content"].as_array().into_iter().flatten();
    let texts: Vec<&str> = parts.filter_map(|part| part["text"].as_str()).collect();
    texts.join("\n")
}

/// The fields of `result` that say how to read it, such as `resultType`: all
/// but the answer itself. Dropped when they alone would take up the room.
fn protocol_fields(result: &Value) -> Value {
    let mut kept = result.as_object().cloned().unwrap_or_default();
    kept.retain(|name, _| !matches!(name.as_str(), "content" | "structuredContent" | "isError"));
    let kept = Value::Object(kept);
    if weight(&kept) > MAX_MESSAGE_BYTES / 4 {
        return json!({});
    }
    kept
}

/// What the services said in `text`. The gateway puts a tool's whole result,
/// or a chain's, into its own text as JSON; the texts inside are the data.
fn service_text(text: String) -> String {
    fn collect(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(object) if object.get("content").is_some_and(Value::is_array) => {
                found.push(whole_text(value));
            }
            Value::Object(object) => object.values().for_each(|inner| collect(inner, found)),
            Value::Array(items) => items.iter().for_each(|inner| collect(inner, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Ok(whole) = serde_json::from_str::<Value>(&text) {
        collect(&whole, &mut found);
    }
    found.retain(|part| !part.is_empty());
    if found.is_empty() {
        text
    } else {
        found.join("\n")
    }
}
