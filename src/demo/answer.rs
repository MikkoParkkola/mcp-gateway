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
/// text.
///
/// Credits are never shortened: when they alone do not fit, the answer is
/// refused whole, as for [`Shorten::Forbidden`].
pub(crate) fn fit(message: Value, credits: &[&str], shorten: Shorten) -> Value {
    let size = weight(&message);
    if size <= MAX_MESSAGE_BYTES {
        return message;
    }
    let (id, result) = (&message["id"], &message["result"]);
    let sizes = format!(
        "the service's text makes a message of {} KB, and {} KB is the most this demo sends. \
         Narrow the question, or fetch it in smaller parts.",
        size.div_ceil(1024),
        MAX_MESSAGE_BYTES / 1024
    );
    let refused = || answer(id, &format!("Answer refused: {sizes}"), true);
    let text = whole_text(result);
    if shorten == Shorten::Forbidden || text.is_empty() {
        return refused();
    }
    let cut = |end: usize| {
        let notice = format!(
            "Answer cut: {sizes}\n{}\nFirst part:\n{}",
            credits.join("\n"),
            &text[..end]
        );
        answer(id, &notice, result["isError"] == true)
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

fn answer(id: &Value, text: &str, failed: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": failed },
    })
}
