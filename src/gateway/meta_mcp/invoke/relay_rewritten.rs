// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A wrapper the gateway's own final pass rewrote, read as the caller reads
//! it, and the staged receipt kept to that text.

use serde_json::Value;

use super::super::{RELAY_STAGED, Receipt};
use crate::security::firewall::json_literal::{closing_quote, escape_at};
use crate::security::firewall::{DeliveryDigest, Firewall};

/// The single staged receipt kept to a wrapper the gateway's own
/// final pass rewrote, read as the caller reads it. The staged receipt is the
/// backend's value, decoded, without the gateway's members; keeping it to the
/// delivered text removes what the rewrite took out. Dropped and counted when
/// the text is over the bound plans are kept against.
pub(super) fn keep_to_rewritten(fw: &Firewall, receipts: &mut Vec<Receipt>, text: &str) {
    let [one] = receipts.as_mut_slice() else {
        return;
    };
    match kept_to_rewritten(fw, std::mem::take(&mut one.digest), one.step, text) {
        Some(kept) => one.digest = kept,
        None => receipts.clear(),
    }
}

/// [`keep_to_rewritten`] for one digest; `None` when the text is over the
/// bound.
pub(super) fn kept_to_rewritten(
    fw: &Firewall,
    digest: DeliveryDigest,
    step: Option<u32>,
    text: &str,
) -> Option<DeliveryDigest> {
    // Field by field when that fits the bound, else the whole text as one
    // leaf, as before the fields were read.
    let read = rewritten_answer(text);
    let flat = Value::String(unescape(text));
    let staged = RELAY_STAGED.try_with(|s| fw.delivered_preferring(&read, &flat, Some(s)));
    let delivered = staged.unwrap_or_else(|_| fw.delivered_preferring(&read, &flat, None))?;
    Some(fw.retain_delivered(digest, &delivered, step))
}

/// A rewritten wrapper as the caller reads it, member by
/// member. The pretty print puts every scalar on its own line and a JSON
/// string never holds a raw newline, so each line's string literals are read
/// escape-aware and unescaped: a literal whose closing quote is gone runs to
/// the line's end, and the line is also read from its end, so a damaged key
/// does not take the value beside it. Values come first, then keys. The
/// literals together are never longer than the wrapper, so the answer is
/// bounded as the whole wrapper text was.
pub(super) fn rewritten_answer(text: &str) -> Value {
    let (mut values, mut keys) = (Vec::new(), serde_json::Map::new());
    for (literal, key) in text.lines().flat_map(line_literals) {
        if key {
            keys.insert(literal, Value::Null);
        } else {
            values.push(Value::String(literal));
        }
    }
    values.push(Value::Object(keys));
    Value::Array(values)
}

/// The string literals on one line of a pretty print, unescaped, each with
/// whether it is a key (a `:` follows it).
pub(super) fn line_literals(line: &str) -> Vec<(String, bool)> {
    // The value a member line ends with is read first, from its end, so a
    // damaged key before it cannot take it; the forward scan then reads only
    // what lies before that value's opening quote. The two never overlap, so
    // a line's literals never hold more text than the line.
    let tail = line.trim_end().trim_end_matches(',');
    let last = tail
        .strip_suffix('"')
        .and_then(|body| last_open_quote(body).map(|open| (open, &body[open + 1..])));
    let scan = last.map_or(line, |(open, _)| &line[..open]);
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(open) = scan[at..].find('"') {
        let start = at + open + 1;
        let close = closing_quote(&scan[start..]).map(|c| start + c);
        let (raw, next) = close.map_or((&scan[start..], scan.len()), |c| (&scan[start..c], c + 1));
        out.push((unescape(raw), scan[next..].trim_start().starts_with(':')));
        at = next;
    }
    if let Some((_, value)) = last {
        out.push((unescape(value), false));
    }
    out
}

/// The byte offset of the last `"` in `body` that no backslash escapes.
fn last_open_quote(body: &str) -> Option<usize> {
    body.match_indices('"').map(|(i, _)| i).rev().find(|&i| {
        let slashes = body[..i].bytes().rev().take_while(|&b| b == b'\\').count();
        slashes % 2 == 0
    })
}

/// The text of a JSON print as a caller reads it: each string escape
/// decoded, a malformed escape or an unpaired surrogate kept as written.
pub(super) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let escape = &rest[at..];
        let (decoded, used) = escape_at(escape);
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&escape[..used]),
        }
        rest = &escape[used..];
    }
    out.push_str(rest);
    out
}
