// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Text sanitization for generated YAML.
//!
//! Single responsibility: escape values into safe YAML scalars and scrub
//! tool descriptions of prompt-injection payloads at import time.

use serde_json::Value;

use crate::yaml::double_quoted;
use crate::{Error, Result};

/// Emit `value` as a YAML scalar that reads back as `value`: plain when it
/// holds only a few harmless characters and parses to itself, as ordinary
/// addresses and paths do, and double-quoted otherwise.
pub(crate) fn yaml_scalar(value: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || " /:._-{},()".contains(c);
    // The parser has the last word: `null`, `123` or `a: b` is no plain text.
    let plain = value.chars().all(safe)
        && crate::yaml::from_str::<serde_json::Value>(value).is_ok_and(|read| read == value);
    if plain {
        value.to_string()
    } else {
        double_quoted(value)
    }
}

/// `value` as JSON on one line, with every line break of YAML escaped.
pub(super) fn json_line(value: &serde_json::Value) -> String {
    let mut text = value.to_string();
    for c in ('\u{7f}'..='\u{9f}').chain(['\u{2028}', '\u{2029}', '\u{feff}']) {
        text = text.replace(c, &format!("\\u{:04x}", u32::from(c)));
    }
    text
}

/// `schema` as YAML lines, indented for their place under `schema:`.
pub(crate) fn schema_block(schema: &serde_json::Value) -> String {
    let mut text = crate::yaml::to_string(schema).unwrap_or_default();
    // The writer can leave these line breaks bare, and the indent below would
    // miss the text after one. JSON on one line is YAML too.
    if text.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        text = json_line(schema);
    }
    text.lines().flat_map(|line| ["    ", line, "\n"]).collect()
}

/// The template that stands for the value of the input `name`.
pub(super) fn template_of(name: &str) -> String {
    format!("{{{name}}}")
}

/// Refuse a parameter whose template the gateway would fill with one of its
/// own secrets instead of the caller's value.
pub(crate) fn refuse_secret_name(name: &str, path: &str) -> Result<()> {
    if !crate::secrets::names_secret(&template_of(name)) {
        return Ok(());
    }
    Err(Error::Config(format!(
        "the parameter {name:?} of {path:?} names one of the gateway's own secrets; \
         nothing was imported"
    )))
}

/// `raw` without its tags. All other text stays, also a lone `<`, for the check
/// at load time to judge. One pass on purpose: a tag that only the removal puts
/// together stays too, and that check refuses it.
fn without_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('<') {
        let (before, from) = rest.split_at(start);
        out.push_str(before);
        let after = &from[1..];
        if !after.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?')) {
            out.push('<');
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else {
            // No tag ends in what is left.
            rest = from;
            break;
        };
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Takes the tags out of every description in `schema`, at any depth. Values
/// that are sent, such as a default, stay as they are.
pub(super) fn strip_tags(schema: &mut Value) {
    match schema {
        Value::Object(fields) => {
            for (name, value) in fields {
                match (name.as_str(), value) {
                    ("description", Value::String(text)) => *text = without_tags(text),
                    // The document chose the names in these, `default` for example.
                    (
                        "properties" | "patternProperties" | "dependentSchemas" | "$defs"
                        | "definitions",
                        Value::Object(named),
                    ) => named.values_mut().for_each(strip_tags),
                    ("default" | "const" | "enum" | "example" | "examples", _) => {}
                    (_, value) => strip_tags(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip_tags),
        _ => {}
    }
}

/// Sanitise a tool description so it cannot smuggle prompt-injection payloads
/// into the LLM at tool-selection time. This is a best-effort scrub applied
/// at import time; the canonical detection lives in the validator
/// (`validator/rules/tool_poisoning.rs`) and runs again at load time, as
/// CAP-016 (`capability/validator/hidden_text.rs`).
///
/// The scrub:
/// - strips ASCII control characters (except space, tab, newline)
/// - strips `<IMPORTANT>`, `<!-- -->`, `<script>`, `<instruction>` and
///   similar HTML-style tags entirely
/// - collapses runs of >8 spaces (used to hide payloads beyond the scroll
///   margin)
/// - trims leading/trailing whitespace
/// - truncates to 480 characters (leaving head-room under the validator's
///   500-char `CAP-002` warning threshold)
pub(crate) fn sanitize_description(raw: &str) -> String {
    /// Maximum number of characters retained in the sanitised description.
    /// Chosen to leave headroom under the validator's 500-char CAP-002
    /// warning threshold.
    const MAX_LEN: usize = 480;

    // Pass 1: strip HTML-style tags.
    let out = without_tags(raw);

    // Pass 2: drop ASCII control chars, keep spaces/tabs/newlines.
    let cleaned: String = out
        .chars()
        .filter(|c| !c.is_control() || *c == ' ' || *c == '\t' || *c == '\n')
        .collect();

    // Pass 3: collapse long whitespace runs.
    let mut collapsed = String::with_capacity(cleaned.len());
    let mut space_run = 0usize;
    for ch in cleaned.chars() {
        if ch == ' ' {
            space_run += 1;
            if space_run <= 8 {
                collapsed.push(ch);
            }
        } else {
            space_run = 0;
            collapsed.push(ch);
        }
    }

    // Pass 4: trim and truncate. Not `crate::truncate`: the kept text is
    // trimmed again before the marker (MIK-8667).
    let trimmed = collapsed.trim();
    if trimmed.chars().count() > MAX_LEN {
        let truncated: String = trimmed.chars().take(MAX_LEN).collect();
        format!("{}…", truncated.trim_end())
    } else {
        trimmed.to_string()
    }
}
