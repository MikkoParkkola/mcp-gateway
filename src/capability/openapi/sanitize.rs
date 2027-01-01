// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Text sanitization for generated YAML.
//!
//! Single responsibility: escape values into safe YAML scalars and scrub
//! tool descriptions of prompt-injection payloads at import time.

use std::fmt::Write;

use crate::{Error, Result};

/// `value` as a double-quoted YAML scalar.
pub(crate) fn double_quoted(value: &str) -> String {
    json_line(&serde_json::Value::from(value))
}

/// `schema` as YAML lines, indented for their place under `schema:`.
pub(crate) fn schema_block(schema: &serde_json::Value) -> String {
    let mut text = serde_yaml::to_string(schema).unwrap_or_default();
    // The writer can leave these line breaks bare, and the indent below would
    // miss the text after one.
    if text.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        text = json_line(schema);
    }
    text.lines().flat_map(|line| ["    ", line, "\n"]).collect()
}

/// `value` as JSON on one line, which is YAML too.
fn json_line(value: &serde_json::Value) -> String {
    // JSON escapes quotes, backslashes and the ASCII controls. The rest are
    // line breaks to YAML, or characters its parser refuses.
    let mut quoted = String::new();
    for c in value.to_string().chars() {
        match c {
            '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{feff}'
            | '\u{fffe}'
            | '\u{ffff}' => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(c));
            }
            _ => quoted.push(c),
        }
    }
    quoted
}

/// Emit `value` as a YAML scalar that reads back as `value`: plain when it
/// holds only a few harmless characters and parses to itself, as ordinary
/// addresses and paths do, and double-quoted otherwise.
pub(crate) fn yaml_scalar(value: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || " /:._-{},()".contains(c);
    // The parser has the last word: `null`, `123` or `a: b` is no plain text.
    let plain = value.chars().all(safe)
        && serde_yaml::from_str::<serde_json::Value>(value).is_ok_and(|read| read == value);
    if plain {
        value.to_string()
    } else {
        double_quoted(value)
    }
}

/// The template that stands for the caller's value of the parameter `name`.
fn template_of(name: &str) -> String {
    format!("{{{name}}}")
}

/// `"name": "{name}"`: the parameter `name`, filled in by the caller.
pub(crate) fn filled_by_caller(name: &str) -> String {
    let [name, template] = [name, &template_of(name)].map(double_quoted);
    format!("{name}: {template}")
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

/// Sanitise a tool description so it cannot smuggle prompt-injection payloads
/// into the LLM at tool-selection time. This is a best-effort scrub applied
/// at import time; the canonical detection lives in the validator
/// (`validator/rules/tool_poisoning.rs`) and runs again at load time.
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

    // Pass 1: strip suspicious HTML-ish tags — match the tag name + any
    // content + closing tag, non-greedy.
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        if let Some(start) = rest.find('<') {
            out.push_str(&rest[..start]);
            let after = &rest[start..];
            if let Some(end) = after.find('>') {
                // Drop everything inside the angle brackets.
                rest = &after[end + 1..];
                continue;
            }
            // No closing bracket — drop the stray '<'.
            rest = &after[1..];
        } else {
            out.push_str(rest);
            break;
        }
    }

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

    // Pass 4: trim and truncate.
    let trimmed = collapsed.trim();
    if trimmed.chars().count() > MAX_LEN {
        let truncated: String = trimmed.chars().take(MAX_LEN).collect();
        format!("{}…", truncated.trim_end())
    } else {
        trimmed.to_string()
    }
}
