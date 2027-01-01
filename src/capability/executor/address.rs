// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Puts a caller's values into the address of a REST tool. Each value fills
//! the piece its placeholder stands for and cannot reach past it: otherwise a
//! caller could spend the tool's credential on another path or server.

use std::fmt::Write as _;

use serde_json::Value;

use crate::secrets::PLACEHOLDER;
use crate::{Error, Result};

/// `wayback_save` puts a whole address into its path. The archive documents a
/// form field for it, which a tool file cannot send yet, and does not say
/// whether it accepts an encoded address here. Parsing the address resolves
/// its `..`, so the call stays below `/save/`. Goes away with the form.
const ARCHIVE_SAVE: &str = "https://web.archive.org/save/{url}";

/// Fills `template` in one pass, from `params` only: braces in a value are
/// text, and no secret is ever read. A placeholder without a value stays.
///
/// Server: only what a host name may hold, unless one placeholder is all there
/// is before the path; that value is the address and stays as given. Path:
/// encoded, never empty, and never a `.` or `..` segment, which a URL parser
/// would resolve. Query: encoded.
pub(super) fn fill(template: &str, params: &Value) -> Result<String> {
    if template == ARCHIVE_SAVE {
        return archive_address(params);
    }
    // A URL parser drops tabs and line breaks anywhere, and spaces and control
    // characters at both ends. Drop them first, or `..` before a line break
    // passes the check below and still climbs.
    let template = template.replace(['\t', '\n', '\r'], "");
    let template = template.trim_matches(|c: char| c <= ' ');
    let (server, rest) = template.split_at(end_of_server(template));
    let (path, query) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));

    let mut url = replace(server, params, |name, value| {
        let value = value.unwrap_or_default();
        if server.len() == name.len() + "{}".len() {
            return Ok(value.to_string());
        }
        let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
        if value.is_empty()
            || !value.chars().all(allowed)
            || value.starts_with('.')
            || value.ends_with('.')
        {
            return Err(refused(
                name,
                "stands in the server's name, which takes letters, digits, hyphens and dots, \
                 and no dot at either end",
            ));
        }
        Ok(value.to_string())
    })?;

    let filled = replace(path, params, |name, value| {
        let value = value.unwrap_or_default();
        if value.is_empty() {
            return Err(refused(
                name,
                "stands in the path and is empty; give it a value",
            ));
        }
        Ok(encode(value))
    })?;
    // The parser reads `\` as `/` too. An encoded value holds neither, so both
    // sides have the same segments.
    let slash = ['/', '\\'];
    for (written, sent) in path.split(slash).zip(filled.split(slash)) {
        // The parser reads an author's `%2e` as a dot too.
        let read = sent.to_ascii_lowercase().replace("%2e", ".");
        if written != sent && (read == "." || read == "..") {
            return Err(Error::Config(format!(
                "{written} in the path would become `{read}`, which names another path"
            )));
        }
    }
    url.push_str(&filled);
    url.push_str(&replace(query, params, |_, value| {
        Ok(encode(value.unwrap_or("null")))
    })?);
    Ok(url)
}

/// Where the path, query or fragment of `template` begins.
fn end_of_server(template: &str) -> usize {
    // A URL parser ends the server's name at a `\` too.
    let delimiter = ['/', '\\', '?', '#'];
    let host = match template.find("://") {
        Some(at) if !template[..at].contains(delimiter) => at + "://".len(),
        _ => 0,
    };
    template[host..]
        .find(delimiter)
        .map_or(template.len(), |at| host + at)
}

fn archive_address(params: &Value) -> Result<String> {
    let page = params.get("url").and_then(Value::as_str);
    let mut page = page
        .and_then(|page| url::Url::parse(page).ok())
        .filter(|page| matches!(page.scheme(), "http" | "https"))
        .ok_or_else(|| refused("url", "must be a whole http or https address"))?;
    page.set_fragment(None);
    Ok(ARCHIVE_SAVE.replace("{url}", page.as_str()))
}

/// Replaces each placeholder of `part` that has a value by what `write` makes
/// of its name and text. A null has no text, which only a query can say.
fn replace(
    part: &str,
    params: &Value,
    write: impl Fn(&str, Option<&str>) -> Result<String>,
) -> Result<String> {
    let mut out = String::with_capacity(part.len());
    let mut copied = 0;
    for found in PLACEHOLDER.find_iter(part) {
        let name = found.as_str().trim_matches(['{', '}']);
        let text = match params.get(name) {
            None => continue,
            Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(other) => Some(other.to_string()),
        };
        out.push_str(&part[copied..found.start()]);
        out.push_str(&write(name, text.as_deref())?);
        copied = found.end();
    }
    out.push_str(&part[copied..]);
    Ok(out)
}

/// Percent-encodes all but the characters no part of a URL gives a meaning.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Names the argument and never its value, which is the caller's text.
fn refused(name: &str, why: &str) -> Error {
    Error::Config(format!("the argument {{{name}}} {why}"))
}
