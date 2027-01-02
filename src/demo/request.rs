// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a finished request is the one its reviewed entry describes.

use std::collections::HashMap;
use std::slice::from_ref;

use serde_json::Value;

use super::manifest::Entry;
use crate::capability::CapabilityDefinition;

/// Why `request` is not what `entry` says for a call of `tool` with `given`;
/// `None` when it is.
pub(super) fn difference(
    entry: &Entry,
    request: &reqwest::Request,
    tool: &CapabilityDefinition,
    given: &Value,
) -> Option<&'static str> {
    let url = request.url();
    let user_info = !url.username().is_empty() || url.password().is_some();
    if url.origin().ascii_serialization() != entry.origin || user_info {
        return Some("the request goes to another address");
    }
    if request.method().as_str() != entry.method {
        return Some("the request has another method");
    }
    if request.body().is_some() {
        return Some("the request has a body");
    }
    if let Some(why) = path_difference(&entry.path, url.path()) {
        return Some(why);
    }
    if url.fragment().is_some() || !query_matches(entry, url, &lists(tool, given)) {
        return Some("the request has another query");
    }
    if !headers_match(entry, request.headers()) {
        return Some("the request has other headers");
    }
    None
}

/// Segment by segment: a fixed one is equal, a filled one is a plain name that
/// fits its template.
fn path_difference(template: &str, path: &str) -> Option<&'static str> {
    let (mut wanted, mut found) = (template.split('/'), path.split('/'));
    loop {
        match (wanted.next(), found.next()) {
            (None, None) => return None,
            (Some(want), Some(have)) if want.contains('{') && !is_plain(have) => {
                return Some(
                    "the demo takes only plain names in an address: \
                     this value is empty or has a sign such as a slash in it",
                );
            }
            (Some(want), Some(have)) if fills(want, have) => {}
            _ => return Some("the request has another path"),
        }
    }
}

/// Whether a segment, read as text, is a name and holds no sign with a meaning
/// in an address. Some servers drop what follows a `;` and then resolve `.` and
/// `..`, so the part before it must be a name by itself.
fn is_plain(segment: &str) -> bool {
    // A broken code stays as it is, with its `%`.
    let Ok(text) = percent_encoding::percent_decode_str(segment).decode_utf8() else {
        return false;
    };
    let name = text.split(';').next().unwrap_or_default();
    let odd = |c: char| c.is_control() || "/\\%?#".contains(c);
    !matches!(name, "" | "." | "..") && !text.contains(odd)
}

/// Whether `segment` is `template` with every `{name}` filled in.
fn fills(template: &str, segment: &str) -> bool {
    let Some((before, rest)) = template.split_once('{') else {
        return template == segment;
    };
    let (Some((_, after)), Some(filled)) = (rest.split_once('}'), segment.strip_prefix(before))
    else {
        return false;
    };
    // A value holds at least one character; try each place it can end.
    filled
        .char_indices()
        .skip(1)
        .map(|(at, _)| at)
        .chain(std::iter::once(filled.len()))
        .any(|end| end > 0 && fills(after, &filled[end..]))
}

/// Every fixed part once and as written, a list as its [`lists`] text says, a
/// caller's other part at most once, and nothing else.
fn query_matches(entry: &Entry, url: &url::Url, lists: &HashMap<&str, Vec<String>>) -> bool {
    let mut sent: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in url.query_pairs() {
        let values = sent.entry(name.into_owned()).or_default();
        values.push(value.into_owned());
    }
    let fixed = (entry.fixed_query.iter())
        .all(|(name, wanted)| sent.remove(name).is_some_and(|v| v == [wanted.as_str()]));
    let as_given = (lists.iter()).all(|(name, given)| {
        entry.query.iter().any(|known| known == name)
            && sent.remove(*name).unwrap_or_default() == *given
    });
    let rest = (sent.iter()).all(|(name, v)| entry.query.contains(name) && v.len() == 1);
    fixed && as_given && rest
}

/// What `tool` must send for each of its list inputs when it is called with
/// `given`, by query name: one text with commas where the tool says so, else
/// one for each entry, in the caller's order.
fn lists<'a>(tool: &'a CapabilityDefinition, given: &Value) -> HashMap<&'a str, Vec<String>> {
    let mut lists = HashMap::new();
    let Some(provider) = tool.primary_provider() else {
        return lists;
    };
    for (name, template) in &provider.config.params {
        let filled = template.trim().strip_prefix('{');
        let Some(input) = filled.and_then(|rest| rest.strip_suffix('}')) else {
            continue;
        };
        let kind = &tool.schema.input["properties"][input]["type"];
        let kinds = kind.as_array().map_or(from_ref(kind), Vec::as_slice);
        if !kinds.iter().any(|kind| kind == "array") {
            continue;
        }
        let entries = match &given[input] {
            Value::Array(entries) => entries.as_slice(),
            one => from_ref(one),
        };
        let texts = entries.iter().filter(|entry| !entry.is_null());
        let texts = texts.map(|entry| {
            entry
                .as_str()
                .map_or_else(|| entry.to_string(), str::to_owned)
        });
        let mut texts: Vec<String> = texts.collect();
        // The check of the tool lets no other style through.
        if provider.config.styles.contains_key(name) {
            texts = vec![texts.join(",")];
        }
        texts.retain(|text| !text.is_empty());
        lists.insert(name.as_str(), texts);
    }
    lists
}

/// Exactly the entry's headers, each once.
fn headers_match(entry: &Entry, headers: &reqwest::header::HeaderMap) -> bool {
    headers.len() == entry.headers.len()
        && entry
            .headers
            .iter()
            .all(|(name, value)| headers.get(name).is_some_and(|have| have == value.as_str()))
}
