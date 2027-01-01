// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a finished request is the one its reviewed entry describes.

use super::manifest::Entry;

/// Why `request` is not what `entry` says; `None` when it is.
pub(super) fn difference(entry: &Entry, request: &reqwest::Request) -> Option<&'static str> {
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
    if url.fragment().is_some() || !query_matches(entry, url) {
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

/// Every fixed part once and as written, a caller's part at most once, and
/// nothing else.
fn query_matches(entry: &Entry, url: &url::Url) -> bool {
    let mut seen = std::collections::HashSet::new();
    let known = url.query_pairs().all(|(name, value)| {
        let fixed = entry.fixed_query.iter().find(|(n, _)| *n == name);
        let allowed = match fixed {
            Some((_, wanted)) => *wanted == value,
            None => entry.query.iter().any(|n| *n == name),
        };
        allowed && seen.insert(name.into_owned())
    });
    known
        && entry
            .fixed_query
            .iter()
            .all(|(name, _)| seen.contains(name))
}

/// Exactly the entry's headers, each once.
fn headers_match(entry: &Entry, headers: &reqwest::header::HeaderMap) -> bool {
    headers.len() == entry.headers.len()
        && entry
            .headers
            .iter()
            .all(|(name, value)| headers.get(name).is_some_and(|have| have == value.as_str()))
}
