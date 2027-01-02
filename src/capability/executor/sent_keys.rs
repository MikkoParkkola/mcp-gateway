// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The keys one call sent, so that the text of a refusal shows none of them.

use std::sync::LazyLock;

use regex::Regex;
use reqwest::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION,
};

use super::CapabilityExecutor;
use super::cli::redact_untruncated;
use crate::Error;
use crate::config::secret_values::{credential_name, stores_header_value};
use crate::secrets::{fill_placeholders, names_secret};

/// The keys in `headers`: what the sign-in of a call put there, and what the
/// tool file itself has in a header with the name of a credential.
///
/// A `Cookie` line gives the value of each cookie too, any other header that of
/// each parameter: an answer may repeat only one of them. A short parameter does
/// not count, as words like `auth` are in ordinary messages.
pub(super) fn keys_in(headers: &HeaderMap) -> Vec<String> {
    let mut keys = Vec::new();
    for (name, value) in headers {
        if holds_a_key(name, value) {
            let text = String::from_utf8_lossy(value.as_bytes()).into_owned();
            if name == COOKIE {
                keys.extend(cookie_values(&text).map(str::to_string));
            } else {
                let long = parameter_values(&text).filter(|value| stores_header_value(value));
                keys.extend(long.map(str::to_string));
            }
            keys.push(text);
        }
    }
    keys
}

fn holds_a_key(name: &HeaderName, value: &HeaderValue) -> bool {
    value.is_sensitive() || credential_name(name.as_str())
}

/// Whether `seen` finds a part of a sent header: the whole value, a word of it
/// or the value of a cookie. A key counts at any length: each cookie, and in
/// another header with a key the value, what stands behind its first word and
/// the value of each parameter (`token="…"`).
/// The rest counts from the length of a stored header value on, as a `1` is in
/// most addresses. The scheme of a sign-in (`Bearer`) never counts.
pub(super) fn repeats_a_part(
    (name, value): (&HeaderName, &HeaderValue),
    seen: impl Fn(&str) -> bool,
) -> bool {
    let text = String::from_utf8_lossy(value.as_bytes());
    let text = text.trim();
    let behind = text.split_once(' ').map(|(_, rest)| rest.trim());
    let signs_in = name == AUTHORIZATION || name == PROXY_AUTHORIZATION;
    let scheme = usize::from(signs_in && behind.is_some());
    let long = std::iter::once(text)
        .chain(text.split_whitespace().skip(scheme))
        .filter(|part| stores_header_value(part));
    let whole = holds_a_key(name, value) && name != COOKIE;
    let keys = [Some(text), behind].into_iter().flatten();
    // The `=` that end a key in Base64 are no value.
    let keys = keys
        .chain(parameter_values(text))
        .filter(|part| whole && !part.trim_matches('=').is_empty());
    let cookies = cookie_values(text).filter(|_| name == COOKIE);
    long.chain(keys).chain(cookies).any(seen)
}

/// The value of each parameter in a header such as `Token token="…", id = 1`: what
/// is quoted behind the `=`, or else all up to a space or a comma.
fn parameter_values(line: &str) -> impl Iterator<Item = &str> {
    static VALUE: LazyLock<Regex> = LazyLock::new(|| {
        // invariant: a constant pattern, which the tests of this file compile.
        Regex::new(r#"=\s*(?:"((?:[^"\\]|\\.)*)"|"?([^\s,]+))"#).expect("a constant pattern")
    });
    let found = VALUE.captures_iter(line);
    found.filter_map(|value| Some(value.get(1).or(value.get(2))?.as_str()))
}

/// The value of each cookie in `line` that has one. Without its quotes: that
/// also finds it where an answer repeats it with them.
fn cookie_values(line: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(line);
    let cookies = std::iter::from_fn(move || {
        let text = rest?;
        let mut quoted = false;
        let end = text.find(|letter: char| {
            quoted ^= letter == '"';
            letter == ';' && !quoted
        });
        // A quote that never closes is a letter like any other.
        let end = if quoted { text.find(';') } else { end };
        let (cookie, after) =
            end.map_or((text, None), |end| (&text[..end], Some(&text[end + 1..])));
        rest = after;
        Some(cookie)
    });
    let values = cookies.filter_map(|cookie| cookie.split_once('='));
    values
        .map(|(_, value)| value.trim().trim_matches('"'))
        .filter(|value| !value.is_empty())
}

/// `error`, made of an answer's own text, without the `keys` of this call. A
/// service can refuse a call with status 200 and repeat the request there too.
pub(super) fn without_keys(error: Error, keys: &[String]) -> Error {
    match error {
        Error::Protocol(text) => Error::Protocol(redact_untruncated(&text, &[], keys)),
        other => other,
    }
}

impl CapabilityExecutor {
    /// The keys of a call in every form its answer can repeat: those `sent`, and
    /// those the `templates` of the tool file name.
    pub(super) fn every_key<'a>(
        &self,
        mut sent: Vec<String>,
        templates: impl IntoIterator<Item = &'a str>,
    ) -> Vec<String> {
        for template in templates {
            // Only looks; what cannot be read was not sent either.
            let _ = fill_placeholders(template, |name| {
                let one = format!("{{{name}}}");
                if names_secret(&one)
                    && let Ok(key) = self.secret_resolver.resolve(&one)
                {
                    sent.push(key);
                }
                Ok(None)
            });
        }
        let forms = |key: String| {
            // Behind a word such as `Bearer` stands the key itself.
            let bare = key.split_once(' ').map(|(_, bare)| bare.to_string());
            // A query and JSON write some letters in another way.
            let written = |text: String| {
                let in_query = url::form_urlencoded::byte_serialize(text.as_bytes()).collect();
                let quoted = serde_json::Value::from(text.as_str()).to_string();
                let in_json = quoted[1..quoted.len() - 1].to_string();
                [in_query, in_json, text]
            };
            [Some(key), bare].into_iter().flatten().flat_map(written)
        };
        sent.into_iter().flat_map(forms).collect()
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "sent_keys_tests.rs"]
mod tests;
