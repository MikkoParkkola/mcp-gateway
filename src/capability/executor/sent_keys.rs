// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The keys one call sent, so that the text of a refusal shows none of them.

use reqwest::header::{COOKIE, HeaderMap};

use super::CapabilityExecutor;
use super::cli::redact_untruncated;
use crate::Error;
use crate::config::secret_values::credential_name;
use crate::secrets::{fill_placeholders, names_secret};

/// The keys in `headers`: what the sign-in of a call put there, and what the
/// tool file itself has in a header with the name of a credential.
///
/// A `Cookie` line gives the value of each cookie too: an answer may repeat only
/// one of them.
pub(super) fn keys_in(headers: &HeaderMap) -> Vec<String> {
    let mut keys = Vec::new();
    for (name, value) in headers {
        if value.is_sensitive() || credential_name(name.as_str()) {
            let text = String::from_utf8_lossy(value.as_bytes()).into_owned();
            if name == COOKIE {
                keys.extend(cookie_values(&text).map(str::to_string));
            }
            keys.push(text);
        }
    }
    keys
}

/// The value of each cookie in `line` that has one. Without its quotes: that
/// also finds it where an answer repeats it with them.
pub(super) fn cookie_values(line: &str) -> impl Iterator<Item = &str> {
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
