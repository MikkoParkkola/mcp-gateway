// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The keys one call sent, so that the text of a refusal shows none of them.

use reqwest::header::HeaderMap;

use super::CapabilityExecutor;
use super::cli::redact_untruncated;
use crate::Error;
use crate::secrets::{fill_placeholders, names_secret};

/// What the sign-in of a call put into `headers`.
pub(super) fn keys_in(headers: &HeaderMap) -> Vec<String> {
    let marked = headers.values().filter(|value| value.is_sensitive());
    marked
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect()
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
            let in_query: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
            // JSON writes some letters in another way, a quote for one.
            let in_json = |text: &str| {
                let quoted = serde_json::Value::from(text).to_string();
                quoted[1..quoted.len() - 1].to_string()
            };
            let bare_in_json = bare.as_deref().map(in_json);
            let whole_in_json = Some(in_json(&key));
            [Some(in_query), bare, bare_in_json, whole_in_json, Some(key)]
        };
        sent.into_iter().flat_map(forms).flatten().collect()
    }
}
