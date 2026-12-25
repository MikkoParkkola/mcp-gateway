// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What may be kept of an item's earlier state: never a secret.
//!
//! A withheld value is replaced by its digest, so two states can still be
//! compared, and a way back that would need the value is refused instead of
//! writing a placeholder into the product.

use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

const WITHHELD: &str = "$withheld";

/// `value` with every secret replaced by a digest of it.
pub fn kept(value: &Value, is_secret: &dyn Fn(&str) -> bool) -> Value {
    keep_under("", value, is_secret)
}

fn keep_under(field: &str, value: &Value, is_secret: &dyn Fn(&str) -> bool) -> Value {
    match value {
        Value::String(text) if !text.is_empty() && (named_secret(field) || is_secret(text)) => {
            withheld(value)
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), keep_under(k, v, is_secret)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| keep_under(field, item, is_secret))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn withheld(value: &Value) -> Value {
    let digest = Sha256::digest(value.to_string().as_bytes());
    let mut map = Map::new();
    map.insert(WITHHELD.to_owned(), Value::String(hex::encode(digest)));
    Value::Object(map)
}

/// Whether any part of `value` was withheld.
pub fn has_withheld(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key(WITHHELD) || map.values().any(has_withheld),
        Value::Array(items) => items.iter().any(has_withheld),
        _ => false,
    }
}

/// Field names that hold credentials.
fn named_secret(field: &str) -> bool {
    let name: String = field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "apikey",
        "privatekey",
        "accesstoken",
        "refreshtoken",
        "clientsecret",
        "credential",
        "authtoken",
    ]
    .iter()
    .any(|word| name.contains(word))
        || name == "token"
}

/// The well-known shapes of keys and tokens.
pub fn looks_secret(text: &str) -> bool {
    text.contains("-----BEGIN ") && text.contains("PRIVATE KEY")
        || text
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | '(' | ')' | '<' | '>')
            })
            .any(|word| {
                let long = word.len() >= 20;
                let jwt = word.starts_with("eyJ") && word.matches('.').count() == 2;
                let marked = [
                    "ghp_",
                    "gho_",
                    "ghs_",
                    "ghu_",
                    "github_pat_",
                    "glpat-",
                    "xoxb-",
                    "xoxp-",
                    "xoxa-",
                    "sk-",
                    "sk_live_",
                    "sk_test_",
                    "rk_live_",
                    "AKIA",
                    "ASIA",
                    "AIza",
                    "lin_api_",
                    "ntn_",
                ]
                .iter()
                .any(|prefix| word.starts_with(prefix));
                long && (jwt || marked)
            })
}

/// The size of a value as JSON text.
pub fn size(value: &Value) -> usize {
    match value {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 8,
        Value::String(s) => s.len() + 2,
        Value::Array(items) => 2 + items.iter().map(|v| size(v) + 1).sum::<usize>(),
        Value::Object(map) => {
            2 + map
                .iter()
                .map(|(k, v)| k.len() + 4 + size(v))
                .sum::<usize>()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_secret_is_replaced_and_still_compares() {
        let item =
            json!({"name": "x", "api_key": "abc", "note": "use ghp_0123456789abcdefghij now"});
        let once = kept(&item, &looks_secret);
        assert_eq!(once["name"], "x");
        assert!(has_withheld(&once["api_key"]) && has_withheld(&once["note"]));
        assert!(!once.to_string().contains("ghp_"));
        assert_eq!(once, kept(&item, &looks_secret));
        assert_ne!(
            once,
            kept(
                &json!({"name": "x", "api_key": "abd", "note": ""}),
                &looks_secret
            )
        );
    }

    #[test]
    fn ordinary_words_are_kept() {
        for text in ["sk-", "a sentence about tokens", "AKIA", "2026-12-25"] {
            assert!(!looks_secret(text), "{text}");
        }
    }
}
