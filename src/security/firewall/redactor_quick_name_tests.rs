// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The quick look at a member's name refuses no name a member rule takes, and
//! a document is read literal by literal as its parsed form holds it.

use serde_json::{Value, json};

use super::may_name_credential;
use crate::security::firewall::json_literal::{decoded, string_literals};
use crate::security::firewall::redactor::{REDACTED, Redactor, awssk};

#[test]
fn every_name_a_member_rule_takes_passes_the_quick_look() {
    let redactor = Redactor::new();
    let names = [
        "api",
        "key",
        "apikey",
        "ApiKey",
        "api_key",
        "x-api-key",
        "secret_key",
        "SECRET-KEY",
        "ap\u{131}_key",
        "api_\u{212a}ey",
        "\u{17f}ecret_key",
        "aws_secret_access_key",
        "my.AWS-Secret-Key",
        "secretaccesskey",
        "text",
        "type",
        "keys",
        "key2",
        "mimeType",
        "",
    ];
    for alias in awssk::ALIASES {
        assert!(may_name_credential(alias), "{alias}");
    }
    let mut taken = 0;
    for name in names {
        let rule = redactor.member_key.is_match(name) || awssk::name_matches(name);
        assert!(!rule || may_name_credential(name), "{name}");
        taken += usize::from(rule);
    }
    assert!(
        taken >= 10,
        "the names tried must include taken ones: {taken}"
    );
}

#[test]
fn an_escaped_name_in_json_text_is_still_a_name() {
    let secret = "k".repeat(24);
    // `api_ke\u0079`: the name's last letter is written as an escape.
    let mut value = json!(format!(
        r#"{{"a":"b","api_ke\u0079":"{secret}","type":"text"}}"#
    ));
    let findings = Redactor::new().scan_and_redact(&mut value);
    assert_eq!(findings.len(), 1, "{value}");
    let text = value.as_str().unwrap();
    assert!(text.contains(REDACTED) && !text.contains(&secret), "{text}");
}

/// Every string of `value`, keys before the values they name.
fn strings(value: &Value, key: Option<&str>, out: &mut Vec<(String, bool)>) {
    if let Some(key) = key {
        out.push((key.to_owned(), true));
    }
    match value {
        Value::String(text) => out.push((text.clone(), false)),
        Value::Array(items) => items.iter().for_each(|item| strings(item, None, out)),
        Value::Object(map) => map
            .iter()
            .for_each(|(key, item)| strings(item, Some(key), out)),
        _ => {}
    }
}

#[test]
fn literals_are_the_strings_of_the_document() {
    let value = json!({
        "a \"quoted\" \\ key": ["é", "", "ends \\", "\\\"", {"n": 1, "in": "𝄞\n"}],
        "empty": {}, "list": [], "null": null, "x": {"y": {"z": "}{][:,"}}
    });
    for text in [
        value.to_string(),
        serde_json::to_string_pretty(&value).unwrap(),
    ] {
        let literals = string_literals(&text);
        let read: Vec<(String, bool)> = (literals.iter())
            .map(|lit| (decoded(&text, lit).unwrap(), lit.key))
            .collect();
        let mut expected = Vec::new();
        strings(&value, None, &mut expected);
        assert_eq!(read, expected, "{text}");
        // The two members of the innermost object share its container.
        let holder = |name: &str| {
            let at = read.iter().position(|(s, key)| *key && s == name).unwrap();
            literals[at].container()
        };
        assert_eq!(holder("empty"), holder("x"), "{text}");
        assert_ne!(holder("x"), holder("y"), "{text}");
        assert_ne!(holder("y"), holder("z"), "{text}");
    }
    assert!(string_literals("[1, {}, null]").is_empty());
}
