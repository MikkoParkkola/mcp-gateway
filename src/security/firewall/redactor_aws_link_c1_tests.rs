// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! C1: the AWS secret access key is detected on its own, by name. The expected
//! name list is frozen here, independent of the implementation; one name list
//! drives the text rule and the JSON member classifier, so every row is
//! generated from [`NAMES`] through both. Rule name: `AWS Secret Access Key`.
//! (The implementation's own list is asserted equal to this one, as a set, by
//! [`the_implementations_name_list_is_the_frozen_one`].)

use serde_json::{Value, json};

use super::aws_link_fixtures::{SECRET_RULE, akia, leaf_forms, link, secret40};
use super::{AWS_ACCESS_KEY_RULE, AWS_SECRET_RULES, CREDENTIAL_PATTERNS, REDACTED, Redactor};

/// Name forms: snake-case environment and credentials-file names in both
/// cases, the camel-case JSON names (upper and lower), hyphenated forms. The
/// XML element forms reuse these names as element names.
const NAMES: &[&str] = &[
    "AWS_SECRET_ACCESS_KEY",
    "aws_secret_access_key",
    "SecretAccessKey",
    "secretAccessKey",
    "aws-secret-access-key",
    "secret-access-key",
];

/// Forty-character values that start with, end with and contain `+` and `/`.
fn secrets() -> Vec<String> {
    let inner = "Aa1+/Bb2+/".repeat(4);
    vec![
        secret40(7),
        inner.clone(),
        format!("+{}", &inner[1..]),
        format!("{}/", &secret40(9)[..39]),
        format!("{}+", &secret40(11)[..39]),
    ]
}

/// What may follow a value: a quote, a tag, punctuation, whitespace, the end.
const AFTER: &[&str] = &["", "\"", "'", "<", " ", ",", ";", ")", "\n"];

/// The text renderings of `name = value`, each followed by `after`.
fn text_forms(name: &str, value: &str, after: &str) -> Vec<String> {
    vec![
        format!("{name}={value}{after}"),
        format!("{name} = {value}{after}"),
        format!("{name}: {value}{after}"),
        format!("{name}=\"{value}\"{after}"),
        format!("{name} = '{value}'{after}"),
        format!("export {name}={value}{after}"),
        format!("[default]\n{name} = {value}\n{after}"),
        format!("<{name}>{value}</{name}>{after}"),
        format!("<{name}>\n  {value}\n</{name}>{after}"),
    ]
}

/// The implementation's name list, the one both the text rules and the member
/// classifier are built from, equals the frozen list as a set (names compared
/// in lower case: the rules match any case).
#[test]
fn the_implementations_name_list_is_the_frozen_one() {
    let implemented: std::collections::BTreeSet<&str> = aws_secret_names!().split('|').collect();
    let frozen: std::collections::BTreeSet<String> =
        NAMES.iter().map(|n| n.to_ascii_lowercase()).collect();
    let frozen: std::collections::BTreeSet<&str> = frozen.iter().map(String::as_str).collect();
    assert_eq!(implemented, frozen);
}

/// The rule indices the exemption and the whole-run check use name their rules.
#[test]
fn the_rule_indices_name_their_rules() {
    assert_eq!(
        CREDENTIAL_PATTERNS[AWS_ACCESS_KEY_RULE].1,
        "AWS Access Key ID"
    );
    assert_eq!(CREDENTIAL_PATTERNS[AWS_SECRET_RULES.start].1, SECRET_RULE);
    assert_eq!(
        CREDENTIAL_PATTERNS[AWS_SECRET_RULES.end - 1].1,
        "AWS Secret Access Key (XML element)"
    );
    assert_eq!(CREDENTIAL_PATTERNS.len(), AWS_SECRET_RULES.end);
}

/// The findings' descriptions and the redacted value for `value`.
fn scan(value: &Value) -> (Vec<String>, Value) {
    let mut out = value.clone();
    let found = Redactor::new().scan_and_redact(&mut out);
    (found.into_iter().map(|f| f.description).collect(), out)
}

fn has_secret_rule(found: &[String]) -> bool {
    found.iter().any(|d| d.contains(SECRET_RULE))
}

/// A finding row: the rule, the span (the secret gone, the marker present,
/// the name still there) and the resulting output.
fn assert_blocks(text: &str, secret: &str, name: &str) {
    let (found, out) = scan(&json!(text));
    assert!(has_secret_rule(&found), "{text:?}: {found:?}");
    let out = out.as_str().expect("string");
    assert!(
        !out.contains(secret),
        "{text:?}: the value survived: {out:?}"
    );
    assert!(out.contains(REDACTED), "{text:?}: no marker: {out:?}");
    assert!(out.contains(name), "{text:?}: the label was lost: {out:?}");
}

#[test]
fn every_name_form_blocks_alone_as_text() {
    for secret in secrets() {
        for name in NAMES {
            for after in AFTER {
                for text in text_forms(name, &secret, after) {
                    assert_blocks(&text, &secret, name);
                }
            }
        }
    }
}

#[test]
fn every_name_blocks_alone_as_a_json_member_in_every_leaf_form() {
    for secret in secrets() {
        for name in NAMES {
            for (form, leaf) in leaf_forms(name, &secret) {
                let (found, out) = scan(&leaf);
                assert!(has_secret_rule(&found), "{name} {form}: {found:?}");
                assert!(
                    !out.to_string().contains(&secret),
                    "{name} {form}: value kept"
                );
                assert!(
                    out.to_string().contains(REDACTED),
                    "{name} {form}: no marker"
                );
            }
        }
    }
}

/// 39 characters, and 41 (one more class character before or after), do not
/// match, in the text rule and in the member classifier.
#[test]
fn a_value_of_39_or_41_characters_does_not_match() {
    let secret = secret40(13);
    let bad = [
        secret[..39].to_owned(),
        format!("{secret}Z"),
        format!("{secret}+"),
        format!("{secret}/"),
        format!("Z{secret}"),
    ];
    for name in NAMES {
        for value in &bad {
            for text in text_forms(name, value, "") {
                let (found, _) = scan(&json!(text));
                assert!(!has_secret_rule(&found), "{text:?}: {found:?}");
            }
            for (form, leaf) in leaf_forms(name, value) {
                let (found, _) = scan(&leaf);
                assert!(
                    !has_secret_rule(&found),
                    "{name} {form} len {}: {found:?}",
                    value.len()
                );
            }
        }
    }
}

/// An XML element needs its matching closing element.
#[test]
fn a_mismatched_xml_closing_element_does_not_match() {
    let secret = secret40(15);
    let (found, _) = scan(&json!(format!("<SecretAccessKey>{secret}</Other>")));
    assert!(!has_secret_rule(&found), "{found:?}");
    let (found, _) = scan(&json!(format!("<SecretAccessKey>{secret}")));
    assert!(!has_secret_rule(&found), "{found:?}");
}

/// A link plus a labelled secret in one leaf blocks on the secret, for each
/// name form.
#[test]
fn a_link_beside_a_labelled_secret_blocks_on_the_secret() {
    let l = link(&akia());
    for secret in secrets() {
        for name in NAMES {
            for form in text_forms(name, &secret, "") {
                assert_blocks(&format!("{l}\n{form}"), &secret, name);
            }
        }
    }
}

/// The text rule and the member classifier agree on every name for the same
/// value (a name only one of them handles fails here).
#[test]
fn the_text_rule_and_the_member_classifier_agree_on_every_name() {
    let secret = secret40(19);
    for name in NAMES {
        let key: &str = name;
        let text = scan(&json!(format!("{key}={secret}"))).0;
        let member = scan(&json!({ key: secret.clone() })).0;
        assert_eq!(
            has_secret_rule(&text),
            has_secret_rule(&member),
            "{key}: text {text:?} vs member {member:?}"
        );
        assert!(has_secret_rule(&text), "{key}: neither blocks");
    }
}
