// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Shared pieces of the AWS secret-key rows: the frozen alias list, one value
//! builder, one scan helper. The list is the test's own: the implementation's
//! is asserted equal to it, as a set.
//!
//! Shared by tagged modules, so untagged (the part check requires it); a build
//! of one part allows unused items through the crate-root `tp_partial` allow.

use serde_json::{Value, json};

use super::Redactor;

/// The text rule's description.
pub(super) const RULE: &str = "AWS Secret Access Key";

/// The nine aliases, lower case (the rule folds ASCII case, so upper and camel
/// spellings are derived by the rows): the words aws, secret, access, key in
/// three shapes, each joined by underscores, by hyphens or glued.
pub(super) const ALIASES: [&str; 9] = [
    "aws_secret_access_key",
    "aws-secret-access-key",
    "awssecretaccesskey",
    "aws_secret_key",
    "aws-secret-key",
    "awssecretkey",
    "secret_access_key",
    "secret-access-key",
    "secretaccesskey",
];

/// What may follow a value: nothing, a quote, a tag, punctuation, whitespace,
/// and the characters just outside the value's class.
pub(super) const AFTER_FOLLOWERS: [&str; 16] = [
    "", "\"", "'", "<", " ", ",", ";", ")", "\n", ".", "-", "_", "}", "]", "\t", "\r",
];

/// The three carriers of `{name: v}`: a parsed value, JSON carried as text, and
/// the same text as an over-cap leaf (its padding is sized from the cap).
pub(super) fn carriers(name: &str, v: &Value) -> Vec<(&'static str, Value)> {
    let doc = json!({ name: v });
    let pad = "x".repeat(super::B2_MAX_LEAF_BYTES + 1024);
    let big = json!({ name: v, "pad": pad }).to_string();
    assert!(
        big.len() > super::B2_MAX_LEAF_BYTES,
        "the leaf is under the cap"
    );
    vec![
        ("parsed", doc.clone()),
        ("json_text", json!(doc.to_string())),
        ("over_cap", json!(big)),
    ]
}

/// A 40-character value over letters, digits, plus and slash, from `seed`;
/// the first three characters are fixed so it always mixes case and digits.
pub(super) fn value(seed: usize) -> String {
    let alphabet: Vec<char> = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .chain(['+', '/'])
        .collect();
    let rest = (0..37).map(|i| alphabet[(seed * 7 + i * 13) % alphabet.len()]);
    ['Q', 'w', '7'].into_iter().chain(rest).collect()
}

/// One redactor for all redactor tests, as production reuses one: building it
/// compiles every pattern, and scanning never changes it.
pub(super) fn redactor() -> &'static Redactor {
    static SHARED: std::sync::LazyLock<Redactor> = std::sync::LazyLock::new(Redactor::new);
    &SHARED
}

/// Redact a copy of `leaf`: the findings' descriptions and the result.
pub(super) fn scan(leaf: &Value) -> (Vec<String>, Value) {
    let mut out = leaf.clone();
    let found = redactor().scan_and_redact(&mut out);
    (found.into_iter().map(|f| f.description).collect(), out)
}

/// Whether the AWS text or member rule is among `found`.
pub(super) fn fired(found: &[String]) -> bool {
    found.iter().any(|d| d.contains(RULE))
}
