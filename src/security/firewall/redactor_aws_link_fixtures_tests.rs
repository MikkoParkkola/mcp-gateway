// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Fixtures for the AWS key-ID link exemption and the secret-key rules. Ids and
//! secrets are built from parts at test time, so no key-shaped literal sits in
//! source. Both detectors read every fixture; a row names its expectation and
//! fails on any disagreement of either detector.

use serde_json::{Value, json};

use super::{REDACTED, Redactor};
use crate::security::response_inspect::inspect_response;

/// What a fixture must produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expect {
    /// No key-ID finding and the bytes unchanged, in both detectors.
    Exempt,
    /// A key-ID finding in both detectors, every id in the text redacted by
    /// the redactor (its marker in the id's place, nothing else changed).
    Fires,
}

/// The redactor's description of the key-ID rule.
pub(super) const ID_RULE: &str = "AWS Access Key ID";
/// The redactor's description of the secret-key rule.
pub(super) const SECRET_RULE: &str = "AWS Secret Access Key";

/// An access key id of the given kind (`AKIA` or `ASIA`) from parts.
pub(super) fn id(kind: &str, tail: &str) -> String {
    let (a, b) = kind.split_at(2);
    [a, b, tail].concat()
}

/// The default test id.
pub(super) fn akia() -> String {
    id("AKIA", "ABCDEFGH12345678")
}

/// Both key prefixes, as ids: the negative controls run over each.
pub(super) fn both_ids() -> [String; 2] {
    [
        id("AKIA", "ABCDEFGH12345678"),
        id("ASIA", "ABCDEFGH12345678"),
    ]
}

/// A presigned link whose credential parameter is `{lead}{name}={id}{sep}{date}{sep}...`.
/// `lead` is the text before the name (`?` or `&`), `sep` the scope separator,
/// `date` the date field.
pub(super) fn link_with(lead: &str, name: &str, id: &str, sep: &str, date: &str) -> String {
    format!(
        "https://b.s3.amazonaws.com/a.png{lead}{name}={id}{sep}{date}{sep}eu-west-1{sep}s3\
         {sep}aws4_request&X-Amz-Date=20261215T000000Z&X-Amz-Expires=3600\
         &X-Amz-SignedHeaders=host&X-Amz-Signature={}",
        "0123456789abcdef".repeat(4)
    )
}

/// The reported-case link: plain `?`, `&` and `=` around an encoded (`%2F`) scope.
pub(super) fn link(id: &str) -> String {
    format!(
        "https://b.s3.amazonaws.com/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={id}\
         %2F20261215%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=20261215T000000Z\
         &X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature={}",
        "0123456789abcdef".repeat(4)
    )
}

/// Every access key id (`AKIA` or `ASIA` plus 16 of `[A-Z0-9]`) in `text`.
pub(super) fn ids_in(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    (0..bytes.len().saturating_sub(19))
        .filter(|&i| {
            (bytes[i..].starts_with(b"AKIA") || bytes[i..].starts_with(b"ASIA"))
                && bytes[i + 4..i + 20]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        .map(|i| text[i..i + 20].to_owned())
        .collect()
}

/// The redactor on `text` as a string leaf: its findings' descriptions and
/// the redacted text.
pub(super) fn redactor_on(text: &str) -> (Vec<String>, String) {
    let mut value = json!(text);
    let found = Redactor::new().scan_and_redact(&mut value);
    (
        found.into_iter().map(|f| f.description).collect(),
        value
            .as_str()
            .expect("a string leaf stays a string")
            .to_owned(),
    )
}

/// The response inspector's key-ID finding descriptions for `text`.
pub(super) fn inspect_id_findings(text: &str) -> Vec<&'static str> {
    inspect_response(text, true)
        .findings
        .iter()
        .map(|f| f.description)
        .filter(|d| d.to_ascii_lowercase().contains("aws access key id"))
        .collect()
}

/// One fixture row.
pub(super) struct Row {
    pub(super) name: String,
    pub(super) text: String,
    pub(super) expect: Expect,
}

/// Row shorthand.
pub(super) fn row(name: impl Into<String>, text: impl Into<String>, expect: Expect) -> Row {
    Row {
        name: name.into(),
        text: text.into(),
        expect,
    }
}

/// Drive `rows` through both detectors and fail on any disagreement with the
/// expectation, naming the row and the detector. A Fires row checks the rule,
/// the span (every id replaced by the marker, the rest byte-identical) and the
/// resulting output; an Exempt row checks no finding and identical output.
pub(super) fn run(rows: Vec<Row>) {
    let mut failures = Vec::new();
    for row in rows {
        let (found, out) = redactor_on(&row.text);
        let inspect = inspect_id_findings(&row.text);
        let redactor_id = found.iter().any(|d| d.contains(ID_RULE));
        match row.expect {
            Expect::Exempt => {
                if !found.is_empty() || out != row.text {
                    failures.push(format!(
                        "{}: redactor fired {found:?} or changed the text",
                        row.name
                    ));
                }
                if !inspect.is_empty() {
                    failures.push(format!("{}: inspect fired {inspect:?}", row.name));
                }
            }
            Expect::Fires => {
                let mut want = row.text.clone();
                for id in ids_in(&row.text) {
                    want = want.replace(&id, REDACTED);
                }
                // The splice writer may add one barrier space beside a marker,
                // so compare without markers and spaces.
                let bare = |s: &str| s.replace(REDACTED, "").replace(' ', "");
                let same = out.contains(REDACTED) && bare(&out) == bare(&want);
                if !redactor_id || !same {
                    failures.push(format!(
                        "{}: redactor rule {redactor_id}, output as expected {same}",
                        row.name
                    ));
                }
                if inspect.is_empty() {
                    failures.push(format!("{}: inspect did not fire", row.name));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} row(s) wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A 40-character string of `[A-Za-z0-9/+]` with at least one upper-case
/// letter, one lower-case letter and one digit, from `seed`.
pub(super) fn secret40(seed: u64) -> String {
    const SET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
    let mut state = seed | 1;
    let mut out: Vec<u8> = (0..40)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            SET[usize::try_from(state >> 33).expect("fits") % SET.len()]
        })
        .collect();
    out[0] = b'Q';
    out[1] = b'w';
    out[2] = b'7';
    String::from_utf8(out).expect("ascii")
}

/// Parsed, JSON-text and over-cap leaf forms of an object `{name: value}`.
pub(super) fn leaf_forms(name: &str, value: &str) -> Vec<(&'static str, Value)> {
    let object = json!({ name: value });
    let pad = "x".repeat((1 << 20) + 1024);
    let big = json!({ name: value, "pad": pad }).to_string();
    vec![
        ("parsed", object.clone()),
        ("json_text", json!(object.to_string())),
        ("over_cap", json!(big)),
    ]
}
