// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! C4: the exemption is for value sites only. Object keys and log masking are
//! unchanged: an id inside a link used as a key is still redacted and renamed,
//! and the raw matchers that mask logs still cover it (the stderr masker is
//! private to the transport module and is covered there). Both key prefixes
//! run in every row. Also the inspector, which fails closed, and the declared
//! limit of the stricter inspection mode.

use serde_json::{Value, json};

use super::REDACTED;
use super::aws_link_fixtures::{ID_RULE, both_ids, id, link};
use super::awssk_fixtures::redactor;
use crate::security::response_inspect::inspect_response;

fn scan(value: &Value) -> (Vec<String>, Value) {
    let mut out = value.clone();
    let found = redactor().scan_and_redact(&mut out);
    (found.into_iter().map(|f| f.description).collect(), out)
}

/// The key-ID rule fires on `value`, the id is gone and the marker is there;
/// a second scan finds nothing new.
fn fires_and_hides_the_id(value: impl Into<Value>, akia: &str) {
    let value = value.into();
    let (found, out) = scan(&value);
    assert!(
        found.iter().any(|d| d.contains(ID_RULE)),
        "{found:?} on {value}"
    );
    let shown = out.to_string();
    assert!(!shown.contains(akia), "the id survived: {shown}");
    assert!(shown.contains(REDACTED), "no marker: {shown}");
    let (again, twice) = scan(&out);
    assert!(
        again.is_empty() && twice == out,
        "not idempotent: {again:?}"
    );
}

#[test]
fn a_link_as_an_object_key_is_still_redacted_and_renamed() {
    for akia in both_ids() {
        let l = link(&akia);
        fires_and_hides_the_id(json!({ l.clone(): 1 }), &akia);
        fires_and_hides_the_id(json!(json!({ l.clone(): 1 }).to_string()), &akia);
        fires_and_hides_the_id(json!({ l.clone(): 1, "other": 2 }), &akia);
    }
}

#[test]
fn a_link_as_a_key_over_the_streaming_threshold_is_still_redacted() {
    for akia in both_ids() {
        let l = link(&akia);
        let pad = "x".repeat((1 << 20) + 1024);
        fires_and_hides_the_id(
            json!(json!({ l.clone(): 1, "pad": pad }).to_string()),
            &akia,
        );
    }
}

#[test]
fn a_key_and_an_exempt_value_in_one_leaf_each_get_their_own_verdict() {
    for key_id in both_ids() {
        let value_id = id("AKIA", "VALVALVA87654321");
        let text = json!({ link(&key_id): link(&value_id) }).to_string();
        let (found, out) = scan(&json!(text));
        assert!(found.iter().any(|d| d.contains(ID_RULE)), "{found:?}");
        let out = out.as_str().expect("string");
        assert!(!out.contains(&key_id), "the key's id is redacted");
        assert!(out.contains(&value_id), "the value's id stays");
    }
}

/// The raw matchers behind log masking cover the id inside a link: the
/// redactor's own and the one `secret_redaction` exposes.
#[test]
fn the_raw_matchers_for_logs_still_mask_the_id_inside_a_link() {
    for akia in both_ids() {
        let l = link(&akia);
        let start = l.find(&akia).expect("id in link");
        for (name, spans) in [
            ("redactor", redactor().credential_spans(&l)),
            (
                "secret_redaction",
                crate::security::secret_redaction::credential_spans(&l),
            ),
        ] {
            assert!(
                spans.iter().any(|&(a, b)| a <= start && start + 20 <= b),
                "{name} must cover the id: {spans:?}"
            );
        }
    }
}

/// Declared limit, pinned so a change is noticed: the response inspector's
/// stricter mode refuses any 64-hex string, so a signed link stays refused
/// there (a separate ticket). The fixture holds no other blocking pattern (no
/// key ID, no other secret), so the 64-hex finding is the one that blocks.
#[test]
fn the_stricter_inspection_mode_still_refuses_a_64_hex_signature() {
    let text = format!(
        "https://h/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={}",
        "0123456789abcdef".repeat(4)
    );
    let verdict = inspect_response(&text, true);
    let found: Vec<&str> = verdict.findings.iter().map(|f| f.description).collect();
    assert_eq!(found.len(), 1, "only the signature fires: {found:?}");
    assert!(found[0].contains("64-hex"), "the 64-hex rule: {found:?}");
    assert!(verdict.should_block, "the 64-hex finding itself blocks");
    assert!(
        !inspect_response(&text, false).should_block,
        "observe mode logs it only"
    );
}

/// The inspector fails closed: its text can hold object keys (the `result`
/// fallback serializes them, the egress text lists every key), so it never
/// waives an id. A key holding a link-shaped id is a finding there, for both
/// prefixes, through the fallback extraction and as plain text.
#[test]
fn the_inspector_reports_an_id_held_by_a_key() {
    use crate::security::response_inspect::extract_text_from_result;
    for akia in both_ids() {
        let keyed = json!({"result": { link(&akia): 1 }});
        let text = extract_text_from_result(&keyed);
        assert!(
            text.contains(&akia),
            "the fallback text holds the key: {text}"
        );
        for text in [text, link(&akia)] {
            let verdict = inspect_response(&text, true);
            assert!(
                verdict
                    .findings
                    .iter()
                    .any(|f| f.description.contains("AWS access key ID")),
                "{akia}: no key-ID finding in {text}"
            );
        }
    }
}
