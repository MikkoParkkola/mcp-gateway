// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A labelled AWS secret access key beside a presigned link whose key id is
//! exempt (MIK-11418.AWSSK.5): in the same payload the secret is redacted and
//! the link's key id survives, in plain text, in JSON carried as text, in an
//! over-cap leaf, and the raw credential spans (logs) cover both.

use serde_json::json;

use super::aws_link_fixtures::{ID_RULE, both_ids, link};
use super::awssk_fixtures::{fired, scan, value};
use super::{REDACTED, Redactor};

/// `text` holds a link and then the labelled secret. The secret is gone, the
/// marker is there, the link and its key id are as sent, and the key-ID rule
/// stayed quiet.
fn secret_redacted_link_kept(leaf: &serde_json::Value, secret: &str, akia: &str, form: &str) {
    let (found, out) = scan(leaf);
    assert!(fired(&found), "{form}: {found:?}");
    assert!(
        !found.iter().any(|d| d.contains(ID_RULE)),
        "{form}: the exempt id fired: {found:?}"
    );
    let shown = out.to_string();
    assert!(!shown.contains(secret), "{form}: secret kept: {shown}");
    assert!(shown.contains(REDACTED), "{form}: no marker: {shown}");
    assert!(shown.contains(akia), "{form}: the link's id was redacted");
}

#[test]
fn a_labelled_secret_beside_a_presigned_link_is_redacted_and_the_link_kept() {
    let secret = value(11);
    for akia in both_ids() {
        let text = format!("{} AWS_SECRET_ACCESS_KEY={secret}", link(&akia));
        let pad = "x".repeat(super::B2_MAX_LEAF_BYTES + 1024);
        let big = json!({ "note": text, "pad": pad }).to_string();
        assert!(big.len() > super::B2_MAX_LEAF_BYTES, "under the cap");
        for (form, leaf) in [
            ("text", json!(text)),
            ("json_text", json!(json!({ "note": text }).to_string())),
            ("over_cap", json!(big)),
        ] {
            secret_redacted_link_kept(&leaf, &secret, &akia, form);
        }
    }
}

/// The raw matcher behind log masking applies no exemption: it covers the
/// secret and, as it always has, the link's key id.
#[test]
fn the_raw_spans_cover_a_labelled_secret_beside_a_presigned_link() {
    let secret = value(12);
    for akia in both_ids() {
        let text = format!("{} AWS_SECRET_ACCESS_KEY={secret}", link(&akia));
        let spans = Redactor::new().credential_spans(&text);
        let covers = |needle: &str| {
            let at = text.find(needle).expect("in the text");
            spans
                .iter()
                .any(|&(a, b)| a <= at && at + needle.len() <= b)
        };
        assert!(covers(&secret), "the secret is not covered: {spans:?}");
        assert!(covers(&akia), "the id is not covered: {spans:?}");
    }
}
