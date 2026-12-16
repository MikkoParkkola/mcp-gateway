// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Binary content parts must not trip the credential scan. Each assertion
//! message carries finding descriptions only, never matched values.

use super::*;
use base64::Engine;

/// Deterministic xorshift bytes: a seed reproduces the image.
fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn image_item(seed: u64) -> Value {
    let data = base64::engine::general_purpose::STANDARD.encode(random_bytes(seed, 200 * 1024));
    json!({"type": "image", "mimeType": "image/png", "data": data})
}

/// A presigned-style URL whose credential value is built from parts, so no
/// key-shaped literal appears in source.
fn presigned_url(seed: u64) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let tail: String = random_bytes(seed, 16)
        .iter()
        .map(|b| char::from(alphabet[usize::from(*b) % alphabet.len()]))
        .collect();
    let key_id = ["AK", "IA"].concat() + &tail;
    format!(
        "https://bucket.s3.amazonaws.com/att.png?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={key_id}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20261215T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host\
         &X-Amz-Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
}

/// The verdict's `allowed` and finding descriptions for `response`, which the
/// inspection may rewrite.
fn descriptions(response: &mut Value) -> (bool, Vec<String>) {
    let firewall = Firewall::from_config(FirewallConfig::default(), None);
    let verdict = inspected_response(&firewall, response);
    let found = verdict
        .findings
        .iter()
        .map(|f| f.description.clone())
        .collect();
    (verdict.allowed, found)
}

/// Inspect `original`: allowed, no finding, the payload byte-identical.
fn assert_delivered_untouched(original: &Value, case: &str) {
    let mut response = original.clone();
    let (allowed, found) = descriptions(&mut response);
    assert!(allowed, "{case}: blocked");
    assert!(found.is_empty(), "{case}: fired {found:?}");
    assert_eq!(&response, original, "{case}: payload changed");
}

#[test]
fn image_part_alone_raises_no_finding() {
    for seed in 1..=8u64 {
        assert_delivered_untouched(
            &json!({"content": [image_item(seed * 7919)]}),
            &format!("case a, seed {seed}"),
        );
    }
}

#[test]
fn image_plus_presigned_url_text_raises_no_finding() {
    assert_delivered_untouched(
        &json!({"content": [
            image_item(42),
            {"type": "text", "text": presigned_url(42)},
        ]}),
        "case b",
    );
}

#[test]
fn realistic_mixed_result_raises_no_finding() {
    assert_delivered_untouched(
        &json!({"content": [
            {"type": "text", "text": "Attachment photo.png, 200 KB, image/png"},
            image_item(99),
            {"type": "resource", "resource": {
                "uri": presigned_url(99), "mimeType": "image/png", "text": "photo.png"}},
        ]}),
        "case c",
    );
}

/// Log lines written at any level while `run` runs (a thread-scoped subscriber).
fn logged_lines(run: impl FnOnce()) -> Vec<String> {
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    crate::test_log_capture::keep_interest_open();
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let bytes = sink.0.lock().expect("sink").clone();
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A Block with two findings logs category, severity and rule on EACH WARN
/// event, and no captured event at any level holds a matched value.
#[test]
fn a_blocked_response_logs_category_and_rule_but_not_the_value() {
    let firewall = Firewall::from_config(FirewallConfig::default(), None);
    let aws = ["AK", "IA"].concat() + "QRSTUVWX12345678";
    let github = ["gh", "p_"].concat() + &"abcdefghij0123456789".repeat(2)[..36];
    let mut response = json!({"content": [
        {"type": "text", "text": format!("key {aws} and token {github}")}
    ]});
    let mut verdict = None;
    let lines = logged_lines(|| {
        verdict = Some(
            firewall
                .check_response_artifact(
                    firewall.startup_policy(),
                    &mut response,
                    &[target("backend-a", "get_attachment")],
                    &correlation(),
                    ResponseArtifactKind::FinalResponse,
                    ResponseMutationPolicy::Immutable,
                )
                .expect("a nonempty target"),
        );
    });
    assert!(
        !verdict.expect("ran").allowed,
        "an immutable credential blocks"
    );
    let blocks: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("WARN") && line.contains("response blocked by finding"))
        .collect();
    assert_eq!(blocks.len(), 2, "one WARN per finding: {lines:?}");
    for (rule, line) in [
        (
            "AWS Access Key ID",
            blocks.iter().find(|l| l.contains("AWS Access Key ID")),
        ),
        (
            "GitHub Personal Access Token",
            blocks.iter().find(|l| l.contains("GitHub Personal")),
        ),
    ] {
        let line = line.unwrap_or_else(|| panic!("no WARN for {rule}: {lines:?}"));
        assert!(line.contains("category=Credentials"), "category: {line}");
        assert!(line.contains("severity=High"), "severity: {line}");
        assert!(line.contains(rule), "rule: {line}");
    }
    for line in &lines {
        assert!(
            !line.contains(&aws) && !line.contains(&github),
            "a matched value reached the log: {line}"
        );
    }
}
