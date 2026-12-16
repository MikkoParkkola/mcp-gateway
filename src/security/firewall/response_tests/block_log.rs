// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A blocked response says why in the log: each finding's category, severity
//! and rule at WARN, never the matched text.

use super::*;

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

/// Inspect `response` under `mutation` with `firewall`, capturing the log.
fn blocked(
    firewall: &Firewall,
    response: &mut Value,
    mutation: ResponseMutationPolicy,
) -> (FirewallVerdict, Vec<String>) {
    let mut verdict = None;
    let lines = logged_lines(|| {
        verdict = Some(
            firewall
                .check_response_artifact(
                    firewall.startup_policy(),
                    response,
                    &[target("backend-a", "inspect_me")],
                    &correlation(),
                    ResponseArtifactKind::FinalResponse,
                    mutation,
                )
                .expect("a nonempty target"),
        );
    });
    (verdict.expect("ran"), lines)
}

/// Every finding of a Block has its own WARN line naming its category,
/// severity and rule; no captured line holds a secret.
fn assert_each_finding_logged(
    verdict: &FirewallVerdict,
    lines: &[String],
    category: &str,
    secrets: &[&str],
) {
    assert!(!verdict.allowed, "the fixture must block");
    assert!(!verdict.findings.is_empty(), "a block carries a finding");
    let warns: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("WARN") && line.contains("response blocked by finding"))
        .collect();
    assert_eq!(
        warns.len(),
        verdict.findings.len(),
        "one WARN per finding: {lines:?}"
    );
    for finding in &verdict.findings {
        let line = warns
            .iter()
            .find(|line| line.contains(&finding.description))
            .unwrap_or_else(|| panic!("no WARN for {:?}: {lines:?}", finding.description));
        assert!(
            line.contains(&format!("category={category}")),
            "category: {line}"
        );
        assert!(line.contains("severity="), "severity: {line}");
        assert!(line.contains("rule="), "rule: {line}");
    }
    for line in lines {
        assert!(
            secrets.iter().all(|secret| !line.contains(secret)),
            "a matched value reached the log: {line}"
        );
    }
}

/// A credential pattern's block names the pattern.
#[test]
fn a_credential_pattern_block_logs_its_rule() {
    let (firewall, _dir, _path) = response_fixture(FirewallConfig::default());
    let aws = ["AK", "IA"].concat() + "QRSTUVWX12345678";
    let mut response = json!({"content": [{"type": "text", "text": format!("key {aws}")}]});
    let (verdict, lines) = blocked(&firewall, &mut response, ResponseMutationPolicy::Immutable);
    assert_each_finding_logged(&verdict, &lines, "Credentials", &[&aws]);
    assert!(
        lines.iter().any(|l| l.contains("AWS Access Key ID")),
        "{lines:?}"
    );
}

/// A credential-named member's block names its family.
#[test]
fn a_member_name_block_logs_its_rule() {
    let (firewall, _dir, _path) = response_fixture(FirewallConfig::default());
    let secret = "Zy9Xw8Vu7Ts6Rq5Pn4Om3Lk2";
    let mut response = json!({"content": [{"type": "text", "text": "x"}], "api_key": secret});
    let (verdict, lines) = blocked(&firewall, &mut response, ResponseMutationPolicy::Immutable);
    assert_each_finding_logged(&verdict, &lines, "Credentials", &[secret]);
}

/// A prompt-injection block names the scanner's pattern.
#[test]
fn a_prompt_injection_block_logs_its_rule() {
    let (firewall, _dir, _path) = response_fixture(FirewallConfig {
        rules: vec![response_rule("inspect_me", FirewallAction::Block)],
        ..FirewallConfig::default()
    });
    let mut response = json!({"content": [{"type": "text", "text": INJECTION}]});
    let (verdict, lines) = blocked(&firewall, &mut response, ResponseMutationPolicy::Redact);
    assert_each_finding_logged(&verdict, &lines, "PromptInjection", &[INJECTION]);
}

/// An allowed answer logs no block.
#[test]
fn an_allowed_answer_logs_no_block_line() {
    let (firewall, _dir, _path) = response_fixture(FirewallConfig::default());
    let mut response = json!({"content": [{"type": "text", "text": "hello"}]});
    let (verdict, lines) = blocked(&firewall, &mut response, ResponseMutationPolicy::Immutable);
    assert!(verdict.allowed);
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("response blocked by finding")),
        "{lines:?}"
    );
}
