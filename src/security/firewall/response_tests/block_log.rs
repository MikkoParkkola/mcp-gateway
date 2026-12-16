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

/// Every finding of a Block has its own WARN line, and the captured lines
/// carry exactly the expected (category, severity, rule, server, tool) fields,
/// repeats counted, so a wrong severity or a rule in another field fails; no
/// captured line holds a secret.
fn assert_each_finding_logged(
    verdict: &FirewallVerdict,
    lines: &[String],
    category: &str,
    secrets: &[&str],
) {
    assert!(!verdict.allowed, "the fixture must block");
    assert!(!verdict.findings.is_empty(), "a block carries a finding");
    let mut logged: Vec<String> = lines
        .iter()
        .filter(|line| line.contains("WARN"))
        .filter_map(|line| {
            line.split_once("response blocked by finding ")
                .map(|(_, fields)| fields)
        })
        .map(|fields| fields.trim_end().to_owned())
        .collect();
    let mut expected: Vec<String> = verdict
        .findings
        .iter()
        .map(|finding| {
            assert_eq!(format!("{:?}", finding.scan_type), category);
            format!(
                "category={category} severity={:?} rule={} server=\"gateway\" tool=\"gateway_execute\"",
                finding.severity, finding.description
            )
        })
        .collect();
    logged.sort();
    expected.sort();
    assert_eq!(logged, expected, "block lines vs findings: {lines:?}");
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

/// An allowed answer logs no block, including one that has a real finding
/// under a Warn verdict.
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

#[test]
fn a_warn_verdict_with_a_real_finding_logs_no_block_line() {
    let (firewall, _dir, _path) = response_fixture(FirewallConfig {
        rules: vec![response_rule("inspect_me", FirewallAction::Warn)],
        ..FirewallConfig::default()
    });
    let mut response = json!({"content": [{"type": "text", "text": INJECTION}]});
    let (verdict, lines) = blocked(&firewall, &mut response, ResponseMutationPolicy::Redact);
    assert!(verdict.allowed, "a Warn verdict delivers");
    assert!(!verdict.findings.is_empty(), "the finding is real");
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("response blocked by finding")),
        "{lines:?}"
    );
}
