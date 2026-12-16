// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A labelled AWS secret access key in an answer is refused on both the redact
//! path and the immutable path, and the secret never reaches the delivered
//! payload. (The same answer beside a presigned link is covered once the link
//! exemption is in the base; the secret rule must refuse it on its own.)

use super::*;

/// A 40-character secret from parts.
fn secret() -> String {
    ["Qw7+/", "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1LM"].concat()
}

fn verdict_for(answer: &Value, mutation: ResponseMutationPolicy) -> (FirewallVerdict, Value) {
    let firewall = Firewall::from_config(FirewallConfig::default(), None);
    let mut response = answer.clone();
    let verdict = firewall
        .check_response_artifact(
            firewall.startup_policy(),
            &mut response,
            &[target("backend-a", "get_attachment")],
            &correlation(),
            ResponseArtifactKind::FinalResponse,
            mutation,
        )
        .expect("a nonempty target");
    (verdict, response)
}

#[test]
fn a_labelled_secret_is_refused_on_both_paths_and_never_delivered() {
    let secret = secret();
    assert_eq!(secret.len(), 40);
    let answers = [
        json!({"content": [{"type": "text", "text": format!("AWS_SECRET_ACCESS_KEY={secret}")}]}),
        json!({"content": [{"type": "text", "text": "ok"}], "aws_secret_access_key": secret}),
    ];
    for answer in &answers {
        for (mutation, case) in [
            (ResponseMutationPolicy::Redact, "redact"),
            (ResponseMutationPolicy::Immutable, "immutable"),
        ] {
            let (verdict, delivered) = verdict_for(answer, mutation);
            let found: Vec<&str> = verdict
                .findings
                .iter()
                .map(|f| f.description.as_str())
                .collect();
            assert!(!verdict.allowed, "{case}: delivered; findings {found:?}");
            assert!(
                found.iter().any(|d| d.contains("AWS Secret Access Key")),
                "{case}: wrong rule {found:?}"
            );
            // The checker's buffer: redacted on the redact path; restored whole
            // on the immutable path, where the Block refuses the answer. What
            // the client receives is pinned at the delivery chokepoint (the
            // meta-MCP delivery rows).
            match mutation {
                ResponseMutationPolicy::Redact => assert!(
                    !delivered.to_string().contains(&secret),
                    "{case}: secret kept in the redacted answer"
                ),
                _ => assert_eq!(&delivered, answer, "{case}: the protected answer changed"),
            }
        }
    }
}
