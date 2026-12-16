// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A real SDK-shaped presigned link in an attachment answer is delivered
//! untouched: allowed, no finding, byte-identical, on the redact path and on
//! the immutable path (where a changed value would block the answer).

use super::*;
use base64::Engine;

/// A presigned link as an SDK writes it, the id built from parts; `kind` is
/// the key prefix (`AKIA` or `ASIA`).
fn sdk_link(kind: &str) -> String {
    let (a, b) = kind.split_at(2);
    let id = [a, b, "ABCDEFGH12345678"].concat();
    format!(
        "https://bucket.s3.eu-west-1.amazonaws.com/uploads/shot.png?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={id}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20261215T101500Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host\
         &X-Amz-Signature={}",
        "0123456789abcdef".repeat(4)
    )
}

const KINDS: [&str; 2] = ["AKIA", "ASIA"];

/// Deterministic bytes for an image item.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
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

/// Inspect `original` under `mutation`; allowed, no finding, same bytes.
fn assert_delivered_untouched(original: &Value, mutation: ResponseMutationPolicy, case: &str) {
    let firewall = Firewall::from_config(FirewallConfig::default(), None);
    let mut response = original.clone();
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
    let found: Vec<&str> = verdict
        .findings
        .iter()
        .map(|f| f.description.as_str())
        .collect();
    assert!(verdict.allowed, "{case}: blocked, findings {found:?}");
    assert!(found.is_empty(), "{case}: fired {found:?}");
    assert_eq!(&response, original, "{case}: payload changed");
}

/// A Linear-shaped JSON answer (an issue with an attachment and a Markdown
/// body) whose text holds the link twice.
#[test]
fn a_linear_shaped_answer_with_a_markdown_body_is_delivered() {
    for kind in KINDS {
        let link = sdk_link(kind);
        let issue = json!({
            "issue": {
                "id": "ENG-1",
                "title": "Screenshot attached",
                "description": format!("Steps:\n\n1. Open it\n2. See ![shot]({link})\n\n> note"),
                "attachments": [{"title": "shot.png", "url": link}],
            }
        });
        let answer = json!({"content": [{"type": "text", "text": issue.to_string()}]});
        for (mutation, case) in [
            (ResponseMutationPolicy::Redact, "redact"),
            (ResponseMutationPolicy::Immutable, "immutable"),
        ] {
            assert_delivered_untouched(&answer, mutation, &format!("{kind} {case}"));
        }
    }
}

/// An image content item plus a text item holding the link (the shape of the
/// reported attachment fetch; not a claim about any one backend's answer).
#[test]
fn image_item_plus_link_delivered() {
    let data = base64::engine::general_purpose::STANDARD.encode(bytes(77, 200 * 1024));
    for kind in KINDS {
        let answer = json!({"content": [
            {"type": "image", "mimeType": "image/png", "data": data},
            {"type": "text", "text": format!("Download within 1 hour: {}", sdk_link(kind))},
        ]});
        for (mutation, case) in [
            (ResponseMutationPolicy::Redact, "redact"),
            (ResponseMutationPolicy::Immutable, "immutable"),
        ] {
            assert_delivered_untouched(&answer, mutation, &format!("{kind} {case}"));
        }
    }
}

/// A resource item whose uri is the link.
#[test]
fn a_resource_item_with_the_link_as_its_uri_is_delivered() {
    for kind in KINDS {
        let answer = json!({"content": [
            {"type": "resource", "resource": {"uri": sdk_link(kind), "mimeType": "image/png"}}
        ]});
        assert_delivered_untouched(&answer, ResponseMutationPolicy::Immutable, kind);
    }
}

/// A link plus a labelled secret in one answer is refused on both paths, and
/// the secret never reaches the delivered payload.
#[test]
fn a_link_beside_a_labelled_secret_is_refused_on_both_paths() {
    let secret = ["Qw7+/", "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1LM"].concat();
    assert_eq!(secret.len(), 40);
    for kind in KINDS {
        let answer = json!({"content": [{"type": "text", "text": format!(
            "{}\nAWS_SECRET_ACCESS_KEY={secret}", sdk_link(kind)
        )}]});
        for (mutation, case) in [
            (ResponseMutationPolicy::Redact, "redact"),
            (ResponseMutationPolicy::Immutable, "immutable"),
        ] {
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
            let found: Vec<&str> = verdict
                .findings
                .iter()
                .map(|f| f.description.as_str())
                .collect();
            assert!(
                !verdict.allowed,
                "{kind} {case}: delivered; findings {found:?}"
            );
            assert!(
                found.iter().any(|d| d.contains("AWS Secret Access Key")),
                "{kind} {case}: wrong rule {found:?}"
            );
            assert!(
                !response.to_string().contains(&secret),
                "{kind} {case}: secret delivered"
            );
        }
    }
}
