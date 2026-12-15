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

fn descriptions(response: &mut Value) -> Vec<String> {
    let firewall = Firewall::from_config(FirewallConfig::default(), None);
    let verdict = inspected_response(&firewall, response);
    verdict
        .findings
        .iter()
        .map(|f| f.description.clone())
        .collect()
}

#[test]
fn image_part_alone_raises_no_finding() {
    for seed in 1..=8u64 {
        let mut response = json!({"content": [image_item(seed * 7919)]});
        let found = descriptions(&mut response);
        assert!(found.is_empty(), "case a, seed {seed}: fired {found:?}");
    }
}

#[test]
fn image_plus_presigned_url_text_raises_no_finding() {
    let mut response = json!({"content": [
        image_item(42),
        {"type": "text", "text": presigned_url(42)},
    ]});
    let found = descriptions(&mut response);
    assert!(found.is_empty(), "case b: fired {found:?}");
}

#[test]
fn realistic_mixed_result_raises_no_finding() {
    let mut response = json!({"content": [
        {"type": "text", "text": "Attachment photo.png, 200 KB, image/png"},
        image_item(99),
        {"type": "resource", "resource": {
            "uri": presigned_url(99), "mimeType": "image/png", "text": "photo.png"}},
    ]});
    let found = descriptions(&mut response);
    assert!(found.is_empty(), "case c: fired {found:?}");
}
