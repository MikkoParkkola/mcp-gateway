// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Presigned-URL access key ids: one matrix over plain text, parsed values,
//! JSON text, the streaming walk and keys. Ids are built from parts so no
//! key-shaped literal appears in source.

use super::*;
use serde_json::json;

const AWS: &str = "Credential detected: AWS Access Key ID";

fn id(tail: &str) -> String {
    ["AK", "IA"].concat() + tail
}

fn presigned(id: &str) -> String {
    format!(
        "https://b.s3.amazonaws.com/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={id}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20261215T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host\
         &X-Amz-Signature=0123456789abcdef0123456789abcdef"
    )
}

const TAIL: &str = "ABCDEFGH12345678";

/// Redact a copy of `value`; return the findings' descriptions and the result.
/// A second scan over the result must find nothing and change nothing.
fn scan(value: &Value) -> (Vec<String>, Value) {
    let redactor = Redactor::new();
    let mut once = value.clone();
    let found = redactor.scan_and_redact(&mut once);
    let mut twice = once.clone();
    let again = redactor.scan_and_redact(&mut twice);
    assert!(again.is_empty(), "second pass found {again:?}");
    assert_eq!(twice, once, "second pass changed the output");
    (found.into_iter().map(|f| f.description).collect(), once)
}

fn assert_exempt(value: Value) {
    let (found, out) = scan(&value);
    assert!(found.is_empty(), "fired {found:?} on {value}");
    assert_eq!(out, value, "an exempt value is not rewritten");
}

fn assert_fires(value: Value) {
    let (found, out) = scan(&value);
    assert!(
        found.iter().any(|d| d.contains("AWS Access Key ID")),
        "no AWS finding on {value}: {found:?}"
    );
    assert_ne!(out, value, "a fired value is redacted");
}

#[test]
fn presigned_value_is_exempt_in_every_value_shape() {
    let url = presigned(&id(TAIL));
    assert_exempt(json!(url));
    assert_exempt(json!(format!("see {url} for the file")));
    assert_exempt(json!({"content": [{"type": "text", "text": url}]}));
    assert_exempt(json!(json!({"url": url}).to_string()));
    assert_exempt(json!(json!([url, "x"]).to_string()));
    assert_exempt(json!(url.replace("X-Amz-Credential", "x-amz-credential")));
    // The encoded separators and equals sign, at one level throughout.
    let sig = "0123456789abcdef";
    assert_exempt(json!(format!(
        "https://b/a.png%3FX-Amz-Algorithm%3DAWS4-HMAC-SHA256\
         %26X-Amz-Credential%3D{}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         %26X-Amz-Signature%3D{sig}",
        id(TAIL)
    )));
    // The same, with an unencoded scope.
    assert_exempt(json!(url.replace("%2F", "/")));
}

/// The reported case: plain `&` and `=` around a `%2F`-encoded scope, as an
/// S3 presigned attachment URL carries it, after a long multibyte prefix.
#[test]
fn reported_case_presigned_attachment_url_is_exempt() {
    let url = presigned(&id(TAIL));
    assert_exempt(json!(url));
    assert_exempt(json!(format!("{}{url}", "€".repeat(5000))));
    assert_exempt(json!({"content": [{"type": "resource", "resource": {"uri": url}}]}));
}

#[test]
fn malformed_or_mixed_context_still_fires() {
    let url = presigned(&id(TAIL));
    // Mixed prefix levels.
    assert_fires(json!(
        url.replace("&X-Amz-Credential=", "%26X-Amz-Credential=")
    ));
    assert_fires(json!(
        url.replace("&X-Amz-Credential=", "&X-Amz-Credential%3D")
    ));
    // Mixed scope separators.
    assert_fires(json!(url.replace("%2F20261215%2F", "/20261215%2F")));
    // A malformed scope: no date, a short date, no region, no service, no terminator.
    for scope in [
        "%2Feu-west-1%2Fs3%2Faws4_request",
        "%2F2026121%2Feu-west-1%2Fs3%2Faws4_request",
        "%2F20261215%2Fs3%2Faws4_request",
        "%2F20261215%2Feu-west-1%2Faws4_request",
        "%2F20261215%2Feu-west-1%2Fs3",
    ] {
        let bad = url.replace("%2F20261215%2Feu-west-1%2Fs3%2Faws4_request", scope);
        assert_fires(json!(bad));
    }
    // The same URL without its algorithm, or without its signature.
    assert_fires(json!(url.replace("X-Amz-Algorithm=AWS4-HMAC-SHA256&", "")));
    assert_fires(json!(
        url.replace("&X-Amz-Signature=0123456789abcdef0123456789abcdef", "")
    ));
    // Another rule's span covers the exempt id: those bytes are still replaced.
    let conn = format!(
        "postgres://u@h/{}",
        url.replacen("https://b.s3.amazonaws.com/a.png", "", 1)
    );
    let (found, out) = scan(&json!(conn));
    assert!(
        found
            .iter()
            .any(|d| d.contains("Database Connection String")),
        "{found:?}"
    );
    assert!(!out.as_str().expect("string").contains(&id(TAIL)));
}

#[test]
fn presigned_value_over_the_streaming_threshold_is_exempt() {
    let url = presigned(&id(TAIL));
    let pad = "x".repeat(B2_MAX_LEAF_BYTES + 1024);
    let text = json!({"pad": pad, "url": url}).to_string();
    assert!(text.len() > B2_MAX_LEAF_BYTES);
    assert_exempt(json!(text));
    let bare = json!({"pad": pad, "id": id(TAIL)}).to_string();
    assert_fires(json!(bare));
}

#[test]
fn lookalikes_and_bare_ids_still_fire() {
    let bare = id(TAIL);
    let url = presigned(&bare);
    assert_fires(json!(bare));
    assert_fires(json!(format!("note: {bare} end")));
    assert_fires(json!(format!(
        "Authorization: AWS4-HMAC-SHA256 Credential={bare}/20261215/eu-west-1/s3/aws4_request"
    )));
    assert_fires(json!(url.replace("X-Amz-Credential", "X-Amz-Foo")));
    assert_fires(json!(
        url.replace("&X-Amz-Credential", "&foox-amz-credential")
    ));
    // No scope after the id.
    assert_fires(json!(url.replace("%2F20261215", "")));
    // After a space, not a query separator.
    assert_fires(json!(format!("x-amz-credential={bare}/20261215")));
    // The one parameter alone, without the algorithm and the signature.
    assert_fires(json!(format!("https://h/?X-Amz-Credential={bare}%2F2026")));
    assert_fires(json!(url.replace("&X-Amz-Signature=", "&X-Amz-Sig=")));
    assert_fires(json!(url.replace("AWS4-HMAC-SHA256", "other")));
    // An id one char longer than the rule's twenty: followed by a letter.
    assert_fires(json!(url.replace("%2F2026", "Z%2F2026")));
    // Known limit: a JSON-escaped separator is not decoded, so it fires.
    assert_fires(json!(url.replace('&', "\\u0026")));
}

#[test]
fn exempt_parameter_and_bare_id_in_one_value_redacts_only_the_bare_id() {
    let bare = id("ZYXWVUTS87654321");
    let url = presigned(&id(TAIL));
    for text in [
        format!("{url} and {bare}"),
        json!({"a": url, "b": bare}).to_string(),
    ] {
        let (found, out) = scan(&json!(text));
        assert_eq!(found, vec![AWS.to_owned()], "one finding for the bare id");
        let out = out.as_str().expect("string").to_owned();
        assert!(!out.contains(&bare), "the bare id is gone");
        assert!(out.contains(&id(TAIL)), "the exempt id stays");
        assert!(out.contains(REDACTED));
    }
}

#[test]
fn an_id_inside_a_key_is_still_redacted() {
    let url = presigned(&id(TAIL));
    // Documented limit: the exemption covers values only.
    assert_fires(json!({ url.clone(): 1 }));
    assert_fires(json!(json!({ url.clone(): 1 }).to_string()));
}

#[test]
fn the_exemption_is_tied_to_the_aws_rule_by_name() {
    assert_eq!(
        CREDENTIAL_PATTERNS[AWS_ACCESS_KEY_RULE],
        (r"(?:AKIA|ASIA)[A-Z0-9]{16}", "AWS Access Key ID")
    );
}
