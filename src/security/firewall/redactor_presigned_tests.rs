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

/// A `SigV4` signature: 64 hex digits.
const SIG: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

fn presigned(id: &str) -> String {
    format!(
        "https://b.s3.amazonaws.com/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={id}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20261215T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host\
         &X-Amz-Signature={SIG}"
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

fn assert_exempt(value: impl Into<Value>) {
    let value = value.into();
    let (found, out) = scan(&value);
    assert!(found.is_empty(), "fired {found:?} on {value}");
    assert_eq!(out, value, "an exempt value is not rewritten");
}

fn assert_fires(value: impl Into<Value>) {
    let value = value.into();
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
    assert_exempt(json!(format!(
        "https://b/a.png%3FX-Amz-Algorithm%3DAWS4-HMAC-SHA256\
         %26X-Amz-Credential%3D{}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request\
         %26X-Amz-Signature%3D{SIG}",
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
    assert_fires(json!(url.replace(&format!("&X-Amz-Signature={SIG}"), "")));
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

/// A presigned URL as a key of JSON text over the streaming threshold: the
/// key is redacted, the id removed (regression row: a key never took the
/// exemption in either walk).
#[test]
fn a_presigned_url_as_a_json_text_key_is_redacted_over_the_threshold() {
    let url = presigned(&id(TAIL));
    let pad = "x".repeat(B2_MAX_LEAF_BYTES + 1024);
    let text = json!({ url.clone(): 1, "pad": pad }).to_string();
    assert!(text.len() > B2_MAX_LEAF_BYTES);
    let (found, out) = scan(&json!(text));
    assert!(
        found.iter().any(|d| d.contains("AWS Access Key ID")),
        "{found:?}"
    );
    assert!(!out.as_str().expect("string").contains(&id(TAIL)));
}

/// The algorithm and the signature must be in the SAME URL as the credential
/// (regression rows over the proof the first design lacked).
#[test]
fn algorithm_and_signature_in_another_url_do_not_exempt() {
    let bare = id(TAIL);
    let credential =
        format!("https://h/?X-Amz-Credential={bare}%2F20261215%2Feu-west-1%2Fs3%2Faws4_request");
    let proof = format!("https://h/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={SIG}");
    // A separate URL, divided by whitespace, a quote, a bracket, a fragment.
    for divider in [" ", "\n", "\"", "'", "<", ">", "#"] {
        assert_fires(json!(format!("{credential}{divider}{proof}")));
        assert_fires(json!(format!("{proof}{divider}{credential}")));
    }
}

/// The credential parameter and the proof markers at different encoding levels.
#[test]
fn an_encoding_level_mismatch_between_credential_and_proof_fires() {
    let bare = id(TAIL);
    let scope = "%2F20261215%2Feu-west-1%2Fs3%2Faws4_request";
    assert_fires(json!(format!(
        "https://h/?X-Amz-Credential={bare}{scope}\
         %26X-Amz-Algorithm%3DAWS4-HMAC-SHA256%26X-Amz-Signature%3D{SIG}"
    )));
    assert_fires(json!(format!(
        "https://h/%3FX-Amz-Credential%3D{bare}{scope}\
         &X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={SIG}"
    )));
}

/// `SigV4` signatures are 64 hex digits: shorter, longer or non-hex ones do not
/// exempt.
#[test]
fn only_a_64_hex_signature_exempts() {
    let url = presigned(&id(TAIL));
    for bad in [&SIG[..16], &SIG[..32], &SIG[..63]] {
        assert_fires(json!(url.replace(SIG, bad)));
    }
    assert_fires(json!(url.replace(SIG, &format!("{SIG}a"))));
    assert_fires(json!(url.replace(SIG, &SIG.replace('0', "g"))));
}

/// A temporary-credential id and other parameter orders still exempt.
#[test]
fn temporary_ids_and_parameter_orders_are_exempt() {
    let asia = ["AS", "IA"].concat() + TAIL;
    assert_exempt(json!(presigned(&asia)));
    let scope = "%2F20261215%2Feu-west-1%2Fs3%2Faws4_request";
    // The credential first after the question mark, the signature before it.
    assert_exempt(json!(format!(
        "https://h/a?X-Amz-Credential={}{scope}&X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Signature={SIG}",
        id(TAIL)
    )));
    assert_exempt(json!(format!(
        "https://h/a?X-Amz-Signature={SIG}&X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={}{scope}",
        id(TAIL)
    )));
}

const SCOPE: &str = "%2F20261215%2Feu-west-1%2Fs3%2Faws4_request";

/// The three parameters must be query parameters of one http(s) URL.
#[test]
fn the_proof_must_be_query_parameters_of_one_url() {
    let bare = id(TAIL);
    // The proof markers in the path, the credential in the query.
    assert_fires(json!(format!(
        "https://h/a&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={SIG}\
         ?X-Amz-Credential={bare}{SCOPE}"
    )));
    // No scheme, or a scheme that is not http(s).
    assert_fires(json!(format!(
        "h/a?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={bare}{SCOPE}\
         &X-Amz-Signature={SIG}"
    )));
    assert_fires(json!(format!(
        "ftp://h/a?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={bare}{SCOPE}\
         &X-Amz-Signature={SIG}"
    )));
    // The proof in the fragment, not the query.
    assert_fires(json!(format!(
        "https://h/a?X-Amz-Credential={bare}{SCOPE}#X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Signature={SIG}"
    )));
}

/// The algorithm value must equal `AWS4-HMAC-SHA256`, not start with it.
#[test]
fn the_algorithm_value_must_equal_the_sigv4_name() {
    let url = presigned(&id(TAIL));
    for extra in ["X", "-v2", "abc", "%2F"] {
        assert_fires(json!(
            url.replace("AWS4-HMAC-SHA256&", &format!("AWS4-HMAC-SHA256{extra}&"))
        ));
    }
}

/// `aws4_request` must end the credential value.
#[test]
fn the_scope_must_end_the_credential_value() {
    let bare = id(TAIL);
    let tail = format!("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={SIG}");
    for extra in ["X", "_x", "%2Fextra", "/extra", "-x", "%2d"] {
        assert_fires(json!(format!(
            "https://h/a?{tail}&X-Amz-Credential={bare}{SCOPE}{extra}"
        )));
    }
    // The credential last in the URL, or followed by the next parameter at the
    // URL's own encoding level (`&` plain, `%26` encoded).
    for end in ["", "&X-Amz-Date=20261215T000000Z"] {
        assert_exempt(json!(format!(
            "https://h/a?{tail}&X-Amz-Credential={bare}{SCOPE}{end}"
        )));
    }
    for end in ["", "%26X-Amz-Date%3D1"] {
        assert_exempt(json!(format!(
            "https://h/a%3FX-Amz-Algorithm%3DAWS4-HMAC-SHA256%26X-Amz-Signature%3D{SIG}\
             %26X-Amz-Credential%3D{bare}{SCOPE}{end}"
        )));
    }
}

/// Another rule removes bytes the exemption relied on: the id goes too, and a
/// second scan finds nothing (idempotence is asserted by `scan`).
#[test]
fn a_rule_that_replaces_proof_bytes_withdraws_the_exemption() {
    let slack = ["xo", "xb-0123456789abcdef"].concat();
    let url = presigned(&id(TAIL)).replace("eu-west-1", &slack);
    let (found, out) = scan(&json!(url));
    assert!(found.iter().any(|d| d.contains("Slack Token")), "{found:?}");
    assert!(
        found.iter().any(|d| d.contains("AWS Access Key ID")),
        "the id is redacted with its scope: {found:?}"
    );
    let out = out.as_str().expect("string");
    assert!(!out.contains(&id(TAIL)) && !out.contains(&slack), "{out}");
}

/// One over-cap leaf holding a URL-shaped key and an exempt URL value: the key
/// is redacted, the value's id stays.
#[test]
fn a_url_key_and_an_exempt_url_value_in_one_over_cap_leaf() {
    let key_id = id("KEYKEYKE12345678");
    let value_id = id("VALVALVA87654321");
    let pad = "x".repeat(B2_MAX_LEAF_BYTES + 1024);
    let text = json!({ presigned(&key_id): presigned(&value_id), "pad": pad }).to_string();
    assert!(text.len() > B2_MAX_LEAF_BYTES);
    let (found, out) = scan(&json!(text));
    assert!(
        found.iter().any(|d| d.contains("AWS Access Key ID")),
        "{found:?}"
    );
    let out = out.as_str().expect("string");
    assert!(!out.contains(&key_id), "the key's id is redacted");
    assert!(out.contains(&value_id), "the value's id stays");
}
