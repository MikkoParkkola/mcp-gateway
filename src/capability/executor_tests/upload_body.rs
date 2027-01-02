// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `body_content_type: multipart/form-data` sends an upload. A caller fills
//! the parts the tool file names; it cannot add a part or a header line.

use super::*;
use serde_json::{Value, json};

fn upload(styles: &Value) -> RestConfig {
    serde_json::from_value(json!({
        "body_content_type": "multipart/form-data",
        "styles": styles
    }))
    .unwrap()
}

/// The boundary the request names, and its body.
fn sent(config: &RestConfig, args: &Value) -> crate::Result<(String, Vec<u8>)> {
    let executor = CapabilityExecutor::new();
    // A tool file may name the type as a header too; the one with the
    // boundary must be the only one that goes out.
    let request = executor
        .client
        .post("https://api.invalid/")
        .header(header::CONTENT_TYPE, "multipart/form-data");
    let request = executor
        .attach_request_body(request, config, args, &[])?
        .build()
        .unwrap();
    let types: Vec<_> = request
        .headers()
        .get_all(header::CONTENT_TYPE)
        .iter()
        .collect();
    assert_eq!(types.len(), 1, "{types:?}");
    let boundary = types[0]
        .to_str()
        .unwrap()
        .strip_prefix("multipart/form-data; boundary=")
        .expect("the boundary is named")
        .to_string();
    let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
    Ok((boundary, body.to_vec()))
}

/// Without its type a server takes the part for plain text.
#[test]
fn a_part_written_as_json_says_so() {
    let args = json!({ "data": { "a": 1 }, "note": "x" });
    let (boundary, body) = sent(&upload(&json!({ "data": "json" })), &args).unwrap();
    let typed: Vec<_> = parts(&boundary, &body)
        .into_iter()
        .map(|(head, text)| (head.contains("\r\nContent-Type: application/json"), text))
        .collect();
    assert!(
        typed.contains(&(true, r#"{"a":1}"#.to_string())),
        "{typed:?}"
    );
    assert!(typed.contains(&(false, "x".to_string())), "{typed:?}");
}

/// Each part as (header lines, content), split the way a server does.
fn parts(boundary: &str, body: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8(body.to_vec()).unwrap();
    let text = text
        .strip_suffix(&format!("\r\n--{boundary}--\r\n"))
        .expect("the body ends with its boundary");
    format!("\r\n{text}")
        .split(&format!("\r\n--{boundary}\r\n"))
        .skip(1)
        .map(|part| {
            let (head, content) = part.split_once("\r\n\r\n").expect("headers, then content");
            (head.to_string(), content.to_string())
        })
        .collect()
}

#[test]
fn an_upload_sends_the_decoded_file_and_the_plain_fields() {
    let args = json!({ "doc": STANDARD.encode("line 1\r\nline 2"), "note": "a b", "none": null });
    let (boundary, body) = sent(&upload(&json!({ "doc": "file" })), &args).unwrap();
    let mut parts = parts(&boundary, &body);
    parts.sort();
    let doc = "Content-Disposition: form-data; name=\"doc\"; filename=\"doc\"\r\n\
               Content-Type: application/octet-stream";
    let note = "Content-Disposition: form-data; name=\"note\"";
    assert_eq!(
        parts,
        [
            (doc.to_string(), "line 1\r\nline 2".to_string()),
            (note.to_string(), "a b".to_string()),
        ]
    );
}

#[test]
fn a_file_that_is_not_base64_is_refused_by_field() {
    for value in [
        json!("not base64!"),
        json!("abc"),
        json!(5),
        json!(["YQ=="]),
    ] {
        let refusal = sent(&upload(&json!({ "doc": "file" })), &json!({ "doc": value }))
            .expect_err("no file in this")
            .to_string();
        assert!(refusal.contains("'doc'"), "{refusal}");
        assert!(refusal.contains("base64"), "{refusal}");
        assert!(!refusal.contains("not base64!"), "repeats it: {refusal}");
    }
}

/// Without a `body` template a caller's own argument names become field names,
/// so a name is as untrusted as a value. The three escapes, and no others, are
/// those of the HTML standard, "Multipart form data":
/// <https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#multipart-form-data>.
/// A browser first turns a lone CR or LF into CRLF; here text stays as given.
#[test]
fn a_field_name_cannot_end_its_header_line() {
    for (name, written) in [
        ("a\"; filename=\"x", "a%22; filename=%22x"),
        ("a\r\nX-Added: 1", "a%0D%0AX-Added: 1"),
        ("a\nX-Added: 1", "a%0AX-Added: 1"),
        ("a\rb", "a%0Db"),
    ] {
        let plain = format!("Content-Disposition: form-data; name=\"{written}\"");
        let file = format!("{plain}; filename=\"{written}\"");
        for (styles, expected, lines) in [(json!({}), plain, 1), (json!({ name: "file" }), file, 2)]
        {
            let (boundary, body) = sent(&upload(&styles), &json!({ name: "YQ==" })).unwrap();
            let parts = parts(&boundary, &body);
            assert_eq!(parts.len(), 1, "{name:?} added a part");
            let head: Vec<_> = parts[0].0.split("\r\n").collect();
            assert_eq!(head[0], expected);
            assert_eq!(head.len(), lines, "{name:?} added a line");
        }
    }
}

#[test]
fn a_value_cannot_add_a_part() {
    let args =
        json!({ "note": "x\r\n--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin" });
    let (boundary, body) = sent(&upload(&json!({})), &args).unwrap();
    let parts = parts(&boundary, &body);
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].1, args["note"].as_str().unwrap());
}

#[test]
fn every_request_has_a_boundary_of_its_own() {
    let args = json!({ "note": "x" });
    let (first, _) = sent(&upload(&json!({})), &args).unwrap();
    let (second, _) = sent(&upload(&json!({})), &args).unwrap();
    assert_ne!(first, second);
    assert!(first.len() >= 32, "too short to be unguessable: {first}");
}

/// A name the tool file does not hold is the caller's: it cannot pick another
/// field with a bracket, and a refusal does not repeat it. The same inside a
/// field, where the refusal names the tool file's own field.
#[test]
fn an_upload_refuses_a_callers_name_with_a_bracket_or_none() {
    for (styles, args, field) in [
        (json!({}), json!({ "canary[x]": "1" }), "'body'"),
        (json!({}), json!({ "": "1" }), "'body'"),
        (json!({}), json!({ "canary": [] }), "'body'"),
        (
            json!({ "f": "brackets" }),
            json!({ "f": { "canary]": 1 } }),
            "'f'",
        ),
        (
            json!({ "f": "brackets" }),
            json!({ "f": { "canary": null } }),
            "'f'",
        ),
    ] {
        let refusal = sent(&upload(&styles), &args)
            .expect_err("refused")
            .to_string();
        assert!(refusal.contains(field), "{args}: {refusal}");
        assert!(!refusal.contains("canary"), "repeats it: {refusal}");
    }
}
