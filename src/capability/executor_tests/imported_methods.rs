// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! With which methods an imported tool sends a body.

use super::*;

/// What the import makes of `operation` as this method of `/t`: the file, or
/// why there is none.
fn made(host: &str, method: &str, operation: &Value) -> Outcome<String> {
    let document = json!({
        "openapi": "3.0.0",
        "info": { "title": "T", "version": "1" },
        "servers": [{ "url": format!("http://{host}") }],
        "paths": { "/t": { method: operation } },
    });
    let converted = OpenApiConverter::new().report_string(&document.to_string());
    let converted = converted.map_err(|e| e.to_string())?;
    let tool = converted.tools.into_iter().next();
    tool.map(|tool| tool.yaml)
        .ok_or_else(|| converted.not_imported.to_string())
}

fn with_ids(required: bool) -> Value {
    let ids = json!({ "ids": { "type": "array", "items": { "type": "integer" } } });
    let mut operation = takes_body(&json!([parameter("q", "query")]), JSON, &object(&ids));
    operation["requestBody"]["required"] = json!(required);
    operation
}

/// Without its body, a call to delete two things could delete them all.
#[tokio::test]
async fn a_delete_sends_the_body_the_document_names() {
    for required in [true, false] {
        let file_for = |host: &str| made(host, "delete", &with_ids(required));
        let arguments = json!({ "q": "x", "ids": [1, 2] });
        let got = request_of(file_for, arguments).await.unwrap();
        assert_eq!(got.json(), json!({ "ids": [1, 2] }), "{got:?}");
        assert_eq!(got.header("content-type"), Some(JSON));
        assert_eq!(got.query, [("q".to_string(), "x".to_string())]);
    }
}

/// Guard: also not an empty one, which some services refuse.
#[tokio::test]
async fn a_delete_without_a_body_in_the_document_sends_none() {
    let operation = takes(&json!([parameter("q", "query")]));
    let file_for = |host: &str| made(host, "delete", &operation);
    let got = request_of(file_for, json!({ "q": "x" })).await.unwrap();
    assert_eq!(got.body, "");
    assert_eq!(got.header("content-type"), None);
}

/// Where the document names no body, or nobody gave it. The length is there
/// because some servers refuse a request without it.
#[tokio::test]
async fn a_call_without_a_body_says_that_it_has_none() {
    let mut optional = takes_body(&json!([]), JSON, &json!({ "type": "array", "items": {} }));
    optional["requestBody"]["required"] = json!(false);
    let mut wrong = Vec::new();
    for method in ["post", "put", "patch"] {
        for (row, operation, arguments) in [
            ("no input", takes(&json!([])), json!({})),
            (
                "one input",
                takes(&json!([parameter("q", "query")])),
                json!({ "q": "x" }),
            ),
            ("not given", optional.clone(), json!({})),
        ] {
            let file_for = |host: &str| made(host, method, &operation);
            let got = request_of(file_for, arguments).await;
            let right = got.as_ref().is_ok_and(|got| {
                got.body.is_empty()
                    && got.header("content-length") == Some("0")
                    && got.header("content-type").is_none()
            });
            if !right {
                wrong.push(format!("{method}, {row}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_method_that_sends_no_body_gives_no_tool_when_the_body_is_required() {
    for method in ["get", "head", "options"] {
        let reason = made("api.kivi.test", method, &with_ids(true)).expect_err("no tool");
        assert!(
            reason.contains("sends no body with this method"),
            "{reason}"
        );
    }
}

/// An input that is listed and never sent would mislead the caller.
#[test]
fn a_method_that_sends_no_body_lists_no_input_of_an_optional_one() {
    for method in ["get", "head", "options"] {
        let yaml = made("api.kivi.test", method, &with_ids(false)).expect("a tool");
        let input = parse_capability(&yaml).expect("it parses").schema.input;
        let inputs: Vec<_> = input["properties"].as_object().unwrap().keys().collect();
        assert_eq!(inputs, ["q"]);
    }
}
