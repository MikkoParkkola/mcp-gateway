// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `body_content_type: application/x-www-form-urlencoded` sends a form, and
//! the empty answer such a call often gets is a success.

use super::*;
use serde_json::{Value, json};

const FORM: &str = "application/x-www-form-urlencoded";

/// The content types and the decoded fields of a request.
type Sent = (Vec<String>, Vec<(String, String)>);

/// What `config` sends for `args`.
fn sent(config: &RestConfig, args: &Value) -> crate::Result<Sent> {
    let executor = CapabilityExecutor::new();
    // A tool file often names the type as a header too: it must not go twice.
    let request = executor
        .client
        .post("https://api.invalid/v1/items")
        .header(header::CONTENT_TYPE, FORM);
    let request = executor
        .attach_request_body(request, config, args, &[])?
        .build()
        .unwrap();
    let types = request
        .headers()
        .get_all(header::CONTENT_TYPE)
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let body = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .unwrap_or(b"");
    let mut fields: Vec<_> = url::form_urlencoded::parse(body).into_owned().collect();
    fields.sort();
    Ok((types, fields))
}

fn form(body: Option<Value>) -> RestConfig {
    RestConfig {
        body,
        body_content_type: FORM.to_string(),
        ..Default::default()
    }
}

fn fields(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut fields: Vec<_> = expected
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    fields.sort();
    fields
}

#[test]
fn a_form_body_sends_flat_fields_and_leaves_out_what_was_not_given() {
    let template = json!({ "amount": "{amount}", "note": "{note}", "confirm": "{confirm}" });
    let args = json!({ "amount": 5, "confirm": false });
    let (types, sent) = sent(&form(Some(template)), &args).unwrap();
    assert_eq!(types, [FORM]);
    assert_eq!(sent, fields(&[("amount", "5"), ("confirm", "false")]));
}

#[test]
fn a_form_body_without_a_template_sends_the_arguments() {
    let args = json!({ "note": "a&b = c", "left_out": null });
    let (types, sent) = sent(&form(None), &args).unwrap();
    assert_eq!(types, [FORM]);
    assert_eq!(sent, fields(&[("note", "a&b = c")]));
}

#[test]
fn a_form_body_writes_lists_and_objects_with_brackets() {
    let args = json!({
        "expand": ["customer", "invoice"],
        "metadata": { "order": "7" },
        "items": [{ "price": "p1", "quantity": 2 }]
    });
    let (_, sent) = sent(&form(None), &args).unwrap();
    assert_eq!(
        sent,
        fields(&[
            ("expand[]", "customer"),
            ("expand[]", "invoice"),
            ("metadata[order]", "7"),
            ("items[0][price]", "p1"),
            ("items[0][quantity]", "2"),
        ])
    );
}

#[test]
fn a_form_body_refuses_what_a_form_cannot_say() {
    for value in [json!([["a"]]), json!([]), json!({}), json!({ "a": null })] {
        let error = sent(&form(None), &json!({ "field": value }))
            .expect_err("no form for this")
            .to_string();
        assert!(error.contains("'body'"), "{error}");
        assert!(error.contains("form"), "{error}");
    }
}

/// The message names the tool file's own field: a name inside it can hold what
/// a filled-in template put there.
#[test]
fn a_refused_form_names_only_the_field_of_the_tool_file() {
    let nested = json!({ "field": { "inner-name": null } });
    let filled = json!({ "field": r#"{"{key}":[]}"# });
    let whole = json!(r#"{"{key}":[]}"#);
    for (template, args) in [
        (None, nested),
        (None, json!({ "inner-name": [] })),
        (Some(filled), json!({ "key": "inner-name" })),
        (Some(whole), json!({ "key": "inner-name" })),
    ] {
        let error = sent(&form(template), &args)
            .expect_err("no form for this")
            .to_string();
        assert!(!error.contains("inner-name"), "{error}");
    }
}

/// `a[b][c]` is read as `c` inside `b`, so a caller's name with a bracket in it
/// would reach another field, and an empty name makes `a[]`, a list item. A name
/// in the tool file is the author's own.
#[test]
fn a_form_refuses_a_nested_name_with_a_bracket() {
    for key in ["a][b", "a[b", "a]b", ""] {
        let list = json!({ "field": [{ key: "x" }] });
        for args in [json!({ "field": { key: "x" } }), list] {
            assert!(sent(&form(None), &args).is_err(), "'{key}'");
        }
        let args = json!({ "key": key });
        let field = form(Some(json!({ "field": r#"{"{key}":"x"}"# })));
        let error = sent(&field, &args)
            .expect_err("reads as another field")
            .to_string();
        assert!(error.contains("'field'"), "{error}");
        let whole = form(Some(json!(r#"{"{key}":"x"}"#)));
        assert!(sent(&whole, &args).is_err(), "'{key}'");
    }
    let named = form(Some(json!({ "created[gte]": "{from}" })));
    let (_, sent) = sent(&named, &json!({ "from": 1 })).unwrap();
    assert_eq!(sent, fields(&[("created[gte]", "1")]));
}

/// Without a template every name is the caller's, the top-level ones too.
#[test]
fn a_form_without_a_template_refuses_a_bracket_in_a_top_level_name() {
    for name in ["a[b]", "a]b", ""] {
        let args = json!({ name: "x" });
        assert!(sent(&form(None), &args).is_err(), "'{name}'");
    }
}

/// What the caller gets when the service answers `status` with `body`.
async fn answered(status: u16, body: &'static str) -> crate::Result<Value> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status = axum::http::StatusCode::from_u16(status).unwrap();
    let answer = move || async move { (status, body) };
    let app = Router::new().route("/", get(answer));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let executor = CapabilityExecutor::new();
    let response = executor
        .client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap();
    let config = RestConfig {
        response_path: Some("data".to_string()),
        ..Default::default()
    };
    executor
        .handle_response(response, &config, Vec::new())
        .await
}

/// Many services answer a change with nothing at all. That is a success; an
/// empty error, or an answer nobody can read, is still a failure.
#[tokio::test]
async fn an_empty_successful_answer_is_a_success() {
    for (status, body) in [(200, ""), (204, ""), (200, " \n")] {
        let value = answered(status, body).await.expect("a success");
        assert_eq!(value["success"], true, "{status}: {value}");
        assert!(value["message"].is_string(), "{status}: {value}");
    }
    assert!(answered(500, "").await.is_err());
    assert!(answered(200, "plainly not json").await.is_err());
}

fn payment_tool(name: &str) -> RestConfig {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("capabilities/finance/{name}.yaml"));
    let yaml = std::fs::read_to_string(&path).unwrap();
    let cap = crate::capability::parse_capability(&yaml).unwrap();
    cap.primary_provider().unwrap().config.clone()
}

#[test]
fn the_payment_tools_send_a_form_and_nothing_in_the_address() {
    for name in ["stripe_charges", "stripe_create_payment_intent"] {
        let config = payment_tool(name);
        assert!(config.params.is_empty(), "{name} repeats it in the address");
        let args = json!({ "amount": 500, "currency": "eur", "metadata": { "order": "7" } });
        let (types, sent) = sent(&config, &args).unwrap();
        assert_eq!(types, [FORM], "{name}");
        assert_eq!(
            sent,
            fields(&[
                ("amount", "500"),
                ("currency", "eur"),
                ("metadata[order]", "7")
            ])
        );
    }
}

#[test]
fn a_payment_intent_switches_automatic_methods_the_way_stripe_reads_it() {
    let args = json!({ "automatic_payment_methods": true });
    let (_, sent) = sent(&payment_tool("stripe_create_payment_intent"), &args).unwrap();
    assert_eq!(
        sent,
        fields(&[("automatic_payment_methods[enabled]", "true")])
    );
}
