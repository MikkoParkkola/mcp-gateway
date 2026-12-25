// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `static_params` values are the operator's own text. Put into a text template
//! they are templates themselves; a caller's text inside one is not, and a
//! typed JSON field sends them as written.

use super::*;
use crate::capability::{CapabilityExecutionContext, parse_capability};

const MISSING: &str = "{keychain.mcp-gateway-no-such-entry}";

fn config(statics: Value) -> RestConfig {
    RestConfig {
        static_params: serde_json::from_value(statics).expect("an object"),
        ..RestConfig::default()
    }
}

/// `template` filled from the operator's `statics` and the `caller`'s values.
fn text(statics: Value, caller: &Value, template: &str) -> String {
    let config = config(statics);
    let all = config.merge_with_static_params(caller);
    let params = TemplateParams { all: &all, caller };
    executor()
        .substitute_string(template, params)
        .expect("substitutes")
}

/// The JSON body sent for `template`.
fn json_body(statics: Value, caller: &Value, template: Value) -> Value {
    let mut config = config(statics);
    config.body = Some(template);
    let all = config.merge_with_static_params(caller);
    let params = TemplateParams { all: &all, caller };
    serde_json::from_str(&sent_body(&executor(), &config, params)).expect("JSON")
}

#[test]
fn an_operator_reference_resolves_in_text() {
    let statics = json!({ "token": "{keychain.fixture}" });
    assert_eq!(
        text(statics.clone(), &json!({}), "Key {token}"),
        format!("Key {OWNED}")
    );
    assert_eq!(
        json_body(statics, &json!({}), json!({ "auth": "Key {token}" })),
        json!({ "auth": format!("Key {OWNED}") })
    );
}

#[test]
fn a_typed_field_sends_an_operator_object_as_written() {
    let object = json!({ "key": "{keychain.fixture}", "none": null, "list": ["{env.PATH}"] });
    assert_eq!(
        json_body(
            json!({ "token": object }),
            &json!({}),
            json!({ "filter": "{token}" })
        ),
        json!({ "filter": object })
    );
}

#[test]
fn a_typed_field_sends_a_caller_object_as_written() {
    for reference in REFERENCES {
        let object = json!({ "key": reference });
        assert_eq!(
            json_body(
                json!({}),
                &json!({ "q": object }),
                json!({ "filter": "{q}" })
            ),
            json!({ "filter": object })
        );
    }
}

/// A missing entry fails no call unless a text template fills it in: a
/// property that merely has the operator value's name looks nothing up.
#[test]
fn a_property_named_like_an_operator_value_looks_nothing_up() {
    let template = json!({ "stale": "x {q}", "{stale}": "y" });
    assert_eq!(
        json_body(
            json!({ "stale": MISSING }),
            &json!({ "q": "cats" }),
            template
        ),
        json!({ "stale": "x cats", "{stale}": "y" })
    );
}

/// Either way round, since names used to be visited in order.
#[test]
fn an_operator_value_can_name_another() {
    let statics = json!({ "a": "1 {b}", "b": "2 {keychain.fixture}", "c": "3 {a}" });
    assert_eq!(
        text(statics.clone(), &json!({}), "{a}"),
        format!("1 2 {OWNED}")
    );
    assert_eq!(text(statics, &json!({}), "{c}"), format!("3 1 2 {OWNED}"));
}

#[test]
fn operator_values_that_name_each_other_stay_placeholders() {
    let statics = json!({ "a": "{b}{b}", "b": "x{a}", "own": "{own}" });
    assert_eq!(text(statics.clone(), &json!({}), "{a}"), "x{a}x{a}");
    assert_eq!(text(statics, &json!({}), "{own}"), "{own}");
}

#[test]
fn a_reference_in_an_operator_objects_key_resolves_in_text() {
    let statics = json!({ "token": { "{keychain.fixture}": "{q}" } });
    assert_eq!(
        text(statics, &json!({ "q": "cats" }), "f={token}"),
        format!(r#"f={{"{OWNED}":"cats"}}"#)
    );
}

#[test]
fn a_caller_value_stays_text_in_place_of_or_inside_an_operator_value() {
    for reference in REFERENCES {
        let statics = json!({ "token": "{keychain.fixture}", "query": "repo:{owner}" });
        let caller = json!({ "token": reference, "owner": reference });
        assert_eq!(
            text(statics, &caller, "{token} {query}"),
            format!("{reference} repo:{reference}")
        );
    }
}

#[test]
fn a_caller_value_cannot_change_the_shape_of_an_operator_object() {
    let owner = r#"x","admin":"y"#;
    let statics = json!({ "token": { "owner": "{owner}", "tags": ["{owner}", 7] } });
    let sent = text(statics, &json!({ "owner": owner }), "{token}");
    let sent: Value = serde_json::from_str(&sent).expect("JSON");
    assert_eq!(sent, json!({ "owner": owner, "tags": [owner, 7] }));
}

/// A local server that answers with the URL and the `x-key` header it was
/// sent, in the shape of a plain, a GraphQL and a JSON-RPC answer.
async fn echo_server() -> std::net::SocketAddr {
    async fn echo(uri: axum::http::Uri, headers: axum::http::HeaderMap) -> axum::Json<Value> {
        let key = headers.get("x-key").and_then(|key| key.to_str().ok());
        let seen = json!({ "uri": uri.to_string(), "key": key });
        axum::Json(json!({ "seen": seen, "data": seen, "result": seen }))
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        axum::serve(listener, axum::Router::new().fallback(echo))
            .await
            .expect("serves");
    });
    address
}

/// The header a whole `service` call sends for a caller's reference. These
/// calls refuse a local address, so the client maps a public name to it.
async fn header_sent_by(service: &str, reference: &str) -> Value {
    let address = echo_server().await;
    let mut executor = executor();
    executor.client = reqwest::Client::builder()
        .no_proxy()
        .resolve("api.example.com", address)
        .build()
        .expect("a client");
    let capability = parse_capability(
        &r#"
name: live_header
description: Echoes the header it is sent
providers:
  primary:
    service: SERVICE
    config:
      endpoint: http://api.example.com:PORT/
      method: echo
      body: "{ viewer }"
      headers:
        x-key: "see {note}"
"#
        .replace("SERVICE", service)
        .replace("PORT", &address.port().to_string()),
    )
    .expect("parses");
    let seen = executor
        .execute(&capability, json!({ "note": reference }))
        .await
        .expect("answers");
    seen["key"].clone()
}

#[tokio::test]
async fn a_graphql_header_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let sent = header_sent_by("graphql", reference).await;
        assert_eq!(sent, format!("see {reference}"));
    }
}

#[tokio::test]
async fn a_jsonrpc_header_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let sent = header_sent_by("jsonrpc", reference).await;
        assert_eq!(sent, format!("see {reference}"));
    }
}

/// A whole call: the header is filled in, and the URL, which also reaches the
/// debug log, holds the operator's reference as written.
#[tokio::test]
async fn a_live_url_never_holds_an_operator_secret() {
    let address = echo_server().await;
    let capability = parse_capability(
        &r#"
name: live_url
description: Echoes the request it is sent
providers:
  primary:
    service: rest
    config:
      base_url: http://ADDRESS
      path: /items/{token}
      method: GET
      headers:
        x-key: "{token}"
      static_params:
        token: "{keychain.fixture}"
"#
        .replace("ADDRESS", &address.to_string()),
    )
    .expect("parses");
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let answer = executor()
        .execute_with_context(&capability, json!({}), context)
        .await
        .expect("answers");
    let seen = &answer["seen"];
    assert_eq!(seen["key"], OWNED, "the header is filled in");
    let uri = seen["uri"].as_str().expect("a URL");
    assert!(uri.contains("keychain.fixture"), "premise: {uri}");
    assert!(!uri.contains(OWNED), "{uri}");
}
