// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What was stored for a declaring caller is not served to one that did not
//! declare, nor the reverse.

use serde_json::{Value, json};

use super::fake::{APPROVE, READ};
use super::{Client, declaring, form, invoke};

const KEY: &str = "io.mcp-gateway/idempotency-key";

/// The declaring caller's fuller answer must be stored as such. A store that no
/// longer knew the declaration would hand it to the second caller here.
#[tokio::test]
async fn a_declared_answer_is_not_served_to_an_undeclared_read() {
    let mut client = Client::modern().await;
    let read = invoke(READ, "a");
    let first = client.call(declaring(read.clone(), &form())).await;
    let second = client.call(declaring(read, &json!({}))).await;
    assert_eq!(
        client.fake.declared("a"),
        [form(), json!({})],
        "the undeclared read must reach the server: {first} then {second}"
    );
    assert!(first.to_string().contains("full list"), "{first}");
    assert!(second.to_string().contains("short list"), "{second}");
}

#[tokio::test]
async fn an_undeclared_answer_is_not_served_to_a_declared_read() {
    let mut client = Client::modern().await;
    let read = invoke(READ, "b");
    let first = client.call(declaring(read.clone(), &json!({}))).await;
    let second = client.call(declaring(read, &form())).await;
    assert_eq!(
        client.fake.declared("b"),
        [json!({}), form()],
        "the declared read must reach the server: {first} then {second}"
    );
    assert!(second.to_string().contains("full list"), "{second}");
}

/// The lookup and the store use one key: the second equal read is a hit. It
/// also shows that the two rows above run with a working cache.
#[tokio::test]
async fn two_equal_declared_reads_reach_the_server_once() {
    let mut client = Client::modern().await;
    let read = declaring(invoke(READ, "c"), &form());
    let first = client.call(read.clone()).await;
    let second = client.call(read).await;
    assert_eq!(
        client.fake.declared("c"),
        [form()],
        "one declared request must serve both reads: {first} then {second}"
    );
    assert!(second.to_string().contains("full list"), "{second}");
}

/// A refusal is kept under the client's idempotency key, because it does not
/// prove that the server did nothing. A new key starts a new call.
#[tokio::test]
async fn a_blocked_call_is_repeated_only_under_a_new_idempotency_key() {
    let mut client = Client::modern().await;
    let keyed = |capabilities: &Value, key: &str| {
        let mut params = declaring(invoke(APPROVE, "keyed"), capabilities);
        params["_meta"][KEY] = json!(key);
        params
    };
    // The server's own refusal, not the gateway's answer to a misused key.
    let form_missing = |reply: &Value| {
        let text = reply.pointer("/result/content/0/text");
        let text = text.and_then(Value::as_str).unwrap_or_default();
        reply.get("error").is_none()
            && text.contains("-32021")
            && text.contains("this call needs form elicitation")
    };
    let first = client.call(keyed(&json!({}), "one")).await;
    assert!(
        form_missing(&first),
        "premise: refused for the form: {first}"
    );
    let repeated = client.call(keyed(&form(), "one")).await;
    assert!(form_missing(&repeated), "the stored refusal: {repeated}");
    assert_eq!(
        client.fake.declared("keyed"),
        [json!({})],
        "the same key must not run the call again: {repeated}"
    );
    let fresh = client.call(keyed(&form(), "two")).await;
    assert_eq!(
        client.fake.declared("keyed"),
        [json!({}), form()],
        "a new key must reach the server with the form: {fresh}"
    );
}
