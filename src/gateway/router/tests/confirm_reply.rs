// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `gateway_kill_server` asks the operator first. These rows answer the way a
//! client does, over HTTP, and look at the kill switch to see what ran.

use super::*;
use axum::body::Body;
use futures::StreamExt as _;
use pretty_assertions::assert_eq;

/// Send one HTTP request with an admin key; a `Null` body means none.
async fn send(
    state: &Arc<AppState>,
    verb: &str,
    session: &str,
    body: Value,
) -> axum::response::Response {
    let content = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let request = axum::http::Request::builder()
        .method(verb)
        .uri("/mcp")
        .header("authorization", "Bearer scoped-key")
        .header("accept", "text/event-stream, application/json")
        .header("content-type", "application/json")
        .header("mcp-session-id", session)
        .body(content)
        .unwrap();
    create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .unwrap()
}

/// Ask for the server `demo` to be killed, give `answer` when the question
/// arrives, and return the servers killed and what the call was told.
async fn killed_after(mut answer: Value) -> (Vec<String>, Value) {
    let mut auth = scoped_auth_config(true);
    auth.api_keys[0].allowed_tools = None;
    let state = test_router_app_state_with_auth(&auth);

    let opened = send(&state, "GET", "gw-operator", Value::Null).await;
    assert_eq!(opened.status(), StatusCode::OK);
    let session = opened.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_string();
    let mut events = opened.into_body().into_data_stream();

    let kill = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "gateway_kill_server", "arguments": {"server": "demo"}}
    });
    let operator = async {
        let mut text = String::new();
        // The question is complete once its line has ended.
        let question = loop {
            let bytes = events.next().await.expect("an open stream").unwrap();
            text.push_str(std::str::from_utf8(&bytes).unwrap());
            let ended = text
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'));
            let found = ended
                .filter_map(|line| serde_json::from_str::<Value>(line.strip_prefix("data:")?).ok())
                .find(|event| event["method"] == "elicitation/create");
            if let Some(question) = found {
                break question;
            }
        };
        answer["jsonrpc"] = json!("2.0");
        answer["id"] = question["id"].clone();
        send(&state, "POST", &session, answer).await.status()
    };
    let both = async { tokio::join!(send(&state, "POST", &session, kill), operator) };
    let (told, taken) = tokio::time::timeout(Duration::from_secs(30), both)
        .await
        .expect("the answer ends the call");
    assert_eq!(taken, StatusCode::ACCEPTED);
    let told = to_bytes(told.into_body(), usize::MAX).await.unwrap();
    (
        state.meta_mcp.kill_switch().killed_servers(),
        serde_json::from_slice(&told).unwrap(),
    )
}

#[tokio::test]
async fn a_yes_in_the_reply_runs_the_tool() {
    let (killed, told) = killed_after(json!({"result": {"action": "accept"}})).await;
    assert_eq!(killed, ["demo"], "{told}");
    assert!(told.get("error").is_none(), "{told}");
}

#[tokio::test]
async fn anything_but_a_yes_in_the_reply_leaves_the_tool_unrun() {
    let error = json!({"code": -32601, "message": "not supported"});
    for answer in [
        json!({"result": {"action": "decline"}}),
        json!({"result": {"action": "cancel"}}),
        json!({"result": {"action": "later"}}),
        json!({"result": {}}),
        json!({"error": error}),
        json!({"action": "accept", "result": {}}),
        json!({"result": {"action": "accept"}, "error": error}),
    ] {
        let (killed, told) = killed_after(answer.clone()).await;
        assert!(killed.is_empty(), "{answer} ran the tool: {told}");
        assert_eq!(told["error"]["code"], -32001, "{answer}: {told}");
        let said = told["error"]["message"].as_str().unwrap_or_default();
        assert!(said.starts_with("Operator declined"), "{answer}: {told}");
    }
}
