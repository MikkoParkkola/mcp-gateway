// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An older client over HTTP declares once, at its handshake, and is asked on
//! its session's open event stream. Without one there is no way to ask it.

use std::sync::Arc;
use std::time::Duration;

use futures::future::LocalBoxFuture;
use futures::{FutureExt, StreamExt};
use mcp_gateway::gateway::streaming::TaggedNotification;
use serde_json::{Value, json};

use super::common::{AppState, Body, Request, ServiceExt, create_router};
use super::fake::{APPROVE, ROOTS, SAMPLE};
use super::rows_http::{API_KEY, Gateway, OTHER_KEY, signed};
use super::{declaring, form, invoke, reaction};

/// The open event stream of one session.
struct Events {
    state: Arc<AppState>,
    session: String,
    body: axum::body::BodyDataStream,
    text: String,
}

impl Events {
    async fn open(gateway: &Gateway, key: &str, session: &str) -> Self {
        let request = signed(Request::builder(), key)
            .method("GET")
            .uri("/mcp")
            .header("accept", "text/event-stream")
            .header("mcp-session-id", session)
            .body(Body::empty())
            .expect("request");
        let response = create_router(Arc::clone(&gateway.state))
            .oneshot(request)
            .await
            .expect("the router answers");
        assert!(response.status().is_success(), "{}", response.status());
        Self {
            state: Arc::clone(&gateway.state),
            session: session.to_string(),
            body: response.into_body().into_data_stream(),
            text: String::new(),
        }
    }

    /// The next request the gateway makes of this client. Waits for ever when
    /// there is none, so every caller bounds it.
    async fn question(&mut self) -> Value {
        loop {
            while let Some(end) = self.text.find("\n\n") {
                let event: String = self.text.drain(..end + 2).collect();
                let data = event.lines().find_map(|line| line.strip_prefix("data: "));
                let frame = data.and_then(|data| serde_json::from_str::<Value>(data).ok());
                if let Some(frame) = frame
                    && frame["method"].is_string()
                    && frame["id"].is_string()
                {
                    return frame;
                }
            }
            match self.body.next().await {
                Some(Ok(chunk)) => self.text.push_str(&String::from_utf8_lossy(&chunk)),
                _ => std::future::pending().await,
            }
        }
    }

    /// Nothing was asked on this stream before now, once the call has ended.
    /// Frames keep their order, so a marker sent now must be the next one.
    async fn stays_quiet(&mut self, why: &str) {
        let streams = &self.state.multiplexer;
        let marker = TaggedNotification {
            source: "gateway".to_string(),
            event_type: "message".to_string(),
            data: json!({"jsonrpc": "2.0", "id": "marker", "method": "test/marker"}),
            event_id: Some(streams.next_event_id()),
        };
        assert!(streams.send_to_session(&self.session, marker), "{why}");
        let next = tokio::time::timeout(Duration::from_secs(10), self.question())
            .await
            .expect("the marker arrives on the open stream");
        assert_eq!(next["method"], "test/marker", "{why}: {next}");
    }
}

/// Posts the client's reply to a question, as its user gave it.
async fn reply_to(gateway: &Gateway, session: &str, question: &Value, result: &Value) {
    let body = json!({"jsonrpc": "2.0", "id": question["id"], "result": result});
    let request = signed(Request::builder(), gateway.key)
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("mcp-session-id", session)
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = create_router(Arc::clone(&gateway.state))
        .oneshot(request)
        .await
        .expect("the router answers");
    assert!(response.status().is_success(), "{}", response.status());
}

/// Makes the call and gives every question on `events` the same `reply`.
/// Returns the questions and what the call ended with.
async fn converse(
    gateway: &Gateway,
    session: &str,
    events: &mut Events,
    params: Value,
    reply: &Value,
) -> (Vec<Value>, Value) {
    let call = gateway.call_on(gateway.key, session, params);
    tokio::pin!(call);
    let mut asked = Vec::new();
    loop {
        tokio::select! {
            (_, done) = &mut call => return (asked, done),
            question = events.question() => {
                reply_to(gateway, session, &question, reply).await;
                asked.push(question);
            }
        }
    }
}

/// A session that declared `capabilities`, with its event stream open.
async fn connected(gateway: &Gateway, key: &str, capabilities: Value) -> (String, Events) {
    let session = gateway.open_session(key, capabilities).await;
    let events = Events::open(gateway, key, &session).await;
    (session, events)
}

/// Starts a call and returns it, still running, once its form has arrived.
async fn asked_and_waiting<'a>(
    gateway: &'a Gateway,
    session: &'a str,
    events: &mut Events,
    who: &str,
) -> (LocalBoxFuture<'a, (Option<String>, Value)>, Value) {
    let mut call = gateway
        .call_on(API_KEY, session, invoke(APPROVE, who))
        .boxed_local();
    let question = tokio::select! {
        (_, done) = &mut call => panic!("the client must be asked before the call ends: {done}"),
        question = events.question() => question,
    };
    (call, question)
}

#[tokio::test]
async fn an_older_client_over_http_is_asked_once_and_the_action_runs_once() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, json!({"elicitation": {}})).await;
    let params = invoke(APPROVE, "http");
    let (asked, done) =
        converse(&gateway, &session, &mut events, params, &reaction("accept")).await;
    assert_eq!(asked.len(), 1, "the client must be asked once: {done}");
    assert_eq!(asked[0]["method"], "elicitation/create");
    assert_eq!(gateway.fake.declared("http"), [form(), form()], "{done}");
    assert_eq!(gateway.fake.carried_out("http"), 1, "{done}");
    assert!(done.to_string().contains("approved"), "{done}");
    events
        .stays_quiet("nothing is asked after the answer")
        .await;
}

/// The guide promises the same on a gateway without sign-in, where the caller
/// presents nothing but its session.
#[tokio::test]
async fn an_older_client_on_a_gateway_without_sign_in_is_asked_once() {
    let gateway = Gateway::start(None).await;
    let (session, mut events) = connected(&gateway, "", json!({"elicitation": {}})).await;
    let params = invoke(APPROVE, "open");
    let (asked, done) =
        converse(&gateway, &session, &mut events, params, &reaction("accept")).await;
    assert_eq!(asked.len(), 1, "the client must be asked once: {done}");
    assert_eq!(asked[0]["method"], "elicitation/create");
    assert_eq!(gateway.fake.carried_out("open"), 1, "{done}");
    assert!(done.to_string().contains("approved"), "{done}");
    events
        .stays_quiet("nothing is asked after the answer")
        .await;
}

/// The same for a server that asks the client's model or for its folders; the
/// server gets the client's reply whole.
async fn is_asked_and_answers(tool: &str, method: &str, capabilities: Value, reply: Value) {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, capabilities).await;
    let params = invoke(tool, tool);
    let (asked, done) = converse(&gateway, &session, &mut events, params, &reply).await;
    assert_eq!(asked.len(), 1, "the client must be asked once: {done}");
    assert_eq!(asked[0]["method"], method);
    assert_eq!(gateway.fake.answers(tool), [reply], "{done}");
    assert!(done.to_string().contains("answered"), "{done}");
    // One list serves every client, so one client's folders must stay out.
    let shared = gateway.state.proxy_manager.cached_roots();
    assert!(shared.is_empty(), "kept for other clients: {shared:?}");
}

/// The handshake counts also when it does not say what the client is called.
#[tokio::test]
async fn an_older_client_without_a_name_is_asked_too() {
    let gateway = Gateway::keyed().await;
    let params = json!({"protocolVersion": "2025-11-25", "capabilities": form(),
        "clientInfo": {"version": "1"}});
    let (session, reply) = gateway
        .post(API_KEY, "/mcp", &[], "initialize", params)
        .await;
    let session = session.unwrap_or_else(|| panic!("no session: {reply}"));
    let mut events = Events::open(&gateway, API_KEY, &session).await;
    let params = invoke(APPROVE, "nameless");
    let (asked, done) =
        converse(&gateway, &session, &mut events, params, &reaction("accept")).await;
    assert_eq!(asked.len(), 1, "the client must be asked once: {done}");
    assert_eq!(gateway.fake.carried_out("nameless"), 1, "{done}");
}

#[tokio::test]
async fn an_older_client_over_http_answers_a_sampling_question() {
    let reply = json!({"role": "assistant", "model": "small",
        "content": {"type": "text", "text": "word"}});
    let capabilities = json!({"sampling": {}});
    is_asked_and_answers(SAMPLE, "sampling/createMessage", capabilities, reply).await;
}

#[tokio::test]
async fn an_older_client_over_http_answers_a_roots_question() {
    let reply = json!({"roots": [{"uri": "file:///work", "name": "work"}]});
    is_asked_and_answers(ROOTS, "roots/list", json!({"roots": {}}), reply).await;
}

/// Declared, but there is no stream to ask on: the server is not told that a
/// form can be shown.
#[tokio::test]
async fn an_older_client_without_an_open_stream_is_not_asked() {
    let gateway = Gateway::keyed().await;
    let session = gateway.open_session(API_KEY, form()).await;
    let (_, done) = gateway
        .call_on(API_KEY, &session, invoke(APPROVE, "no-stream"))
        .await;
    assert_eq!(gateway.fake.declared("no-stream"), [json!({})], "{done}");
    assert_eq!(gateway.fake.carried_out("no-stream"), 0, "{done}");
}

/// The stream closes under an open question and nobody answers. The question
/// still ends at its own limit, and nothing is left waiting for a reply.
#[tokio::test]
async fn a_question_nobody_answers_after_the_stream_closed_ends_without_the_action() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, form()).await;
    let (call, question) = asked_and_waiting(&gateway, &session, &mut events, "closed").await;
    drop(events);
    // From here only the limit is left to wait for, so the clock may jump.
    tokio::time::pause();
    let (_, done) = call.await;
    assert!(
        done.get("error").is_some() || done.pointer("/result/isError") == Some(&json!(true)),
        "the call must end with an error: {done}"
    );
    assert_eq!(gateway.fake.carried_out("closed"), 0, "{done}");
    let id = question["id"].as_str().expect("an id");
    let waiting = gateway
        .state
        .proxy_manager
        .resolve_pending(id, &session, json!({}));
    assert!(!waiting, "the question must not be left waiting");
}

/// A client whose stream broke opens a new one and answers the question it
/// already has.
#[tokio::test]
async fn an_older_client_that_reconnects_can_still_answer() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, form()).await;
    let (call, question) = asked_and_waiting(&gateway, &session, &mut events, "back").await;
    drop(events);
    let _again = Events::open(&gateway, API_KEY, &session).await;
    reply_to(&gateway, &session, &question, &reaction("accept")).await;
    let (_, done) = call.await;
    assert_eq!(gateway.fake.carried_out("back"), 1, "{done}");
}

/// The latest handshake counts: what it leaves out is no longer declared.
#[tokio::test]
async fn a_second_handshake_replaces_what_the_first_declared() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, form()).await;
    let params = json!({"protocolVersion": "2025-11-25", "capabilities": {"roots": {}},
        "clientInfo": {"name": "form-client", "version": "1"}});
    let headers = [("mcp-session-id", session.as_str())];
    let (again, reply) = gateway
        .post(API_KEY, "/mcp", &headers, "initialize", params)
        .await;
    assert_eq!(again.as_ref(), Some(&session), "premise: one session");
    let (_, done) = gateway
        .call_on(API_KEY, &session, invoke(APPROVE, "less"))
        .await;
    assert_eq!(gateway.fake.declared("less"), [json!({})], "{reply} {done}");
    assert_eq!(gateway.fake.carried_out("less"), 0, "{done}");
    events.stays_quiet("forms are no longer declared").await;
}

/// A session id is not a secret between clients: another key that presents it
/// neither gets this client's declaration nor makes its user answer.
#[tokio::test]
async fn another_key_with_the_same_session_id_asks_nobody() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, form()).await;
    let (_, done) = gateway
        .call_on(OTHER_KEY, &session, invoke(APPROVE, "other"))
        .await;
    let declared = gateway.fake.declared("other");
    assert!(declared.iter().all(|c| c == &json!({})), "{declared:?}");
    assert_eq!(gateway.fake.carried_out("other"), 0, "{done}");
    events.stays_quiet("the question is not this user's").await;
}

#[tokio::test]
async fn a_second_session_of_the_same_key_gains_no_declaration() {
    let gateway = Gateway::keyed().await;
    let (declaring_one, mut events) = connected(&gateway, API_KEY, form()).await;
    let (plain, mut plain_events) = connected(&gateway, API_KEY, json!({})).await;
    assert_ne!(declaring_one, plain, "premise: two sessions");
    let (_, done) = gateway
        .call_on(API_KEY, &plain, invoke(APPROVE, "plain"))
        .await;
    assert_eq!(gateway.fake.declared("plain"), [json!({})], "{done}");
    assert_eq!(gateway.fake.carried_out("plain"), 0, "{done}");
    events
        .stays_quiet("the call ran on the other session")
        .await;
    plain_events.stays_quiet("it declared nothing").await;
}

/// An open stream alone is not a declaration, for any kind of question.
#[tokio::test]
async fn an_older_client_that_declared_nothing_is_not_asked() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, json!({})).await;
    for tool in [APPROVE, SAMPLE, ROOTS] {
        let (_, done) = gateway.call_on(API_KEY, &session, invoke(tool, tool)).await;
        assert_eq!(gateway.fake.declared(tool), [json!({})], "{tool}: {done}");
        assert!(gateway.fake.answers(tool).is_empty(), "{tool}: {done}");
    }
    events.stays_quiet("nothing was declared").await;
}

/// A newer client declares on each request. What it said at a handshake does
/// not count for a request that declares nothing.
#[tokio::test]
async fn a_newer_clients_request_does_not_use_the_handshake() {
    let gateway = Gateway::keyed().await;
    let (session, mut events) = connected(&gateway, API_KEY, form()).await;
    let headers = [
        ("mcp-session-id", session.as_str()),
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", "gateway_invoke"),
    ];
    let params = declaring(invoke(APPROVE, "newer"), &json!({}));
    let (_, done) = gateway
        .post(API_KEY, "/mcp", &headers, "tools/call", params)
        .await;
    assert_eq!(gateway.fake.declared("newer"), [json!({})], "{done}");
    assert_eq!(gateway.fake.carried_out("newer"), 0, "{done}");
    events.stays_quiet("the request declared nothing").await;
}

/// The approval counts for the session that gave it. An equal call on another
/// session of the same key gets no result that rests on it.
#[tokio::test]
async fn an_approved_answer_is_not_served_to_another_session() {
    let gateway = Gateway::keyed().await;
    let (first, mut first_events) = connected(&gateway, API_KEY, form()).await;
    let (second, mut second_events) = connected(&gateway, API_KEY, form()).await;
    assert_ne!(first, second, "premise: two sessions");
    let call = || invoke(APPROVE, "equal");
    let yes = reaction("accept");
    let (_, done) = converse(&gateway, &first, &mut first_events, call(), &yes).await;
    let no = reaction("decline");
    let (_, other) = converse(&gateway, &second, &mut second_events, call(), &no).await;
    assert!(!other.to_string().contains("approved"), "{other}");
    assert_eq!(
        gateway.fake.carried_out("equal"),
        1,
        "only the approved call may run: {done} then {other}"
    );
}
