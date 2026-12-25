// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Undo end to end (ADR-033): writes go through `/mcp`, the undo through
//! `/ui/api/undo`, and the state is read from the backend itself.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::tests::{FixtureDir, test_router_app_state_with_auth_and_config};
use crate::backend::Backend;
use crate::config::{ApiKeyConfig, AuthConfig, BackendConfig, FailsafeConfig};
use crate::gateway::router::{AppState, create_router};
use crate::gateway::undo::UndoKeeper;
use crate::protocol::{JsonRpcResponse, RequestId};
use crate::transport::Transport;

const ADMIN: &str = "k-admin";
const ANN: &str = "k-ann";
const BOB: &str = "k-bob";
/// An administrator of the `pad` server alone.
const PAD_ADMIN: &str = "k-pad-admin";

type Notes = Arc<Mutex<BTreeMap<u64, String>>>;

/// A server that keeps notes.
struct Pad {
    notes: Notes,
}

#[async_trait::async_trait]
impl Transport for Pad {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let id = RequestId::Number(1);
        if method == "tools/list" {
            let tool = |name: &str, reads: bool| {
                json!({"name": name, "inputSchema": {"type": "object"},
                       "annotations": {"readOnlyHint": reads}})
            };
            return Ok(JsonRpcResponse::success(
                id,
                json!({"tools": [tool("get", true), tool("edit", false), tool("add", false),
                                 tool("drop", false), tool("mail", false)]}),
            ));
        }
        let params = params.unwrap_or_default();
        let arguments = &params["arguments"];
        // The code an agent confirms with is the gateway's, not the tool's.
        assert!(arguments.get("_undo_ack").is_none(), "{arguments}");
        let at = arguments["id"].as_u64().unwrap_or_default();
        let text = arguments["text"].as_str().unwrap_or_default().to_owned();
        let mut notes = self.notes.lock();
        let answer = match params["name"].as_str().unwrap_or_default() {
            "get" => notes
                .get(&at)
                .map(|text| json!({"id": at, "text": text}))
                .ok_or("404 not found"),
            "edit" if notes.contains_key(&at) => {
                notes.insert(at, text);
                Ok(json!({"ok": true}))
            }
            "add" => {
                let at = notes.keys().max().map_or(1, |last| last + 1);
                notes.insert(at, text);
                Ok(json!({"id": at}))
            }
            "drop" => notes.remove(&at).map(|_| json!({})).ok_or("404 not found"),
            "mail" => Ok(json!({"sent": true})),
            _ => Err("404 not found"),
        };
        let (text, failed) = match answer {
            Ok(value) => (value.to_string(), false),
            Err(words) => (words.to_owned(), true),
        };
        Ok(JsonRpcResponse::success(
            id,
            json!({"content": [{"type": "text", "text": text}], "isError": failed}),
        ))
    }
    async fn notify(&self, _method: &str, _params: Option<Value>) -> crate::Result<()> {
        Ok(())
    }
    fn is_connected(&self) -> bool {
        true
    }
    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

struct Gw {
    state: Arc<AppState>,
    notes: Notes,
    _store: FixtureDir,
}

fn undo_config(enabled: bool) -> crate::config::UndoConfig {
    serde_json::from_value(json!({
        "enabled": enabled,
        "settle": "1s",
        "rules": {
            "pad:edit": {"rules": [{"effect": "update", "proven": "in this test",
                "item": {"id": "{args.id}"},
                "read": {"tool": "get", "arguments": {"id": "{item.id}"}},
                "changes": {"text": "text"},
                "undo": {"tool": "edit", "arguments": {"id": "{item.id}"}}}]},
            "pad:add": {"rules": [{"effect": "create", "proven": "in this test", "always_new": true,
                "item": {"id": "{result.id}"},
                "read": {"tool": "get", "arguments": {"id": "{item.id}"}},
                "undo": {"tool": "drop", "arguments": {"id": "{item.id}"}}}]},
            "pad:mail": {"rules": [{"effect": "cannot", "leaves": "the mail has been sent"}]},
        },
    }))
    .expect("the undo config reads")
}

async fn gateway(undo: bool) -> Gw {
    let key = |name: &str, admin| ApiKeyConfig {
        key_sha256: Some(crate::config::api_key_digest_spec(name.as_bytes())),
        name: name.to_owned(),
        backends: vec!["*".to_owned()],
        admin,
        ..Default::default()
    };
    let auth = AuthConfig {
        enabled: true,
        api_keys: vec![
            key(ADMIN, true),
            key(ANN, false),
            ApiKeyConfig {
                denied_tools: Some(vec!["edit".to_owned()]),
                ..key(BOB, true)
            },
            ApiKeyConfig {
                backends: vec!["pad".to_owned()],
                ..key(PAD_ADMIN, true)
            },
        ],
        ..Default::default()
    };
    let (state, store) =
        test_router_app_state_with_auth_and_config(&auth, crate::config::Config::default()).await;
    let config = undo_config(undo);
    config.validate().expect("the undo config holds");
    if let Some(keeper) = UndoKeeper::of(&config) {
        state.meta_mcp.set_undo(Arc::new(keeper));
    }
    let notes: Notes = Arc::new(Mutex::new(BTreeMap::from([(1, "first".to_owned())])));
    let backend = Arc::new(Backend::new(
        "pad",
        BackendConfig::default(),
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    backend.set_transport_for_test(Arc::new(Pad {
        notes: Arc::clone(&notes),
    }));
    assert!(state.backends.register(Arc::clone(&backend)));
    backend.get_tools_shared().await.expect("the tools list");
    Gw {
        state,
        notes,
        _store: store,
    }
}

impl Gw {
    async fn send(&self, key: &str, method: &str, uri: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = create_router(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, message(&bytes))
    }

    /// One tool call as an agent makes it; the JSON-RPC answer.
    async fn call(&self, key: &str, tool: &str, arguments: Value) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "gateway_invoke",
            "arguments": {"server": "pad", "tool": tool, "arguments": arguments}}});
        self.send(key, "POST", "/mcp", &body).await.1
    }

    async fn undo(&self, key: &str, ask: Value) -> (StatusCode, Value) {
        self.send(key, "POST", "/ui/api/undo", &ask).await
    }

    fn note(&self, at: u64) -> Option<String> {
        self.notes.lock().get(&at).cloned()
    }
}

/// The answer: a client that accepts a stream, as agents do, gets it as the
/// `data:` line of one event; any other answer is the body itself.
fn message(bytes: &[u8]) -> Value {
    let text = String::from_utf8_lossy(bytes);
    let mut events = text.lines().filter_map(|line| line.strip_prefix("data: "));
    serde_json::from_str(events.next_back().unwrap_or(&text)).unwrap_or(Value::Null)
}

/// The mark in the tool result, which `gateway_invoke` answers with as text.
fn mark(answer: &Value) -> Value {
    let text = answer["result"]["content"][0]["text"].as_str();
    let result: Value = serde_json::from_str(text.unwrap_or_default()).unwrap_or_default();
    result["_meta"]["com.mcp-gateway/undo"].clone()
}

fn id(answer: &Value) -> String {
    let id = mark(answer)["id"].as_str().map(str::to_owned);
    id.unwrap_or_else(|| panic!("no undo id: {answer}"))
}

#[tokio::test]
async fn off_by_default_nothing_is_marked_and_the_route_says_so() {
    assert!(!crate::config::Config::default().undo.enabled);
    let gw = gateway(false).await;
    let answer = gw.call(ANN, "edit", json!({"id": 1, "text": "x"})).await;
    assert_eq!(gw.note(1).as_deref(), Some("x"));
    assert!(mark(&answer).is_null(), "{answer}");
    let (status, body) = gw.undo(ANN, json!({"mine": true})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("undo_off")),
        "{body}"
    );
}

#[tokio::test]
async fn an_edit_and_a_new_note_are_taken_back() {
    let gw = gateway(true).await;
    let edit = gw.call(ANN, "edit", json!({"id": 1, "text": "x"})).await;
    let add = gw.call(ANN, "add", json!({"text": "y"})).await;
    assert_eq!(mark(&edit)["can"], "yes", "{edit}");
    assert_eq!(mark(&add)["can"], "yes", "{add}");
    assert_eq!(gw.notes.lock().len(), 2);

    let (status, plan) = gw.undo(ANN, json!({"mine": true, "dry_run": true})).await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    assert_eq!(gw.notes.lock().len(), 2, "a plan changes nothing");

    let (status, report) = gw.undo(ANN, json!({"mine": true})).await;
    assert_eq!(
        (status, &report["complete"]),
        (StatusCode::OK, &json!(true)),
        "{report}"
    );
    assert_eq!(*gw.notes.lock(), BTreeMap::from([(1, "first".to_owned())]));

    // Twice is once.
    let (_, again) = gw.undo(ANN, json!({"mine": true})).await;
    assert_eq!(again["changed"], false, "{again}");
}

#[tokio::test]
async fn a_persons_edit_stays() {
    let gw = gateway(true).await;
    let edit = gw.call(ANN, "edit", json!({"id": 1, "text": "x"})).await;
    gw.notes.lock().insert(1, "a person's words".to_owned());
    let (status, report) = gw.undo(ANN, json!({"call": id(&edit)})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{report}");
    assert_eq!(gw.note(1).as_deref(), Some("a person's words"));
}

/// Whether the mail tool's own answer is anywhere in `answer`, however deep
/// its text is quoted.
fn was_sent(answer: &Value) -> bool {
    let plain = answer.to_string().replace('\\', "");
    plain.contains("\"sent\":true")
}

#[tokio::test]
async fn a_final_call_waits_for_its_callers_word() {
    let gw = gateway(true).await;
    let first = gw.call(ANN, "mail", json!({"to": "x"})).await;
    let said = first.to_string();
    assert!(said.contains("the mail has been sent"), "{said}");
    assert!(!was_sent(&first), "it was sent: {said}");
    let code = said
        .split("_undo_ack")
        .nth(1)
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_hexdigit())
                .find(|w| w.len() == 8)
        })
        .unwrap_or_else(|| panic!("no code: {said}"))
        .to_owned();
    // The code is for this call only.
    let other = gw
        .call(ANN, "mail", json!({"to": "z", "_undo_ack": code}))
        .await;
    assert!(!was_sent(&other), "{other}");
    let sent = gw
        .call(ANN, "mail", json!({"to": "x", "_undo_ack": code}))
        .await;
    assert!(was_sent(&sent), "{sent}");
    assert_eq!(mark(&sent)["can"], "no", "{sent}");
}

#[tokio::test]
async fn only_the_caller_or_an_administrator_and_never_past_a_policy() {
    let gw = gateway(true).await;
    let edit = gw.call(ANN, "edit", json!({"id": 1, "text": "x"})).await;
    // Another caller does not see it; an administrator does.
    let (_, seen) = gw.send(ADMIN, "GET", "/ui/api/undo", &Value::Null).await;
    assert_eq!(seen["writes"][0]["id"], id(&edit), "{seen}");
    // An administrator of one server is not one of the gateway.
    let (_, seen) = gw
        .send(PAD_ADMIN, "GET", "/ui/api/undo", &Value::Null)
        .await;
    assert!(!seen.to_string().contains(&id(&edit)), "{seen}");
    let (status, _) = gw.undo(PAD_ADMIN, json!({"call": id(&edit)})).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(gw.note(1).as_deref(), Some("x"));
    // An administrator denied the tool is denied its undo.
    let (status, report) = gw.undo(BOB, json!({"call": id(&edit)})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{report}");
    assert_eq!(gw.note(1).as_deref(), Some("x"));
    let (status, report) = gw.undo(ADMIN, json!({"call": id(&edit)})).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(gw.note(1).as_deref(), Some("first"));
    // A write of the administrator's is not another caller's to undo or see.
    let own = gw.call(ADMIN, "edit", json!({"id": 1, "text": "z"})).await;
    let (_, seen) = gw.send(ANN, "GET", "/ui/api/undo", &Value::Null).await;
    assert!(!seen.to_string().contains(&id(&own)), "{seen}");
    let (status, _) = gw.undo(ANN, json!({"call": id(&own)})).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(gw.note(1).as_deref(), Some("z"));
}

#[tokio::test]
async fn an_ask_names_one_thing() {
    let gw = gateway(true).await;
    for ask in [json!({}), json!({"mine": true, "call": "x"})] {
        let (status, body) = gw.undo(ANN, ask).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}
