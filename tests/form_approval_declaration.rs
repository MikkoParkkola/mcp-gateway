// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A server that needs the user's approval asks with a form, and a 2026-07-28
//! server asks only when the request declares that a form can be answered.
//!
//! The gateway declares it per request, from that caller's own declaration, and
//! only on a route that can deliver the form and carry the answer back. Every
//! other request declares nothing. The rows read what the server received.

mod common;
#[path = "form_approval_declaration/fake.rs"]
mod fake;
#[path = "form_approval_declaration/rows_http.rs"]
mod rows_http;
#[path = "form_approval_declaration/rows_older_http.rs"]
mod rows_older_http;
#[path = "form_approval_declaration/rows_stored.rs"]
mod rows_stored;
#[path = "common/stdio_session.rs"]
mod stdio_session;

use std::time::Duration;

use fake::{APPROVE, Fake};
use serde_json::{Value, json};
use stdio_session::StdioSession;

pub const BACKEND: &str = "fixture";

/// All the gateway may ever declare for a caller that can answer a form.
pub fn form() -> Value {
    json!({"elicitation": {"form": {}}})
}

/// The `_meta` of a 2026 client declaring `capabilities`.
pub fn meta(capabilities: &Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
        "io.modelcontextprotocol/clientInfo": {"name": "form-client", "version": "1"},
    })
}

pub fn invoke(tool: &str, who: &str) -> Value {
    json!({"name": "gateway_invoke",
        "arguments": {"server": BACKEND, "tool": tool, "arguments": {"who": who}}})
}

/// `params` as sent by a 2026 client declaring `capabilities`.
pub fn declaring(mut params: Value, capabilities: &Value) -> Value {
    params["_meta"] = meta(capabilities);
    params
}

/// What a user's `action` on a form looks like on the wire; only an accepted
/// form has content.
fn reaction(action: &str) -> Value {
    match action {
        "accept" => json!({"action": "accept", "content": {}}),
        _ => json!({"action": action}),
    }
}

/// The retry of `params` that accepts the form in `asked`.
pub fn answering(params: Value, asked: &Value) -> Value {
    answering_with(params, asked, "accept")
}

fn answering_with(mut params: Value, asked: &Value, action: &str) -> Value {
    let state = asked
        .pointer("/result/requestState")
        .unwrap_or_else(|| panic!("the form must reach the client: {asked}"));
    params["requestState"] = state.clone();
    params["inputResponses"] = json!({"q": reaction(action)});
    params
}

/// The shipped binary over stdio, with [`Fake`] as its one server.
pub struct Client {
    pub fake: Fake,
    session: StdioSession,
    next_id: i64,
    _home: tempfile::TempDir,
}

impl Client {
    /// `extra` is appended to the config; `handshake` is what `initialize`
    /// declares, which counts for an older client only.
    pub async fn start(extra: &str, handshake: Value) -> Self {
        let home = tempfile::tempdir().expect("home");
        let fake = Fake::start().await;
        let playbook = format!(
            "name: ask\ndescription: one step\nsteps:\n  - name: one\n    tool: {APPROVE}\n    \
             server: {BACKEND}\n    arguments:\n      who: step\n"
        );
        std::fs::create_dir(home.path().join("playbooks")).expect("playbook directory");
        std::fs::write(home.path().join("playbooks/ask.yaml"), playbook).expect("playbook");
        // As JSON strings: a Windows path has backslashes, which quoted YAML
        // reads as escapes.
        let config = format!(
            "backends:\n  {BACKEND}:\n    http_url: \"{}\"\n    streamable_http: true\n\
             tasks:\n  store_dir: {}\n\
             playbooks:\n  enabled: true\n  directories: [{}]\n{extra}",
            fake.url,
            json!(home.path().join("tasks")),
            json!(home.path().join("playbooks")),
        );
        mcp_gateway::gateway::test_helpers::write_owner_only(
            home.path().join("gateway.yaml"),
            config,
        )
        .expect("write gateway.yaml");
        let mut client = Self {
            session: StdioSession::spawn(home.path()),
            fake,
            next_id: 1,
            _home: home,
        };
        client
            .request(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": handshake,
                    "clientInfo": {"name": "form-client", "version": "1"}}),
            )
            .await;
        client
    }

    pub async fn modern() -> Self {
        Self::start("", json!({})).await
    }

    async fn send(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.session
            .send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let (lines, reply) = self.session.read_until_id(id).await;
        reply.unwrap_or_else(|| panic!("no reply to {method}: {lines:?}"))
    }

    pub async fn call(&mut self, params: Value) -> Value {
        self.request("tools/call", params).await
    }
}

const CODE_MODE: &str = "code_mode:\n  enabled: true\n";

/// Ask, answer, complete: the server sees the form declared on both requests.
async fn completes_through(mut client: Client, params: Value, who: &str) {
    let asked = client.call(declaring(params.clone(), &form())).await;
    assert_eq!(
        client.fake.declared(who),
        [form()],
        "the first call must declare the form: {asked}"
    );
    let done = client
        .call(answering(declaring(params, &form()), &asked))
        .await;
    assert_eq!(
        client.fake.declared(who),
        [form(), form()],
        "the retry must declare the form again: {done}"
    );
    assert!(
        done.to_string().contains("approved"),
        "the approved call must complete: {done}"
    );
    assert_eq!(
        client.fake.other_methods_declaring(),
        Vec::<String>::new(),
        "only a tool call may declare the form"
    );
}

#[tokio::test]
async fn an_approval_form_completes_through_gateway_invoke() {
    completes_through(Client::modern().await, invoke(APPROVE, "invoke"), "invoke").await;
}

#[tokio::test]
async fn an_approval_form_completes_through_a_single_gateway_execute() {
    let params = json!({"name": "gateway_execute", "arguments":
        {"tool": format!("{BACKEND}:{APPROVE}"), "arguments": {"who": "execute"}}});
    completes_through(Client::start(CODE_MODE, json!({})).await, params, "execute").await;
}

/// An older client declares once, at the handshake, and is asked in-band.
/// Returns what its call ends with after the user's `action` on the form.
async fn older_client_reacts(client: &mut Client, action: &str) -> Value {
    let id = client.send("tools/call", invoke(APPROVE, "older")).await;
    let is_form = |f: &Value| f["method"] == "elicitation/create";
    let lines = client
        .session
        .collect_lines_until(Duration::from_secs(20), Duration::ZERO, |frames| {
            frames.iter().any(|f| is_form(f) || f["id"] == id)
        })
        .await;
    assert_eq!(
        client.fake.declared("older"),
        [form()],
        "the first call must declare the form: {lines:?}"
    );
    let question = lines
        .iter()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(is_form)
        .unwrap_or_else(|| panic!("the older client must be asked: {lines:?}"));
    client
        .session
        .send(&json!({"jsonrpc": "2.0", "id": question["id"], "result": reaction(action)}))
        .await;
    let (lines, done) = client.session.read_until_id(id).await;
    done.unwrap_or_else(|| panic!("no answer after the form: {lines:?}"))
}

#[tokio::test]
async fn an_approval_form_completes_for_an_older_client_with_a_session() {
    let mut client = Client::start("", json!({"elicitation": {}})).await;
    let done = older_client_reacts(&mut client, "accept").await;
    assert_eq!(client.fake.declared("older"), [form(), form()], "{done}");
    assert!(done.to_string().contains("approved"), "{done}");
    assert_eq!(client.fake.carried_out("older"), 1, "{done}");
}

/// The gateway ends an older client's call itself: the server hears no more.
#[tokio::test]
async fn a_refused_form_ends_an_older_clients_call_without_the_action() {
    for action in ["decline", "cancel"] {
        let mut client = Client::start("", json!({"elicitation": {}})).await;
        let done = older_client_reacts(&mut client, action).await;
        assert_eq!(client.fake.carried_out("older"), 0, "{action}: {done}");
        assert_eq!(client.fake.declared("older"), [form()], "{action}: {done}");
    }
}

/// A 2026 client's refusal reaches the server as given and ends the call. The
/// accepted form is the control: the same steps do carry the action out.
#[tokio::test]
async fn a_refused_form_ends_the_call_without_the_action() {
    let mut client = Client::modern().await;
    for (action, times) in [("decline", 0), ("cancel", 0), ("accept", 1)] {
        let params = declaring(invoke(APPROVE, action), &form());
        let asked = client.call(params.clone()).await;
        assert_eq!(client.fake.carried_out(action), 0, "{action}: {asked}");
        let done = client.call(answering_with(params, &asked, action)).await;
        assert_eq!(client.fake.carried_out(action), times, "{action}: {done}");
        assert_eq!(
            client.fake.declared(action),
            [form(), form()],
            "{action}: the server must hear the answer: {done}"
        );
        assert!(
            done.get("result").is_some() && done.pointer("/result/inputRequests").is_none(),
            "{action}: the call must end: {done}"
        );
    }
}

/// The gateway declares the form and nothing else the client can do.
#[tokio::test]
async fn only_the_form_is_declared_for_a_client_that_can_do_more() {
    let mut client = Client::modern().await;
    let more = json!({"elicitation": {"form": {}, "url": {}}, "sampling": {}, "roots": {}});
    let reply = client.call(declaring(invoke(APPROVE, "more"), &more)).await;
    assert_eq!(client.fake.declared("more"), [form()], "{reply}");
}

/// The declaration belongs to one request: a retry that drops it declares
/// nothing, whatever the first call said.
#[tokio::test]
async fn a_retry_that_no_longer_declares_the_form_sends_none() {
    let mut client = Client::modern().await;
    let params = invoke(APPROVE, "dropped");
    let asked = client.call(declaring(params.clone(), &form())).await;
    let retry = answering(declaring(params, &json!({})), &asked);
    let reply = client.call(retry).await;
    assert_eq!(
        client.fake.declared("dropped"),
        [form(), json!({})],
        "{reply}"
    );
}

#[tokio::test]
async fn a_client_that_cannot_answer_a_form_declares_nothing() {
    let mut client = Client::modern().await;
    for (who, capabilities) in [
        ("none", json!({})),
        ("url-only", json!({"elicitation": {"url": {}}})),
    ] {
        let reply = client
            .call(declaring(invoke(APPROVE, who), &capabilities))
            .await;
        assert_eq!(client.fake.declared(who), [json!({})], "{who}: {reply}");
    }
}

/// A capability written into the tool's own arguments is not a declaration.
#[tokio::test]
async fn a_capability_forged_in_the_arguments_is_not_declared() {
    let mut client = Client::modern().await;
    let mut params = invoke(APPROVE, "forged");
    params["arguments"]["arguments"]["_meta"] = meta(&form());
    let reply = client.call(declaring(params, &json!({}))).await;
    assert_eq!(client.fake.declared("forged"), [json!({})], "{reply}");
}

/// A chain step and a playbook step cannot deliver a form, so they do not
/// invite one.
#[tokio::test]
async fn a_chain_or_playbook_step_declares_nothing() {
    let chain = json!({"name": "gateway_execute", "arguments": {"chain":
        [{"tool": format!("{BACKEND}:{APPROVE}"), "arguments": {"who": "step"}}]}});
    let playbook = json!({"name": "gateway_run_playbook", "arguments": {"name": "ask"}});
    for (extra, params) in [(CODE_MODE, chain), ("", playbook)] {
        let mut client = Client::start(extra, json!({})).await;
        let reply = client.call(declaring(params, &form())).await;
        assert_eq!(client.fake.declared("step"), [json!({})], "{reply}");
    }
}

#[tokio::test]
async fn a_background_task_does_not_declare_the_form() {
    let mut client = Client::modern().await;
    let mut params = invoke(APPROVE, "task");
    params["task"] = json!({});
    let mut capabilities = form();
    capabilities["extensions"] = json!({"io.modelcontextprotocol/tasks": {}});
    let mut params = declaring(params, &capabilities);
    params["_meta"]["io.mcp-gateway/idempotency-key"] = json!("form-task");
    let created = client.call(params).await;
    assert_eq!(
        created.pointer("/result/resultType"),
        Some(&json!("task")),
        "premise: the call became a task: {created}"
    );
    for _ in 0..200 {
        if !client.fake.declared("task").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let sent = client.fake.declared("task");
    assert!(!sent.is_empty(), "premise: the task called the server");
    assert!(
        sent.iter().all(|c| c.get("elicitation").is_none()),
        "a background task must not invite a form: {sent:?}"
    );
}
