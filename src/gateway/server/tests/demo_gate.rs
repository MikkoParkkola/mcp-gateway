// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a client of the demo can reach, driven through the real stdio loop.

use serde_json::{Value, json};

use super::demo_driver::{Era, Item, Kind, Session, is_refused, messages, start, step, until};
use crate::capability::maps_harness::{Reply, Stub};
use crate::config::{Config, ProtocolRevisionWindow};
use crate::demo::small_pack::{TOOL, tool};
use crate::gateway::authz::AdminStanding;
use crate::gateway::server::stdio_caller_context::LAST_STANDING;

const BIRD: &str = r#"{"word":"heron"}"#;

/// `tool` under another name and with a short timeout.
fn named(host: &str, name: &str) -> String {
    tool(host)
        .replacen("name: demo_item", &format!("name: {name}"), 1)
        .replacen("timeout: 15", "timeout: 2", 1)
}

/// A session with the one good tool on `host`.
async fn one(kind: Kind, era: Era, host: &str) -> (Session, Stub) {
    let (stub, ca) = Stub::start_tls(Reply::json(BIRD), &[host]).await;
    let items: [Item<'_>; 1] = [(TOOL, host, tool(host))];
    let session = start(kind, era, &items, &[(host, stub.port)], &ca).await;
    (session, stub)
}

/// The quoted words on the lines of `source` between `from` and `to` that
/// `keep` accepts.
fn quoted(source: &str, from: &str, to: &str, keep: fn(&str) -> bool) -> Vec<String> {
    let (_, rest) = source.split_once(from).expect("the scan's start");
    let (part, _) = rest.split_once(to).expect("the scan's end");
    let lines = part.lines().filter(|line| !line.trim().starts_with("//"));
    let mut found: Vec<String> = lines
        .filter(|line| keep(line))
        .flat_map(|line| line.split('"').skip(1).step_by(2).map(str::to_owned))
        .collect();
    found.sort();
    found.dedup();
    found
}

const BUILT_IN: &[&str] = &[
    "gateway_cost_report",
    "gateway_execute",
    "gateway_get_profile",
    "gateway_get_stats",
    "gateway_invoke",
    "gateway_kill_server",
    "gateway_list_disabled_capabilities",
    "gateway_list_profiles",
    "gateway_list_servers",
    "gateway_list_tools",
    "gateway_reload_capabilities",
    "gateway_reload_config",
    "gateway_revive_server",
    "gateway_run_playbook",
    "gateway_search",
    "gateway_search_tools",
    "gateway_set_profile",
    "gateway_set_state",
    "gateway_webhook_status",
];
const OPEN: &[&str] = &["gateway_search", "gateway_execute"];

/// Row 18.
#[tokio::test]
async fn only_two_tools_can_be_called() {
    let source = include_str!("../../meta_mcp/surfaced.rs");
    let found = quoted(source, "META_TOOLS: &[", "];", |line| line.contains("(\""));
    assert_eq!(found, BUILT_IN, "a built-in tool came or went: review it");

    let (mut session, stub) = one(Kind::Demo, Era::Handshake, "two-tools.demo.test").await;
    let given = json!({
        "server": "demo", "tool": TOOL, "arguments": { "id": "a", "q": "x" },
        "name": "x", "state": "x", "profile": "default", "query": "x",
    });
    let mut let_through = Vec::new();
    for name in BUILT_IN.iter().filter(|name| !OPEN.contains(name)) {
        let nested = json!({ "tool": name, "arguments": given });
        let mut mixed = step(TOOL, "a");
        mixed["chain"] = json!([nested]);
        for (way, call, arguments) in [
            ("directly", *name, given.clone()),
            ("inside execute", "gateway_execute", nested.clone()),
            (
                "in a chain",
                "gateway_execute",
                json!({ "chain": [nested] }),
            ),
            ("in a chain beside a listed tool", "gateway_execute", mixed),
            (
                "in a chain after a listed step",
                "gateway_execute",
                json!({ "chain": [step(TOOL, "a"), nested] }),
            ),
        ] {
            if !is_refused(&session.call(call, arguments).await) {
                let_through.push(format!("{name} {way}"));
            }
        }
    }
    let own_name = session.call(TOOL, json!({ "id": "a", "q": "x" })).await;
    if !is_refused(&own_name) {
        let_through.push(format!("{TOOL} directly"));
    }
    assert_eq!(let_through, Vec::<String>::new());
    assert_eq!(stub.count(), 0, "a refused call reached the service");
    let answer = session.call("gateway_execute", step(TOOL, "a")).await;
    assert!(answer.to_string().contains("heron"), "{answer}");
}

const METHODS: &[&str] = &[
    "initialize",
    "logging/setLevel",
    "ping",
    "prompts/get",
    "prompts/list",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "server/discover",
    "tasks/cancel",
    "tasks/get",
    "tasks/update",
    "tools/call",
    "tools/list",
];
const ANSWERED: &[&str] = &[
    "initialize",
    "ping",
    "server/discover",
    "tools/call",
    "tools/list",
];

/// Row 18b.
#[tokio::test]
async fn only_the_listed_operations_answer() {
    let source = include_str!("../stdio_dispatch.rs");
    let arm = |line: &str| line.contains("=>") && line.contains('"');
    let mut found = quoted(source, "match method.as_str() {", "other =>", arm);
    let catalogue = super::super::stdio_catalogue::METHODS;
    found.extend(catalogue.iter().map(|m| (*m).to_owned()));
    found.push("tools/call".to_owned());
    found.sort();
    found.dedup();
    assert_eq!(found, METHODS, "an operation came or went: review it");

    let (mut session, _stub) = one(Kind::Demo, Era::Handshake, "operations.demo.test").await;
    let mut wrong = Vec::new();
    for method in METHODS.iter().copied().chain(["unknown/method"]) {
        let params = match method {
            "initialize" => json!({
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": { "name": "row", "version": "0" },
            }),
            "tools/call" => json!({ "name": "gateway_search", "arguments": { "query": "item" } }),
            _ => json!({}),
        };
        let answer = session.ask(method, params).await;
        let right = if ANSWERED.contains(&method) {
            answer["result"].is_object()
        } else {
            answer["error"]["code"] == -32601
        };
        if !right {
            wrong.push(format!("{method}: {answer}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// Row 18c, control.
#[tokio::test]
async fn the_two_tools_answer() {
    let hosts = ["first.demo.test", "second.demo.test", "third.demo.test"];
    let names = ["demo_first", "demo_second", "demo_third"];
    let (stub, ca) = Stub::start_tls(Reply::json(BIRD), &hosts).await;
    let items: Vec<Item<'_>> = (names.iter().zip(hosts))
        .map(|(name, host)| (*name, host, named(host, name)))
        .collect();
    let servers = hosts.map(|host| (host, stub.port));
    let mut session = start(Kind::Demo, Era::Handshake, &items, &servers, &ca).await;

    let found = session
        .call("gateway_search", json!({ "query": "example catalogue" }))
        .await;
    assert!(found.to_string().contains("demo_first"), "{found}");
    let single = session.call("gateway_execute", step(names[0], "a")).await;
    let steps = [step(names[1], "a"), step(names[2], "a")];
    let chain = session
        .call("gateway_execute", json!({ "chain": steps }))
        .await;
    for answer in [single, chain] {
        let text = answer.to_string();
        let whole = text.contains("heron") && text.contains("Source: Example Catalogue");
        assert!(whole && answer["result"]["isError"] != true, "{text}");
    }
    assert_eq!(stub.count(), 3);
}

/// Whether a call the server holds is still answered after a cancel, sent
/// alone or inside a batch.
async fn answered_after_cancel(kind: Kind, host: &str, batch: bool) -> bool {
    let (stub, ca) = Stub::start_tls(Reply::Stall, &[host]).await;
    let items: [Item<'_>; 1] = [(TOOL, host, named(host, TOOL))];
    let mut session = start(kind, Era::Handshake, &items, &[(host, stub.port)], &ca).await;
    let params = json!({ "name": "gateway_execute", "arguments": step(TOOL, "a") });
    let held = session.request("tools/call", params);
    session.send(&held).await;
    until("the server holds the call", || stub.count() == 1).await;
    let cancel = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": held["id"] },
    });
    let message = if batch { json!([cancel]) } else { cancel };
    session.send(&message).await;
    let left = session.finish().await;
    left.iter().any(|message| message["id"] == held["id"])
}

/// Row 19.
#[tokio::test]
async fn each_message_of_a_batch_is_judged() {
    assert!(!answered_after_cancel(Kind::Demo, "cancel-one.demo.test", false).await);
    assert_eq!(
        answered_after_cancel(Kind::Demo, "cancel-demo.demo.test", true).await,
        answered_after_cancel(Kind::Ordinary, "cancel-plain.demo.test", true).await,
        "a cancel inside a batch acts as in an ordinary gateway"
    );

    let (mut session, stub) = one(Kind::Demo, Era::Handshake, "batch.demo.test").await;
    let good = json!({ "name": "gateway_execute", "arguments": step(TOOL, "a") });
    let good = session.request("tools/call", good);
    let bad = json!({ "name": "gateway_get_stats", "arguments": {} });
    let bad = session.request("tools/call", bad);
    let batch = json!([
        good,
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        bad,
        { "jsonrpc": "2.0", "method": "notifications/roots/list_changed" },
    ]);
    session.send(&batch).await;
    let left = session.finish().await;
    let ids: Vec<&Value> = left.iter().map(|message| &message["id"]).collect();
    assert_eq!(ids, [&good["id"], &bad["id"]], "{left:?}");
    assert!(left[0].to_string().contains("heron"), "{}", left[0]);
    assert_eq!(stub.count(), 1);
    assert!(is_refused(&left[1]), "{}", left[1]);
}

/// Row 20, control.
#[tokio::test]
async fn a_full_handshake_works() {
    for (era, host) in [
        (Era::Handshake, "old-client.demo.test"),
        (Era::Modern, "new-client.demo.test"),
    ] {
        let (mut session, stub) = one(Kind::Demo, era, host).await;
        let listed = session.ask("tools/list", json!({})).await;
        let tools = listed["result"]["tools"].as_array().expect("a tool list");
        let names: Vec<&Value> = tools.iter().map(|tool| &tool["name"]).collect();
        assert_eq!(names, OPEN, "{era:?}");
        assert!(tools.iter().all(|t| t.get("outputSchema").is_none()));
        let found = session
            .call("gateway_search", json!({ "query": "item" }))
            .await;
        assert!(found.to_string().contains(TOOL), "{era:?}: {found}");
        let answer = session.call("gateway_execute", step(TOOL, "a")).await;
        assert!(answer.to_string().contains("heron"), "{era:?}: {answer}");
        assert_eq!(stub.count(), 1);
    }
}

/// Row 18d. An answer repeats its request's id, so a long one would pass the
/// limit whatever the answer says.
#[tokio::test]
async fn an_id_too_long_to_repeat_is_refused() {
    let (mut session, stub) = one(Kind::Demo, Era::Handshake, "long-id.demo.test").await;
    let call = json!({ "name": "gateway_execute", "arguments": step(TOOL, "a") });
    let mut wrong = Vec::new();
    for (method, params) in [
        ("ping", json!({})),
        ("resources/list", json!({})),
        ("tools/call", call),
    ] {
        let mut request = session.request(method, params);
        request["id"] = json!("i".repeat(64 * 1024));
        session.send(&request).await;
        let line = session.line().await;
        let answer = &messages(&line)[0];
        let refused = answer["error"].is_object() && answer.get("id") == Some(&Value::Null);
        if line.len() > 64 * 1024 || !refused {
            wrong.push(format!("{method}: {} bytes, refused {refused}", line.len()));
        }
    }
    if stub.count() != 0 {
        wrong.push("the call ran".to_owned());
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// Row 18e. The demo answers no `tasks/*`, so it offers no tasks, and a call
/// that asks for one gets its answer at once.
#[tokio::test]
async fn no_call_becomes_a_task() {
    let (mut session, _stub) = one(Kind::Demo, Era::Modern, "no-task.demo.test").await;
    let offered = session.ask("server/discover", json!({})).await.to_string();
    let call = json!({ "name": "gateway_execute", "arguments": step(TOOL, "a"), "task": {} });
    let mut request = session.request("tools/call", call);
    request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] =
        json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    session.send(&request).await;
    let answer = session.line().await;
    let found = (
        offered.contains("io.modelcontextprotocol/tasks"),
        answer.contains("heron"),
    );
    assert_eq!(found, (false, true), "{answer}");
}

/// The administrator standing a real call got.
async fn standing(kind: Kind, host: &str) -> Option<AdminStanding> {
    let (mut session, stub) = one(kind, Era::Handshake, host).await;
    LAST_STANDING.with(|last| last.set(None));
    session.call("gateway_execute", step(TOOL, "a")).await;
    assert_eq!(stub.count(), 1, "premise: the call was dispatched");
    LAST_STANDING.with(std::cell::Cell::get)
}

/// Row 21.
#[tokio::test]
async fn the_demo_caller_is_no_administrator() {
    let got = standing(Kind::Demo, "nobody.demo.test").await;
    assert_eq!(got, Some(AdminStanding::None));
}

/// Row 21b, control.
#[tokio::test]
async fn an_ordinary_stdio_caller_is_one() {
    let got = standing(Kind::Ordinary, "somebody.demo.test").await;
    assert_eq!(got, Some(AdminStanding::Gateway));
}

/// Row 37, control: these answers are written without the dispatch.
#[tokio::test]
async fn what_never_reaches_the_dispatch_stays_small() {
    let (mut session, stub) = one(Kind::Demo, Era::Handshake, "small.demo.test").await;
    let long = "x".repeat(100 * 1024);
    for line in [
        format!("{{\"jsonrpc\": {long}"),
        "[]".to_owned(),
        format!("[\"{long}\"]"),
    ] {
        session.send_text(&line).await;
        let answer = session.line().await;
        assert!(answer.len() < 1024, "{} bytes", answer.len());
        let answers = messages(&answer);
        assert_eq!(answers.len(), 1);
        assert!(answers[0]["error"].is_object(), "{answer}");
    }
    assert_eq!(stub.count(), 0);
    let next = session.call("gateway_execute", step(TOOL, "a")).await;
    assert!(next.to_string().contains("heron"), "{next}");
}

/// Heartbeats, listing watches and file watchers started on this thread, where
/// a row's gateway runs.
fn background() -> [usize; 3] {
    [
        crate::heartbeat::seam::STARTED.with(std::cell::Cell::get),
        crate::capability::listing_watches_started(),
        crate::capability::FILE_WATCHERS.with(std::cell::Cell::get),
    ]
}

/// What a session of `kind` starts, counted after its start and again after a
/// search, a call and a chain; and whether it keeps costs.
async fn started_by(kind: Kind, host: &str) -> ([[usize; 3]; 2], bool) {
    let before = background();
    let since = || {
        let now = background();
        std::array::from_fn(|at| now[at] - before[at])
    };
    let (mut session, _stub) = one(kind, Era::Handshake, host).await;
    let at_start = since();
    let found = session
        .call("gateway_search", json!({ "query": "example catalogue" }))
        .await;
    assert!(found.to_string().contains(TOOL), "premise: {found}");
    let answer = session.call("gateway_execute", step(TOOL, "a")).await;
    assert!(answer.to_string().contains("heron"), "premise: {answer}");
    let chain = json!({ "chain": [step(TOOL, "a")] });
    session.call("gateway_execute", chain).await;
    let backends = session.meta.backends.for_test().all();
    assert!(backends.is_empty(), "{} backends", backends.len());
    #[cfg(feature = "cost-governance")]
    let costs = session.meta.budget_enforcer.is_some();
    #[cfg(not(feature = "cost-governance"))]
    let costs = false;
    ([at_start, since()], costs)
}

/// Row 14b.
#[tokio::test]
async fn nothing_runs_in_the_background() {
    let started = started_by(Kind::Demo, "quiet.demo.test").await;
    assert_eq!(started, ([[0; 3]; 2], false));
}

/// Row 14c, control: the same counts see what an ordinary start runs.
#[tokio::test]
async fn an_ordinary_start_runs_them() {
    let started = started_by(Kind::KeepingCosts, "busy.demo.test").await;
    assert_eq!(started, ([[1; 3]; 2], cfg!(feature = "cost-governance")));
}

/// The fields a written configuration leaves out.
const LEFT_OUT: &[&str] = &[
    "config/features/security.rs: 5",
    "config/features/signature_chain.rs: 1",
    "config/server_config.rs: 1",
    "security/response_policy.rs: 1",
];

/// What the demo decides, in `config`.
fn undecided(config: &Config) -> Vec<String> {
    let written = serde_json::to_value(config).expect("a configuration is JSON");
    let decided = [
        ("/code_mode/enabled", json!(true)),
        ("/capabilities/enabled", json!(true)),
        ("/capabilities/name", json!("demo")),
        ("/capabilities/directories", json!([])),
        ("/capabilities/process_execution", json!("disabled")),
        ("/webhooks/enabled", json!(false)),
        ("/security/transparency_log/enabled", json!(false)),
        ("/auth/enabled", json!(false)),
        ("/backends", json!({})),
    ];
    let mut wrong: Vec<String> = decided
        .iter()
        .filter(|(place, want)| written.pointer(place) != Some(want))
        .map(|(place, _)| format!("{place} is {:?}", written.pointer(place)))
        .collect();
    if config.playbooks.is_enabled() {
        wrong.push("playbooks are on".to_owned());
    }
    #[cfg(feature = "cost-governance")]
    if config.cost_governance.is_enabled() {
        wrong.push("costs are kept".to_owned());
    }
    wrong
}

/// A new gateway setting must be judged for the demo before it is accepted.
const PRESET: &str = include_str!("demo_preset.json");

/// The settings below `place` in which `found` is not what is `wanted`.
fn differing(place: &str, wanted: Option<&Value>, found: Option<&Value>) -> Vec<String> {
    if let (Some(Value::Object(wanted)), Some(Value::Object(found))) = (wanted, found) {
        let names: std::collections::BTreeSet<_> = wanted.keys().chain(found.keys()).collect();
        let below = |name: &String| {
            differing(
                &format!("{place}/{name}"),
                wanted.get(name),
                found.get(name),
            )
        };
        return names.into_iter().flat_map(below).collect();
    }
    if wanted == found {
        return Vec::new();
    }
    vec![format!("{place} is {found:?}, not {wanted:?}")]
}

/// Row 14. The whole written text, and the decided values as they are served.
#[tokio::test]
async fn the_whole_effective_configuration_is_pinned() {
    let sources = [
        include_str!("../../../config/features/security.rs"),
        include_str!("../../../config/features/signature_chain.rs"),
        include_str!("../../../config/server_config.rs"),
        include_str!("../../../security/response_policy.rs"),
    ];
    for (listed, source) in LEFT_OUT.iter().zip(sources) {
        let count = source.matches("#[serde(skip)]").count();
        assert!(
            listed.ends_with(&format!(": {count}")),
            "{listed}, found {count}: review the new field"
        );
    }
    let (session, _stub) = one(Kind::Demo, Era::Handshake, "settings.demo.test").await;
    let live = session.meta.live_config().expect("a live configuration");
    let state = std::path::Path::new("state");
    let preset = crate::demo::run::preset(state);
    let mut wanted: Value = serde_json::from_str(PRESET).expect("the expected text is JSON");
    // Written with the system's own separator.
    wanted["tasks"]["store_dir"] = json!(state.join("tasks"));
    // Two sections exist only with their feature.
    if !cfg!(feature = "cost-governance") {
        let sections = wanted.as_object_mut().expect("sections");
        sections.remove("cost_governance");
    }
    if !cfg!(feature = "firewall") {
        let sections = wanted["security"].as_object_mut().expect("sections");
        sections.remove("firewall");
    }
    let found = serde_json::to_value(&preset).expect("a configuration is JSON");
    let mut differing = differing("", Some(&wanted), Some(&found));
    // The one setting that is never written.
    let window = preset.server.protocol_revision_window;
    if window != ProtocolRevisionWindow::Off {
        differing.push(format!("/server/protocol_revision_window is {window:?}"));
    }
    assert_eq!(differing, Vec::<String>::new(), "the whole preset");
    assert_eq!(undecided(&preset), Vec::<String>::new(), "the preset");
    assert_eq!(undecided(live.running()), Vec::<String>::new(), "serving");
}
