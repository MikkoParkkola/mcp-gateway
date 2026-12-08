// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7630 increment I1: the events protocol surface, rows that need no
//! callback to answer (design §10: T1-T5, T11-T13, T42, T53).
//!
//! Every row drives the shipped binary over `/mcp`, or the public capability
//! parser. With no events code the methods answer `-32601`, so each row goes
//! red at its own assertion.

#[path = "mik_7630_events/gateway.rs"]
#[allow(dead_code, reason = "shared harness; each binary uses a subset")]
mod gateway;
#[path = "mik_7630_events/receiver.rs"]
#[allow(dead_code, reason = "this binary uses only the connection counter")]
mod receiver;

use std::sync::{Arc, Mutex};

use gateway::{ALICE, BOB, EVENT, Gateway, config, error};
use receiver::{ConnCounter, whsec};
use serde_json::{Value, json};

fn subscribe_params(url: &str, secret: &str) -> Value {
    json!({
        "name": EVENT,
        "arguments": {},
        "delivery": {"mode": "webhook", "url": url, "secret": secret},
    })
}

const EVENTS_EXT: &str = "io.modelcontextprotocol/events";
const TASKS_EXT: &str = "io.modelcontextprotocol/tasks";

/// T1 (EVENTS.1, SEP-3415): Events is advertised as an extension entry, only
/// with events on, a source, and the 2026 revision enabled; never as the
/// top-level `events` key the pre-SEP sketch used.
#[tokio::test]
async fn discover_advertises_events_only_when_enabled() {
    let advertised = |enabled: bool, with_route: bool, modern: bool| async move {
        let root = tempfile::tempdir().expect("root");
        let mut cfg = config(
            root.path(),
            &json!({"enabled": enabled,
                    "sources": {"backend_notifications": false, "task_settled": false}}),
        );
        if !with_route {
            cfg["capabilities"]["directories"] = json!([]);
        }
        cfg["server"]["modern_protocol"] = json!(modern);
        let gw = Gateway::start(root.path(), cfg).await;
        if with_route && modern {
            gw.event_names(Some(ALICE), Some(EVENT)).await;
        } else if with_route {
            // Nothing can list events with the 2026 revision off. The webhook
            // source reads its catalogue from the webhook registry, so wait
            // until that registry holds the route: a GET there answers 405
            // (the route takes POST) once loaded, 404 before.
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let loaded = loop {
                let status = gw
                    .client
                    .get(format!("{}/webhooks/github/push", gw.url))
                    .send()
                    .await
                    .expect("GET the webhook route")
                    .status()
                    .as_u16();
                if status == 405 || tokio::time::Instant::now() >= deadline {
                    break status == 405;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            };
            assert!(loaded, "the event route never loaded: {}", gw.logs());
        }
        let answer = if modern {
            gw.rpc(Some(ALICE), "server/discover", json!({})).await
        } else {
            // The 2026 envelope is refused with the revision off. Ask without
            // a session or revision header: a 2025 session would be refused
            // Events for its revision alone, hiding the revision switch.
            let probe = json!({"jsonrpc": "2.0", "id": 9, "method": "server/discover"});
            gw.client
                .post(format!("{}/mcp", gw.url))
                .bearer_auth(ALICE)
                .json(&probe)
                .send()
                .await
                .expect("POST /mcp")
                .json::<Value>()
                .await
                .expect("JSON answer")
        };
        answer["result"]["capabilities"].clone()
    };
    for (enabled, with_route, modern, offered, case) in [
        (
            true,
            true,
            true,
            true,
            "events on with a webhook event route",
        ),
        (false, true, true, false, "events off"),
        (
            true,
            false,
            true,
            false,
            "events on but no source configured",
        ),
        (
            true,
            true,
            false,
            false,
            "a populated catalogue with the 2026 revision off",
        ),
    ] {
        let caps = advertised(enabled, with_route, modern).await;
        assert_eq!(
            caps["extensions"].get(EVENTS_EXT).cloned(),
            offered.then(|| json!({})),
            "{case}: the Events entry is `{{}}` exactly when offered: {caps}"
        );
        assert!(
            caps.get("events").is_none(),
            "{case}: the top-level `events` key is not part of SEP-3415: {caps}"
        );
        assert_eq!(
            caps["extensions"].get(TASKS_EXT),
            Some(&json!({})),
            "{case}: Tasks stays advertised: {caps}"
        );
    }
}

/// WIRE.1: the SEP-3415 conformance discovery checks (conformance PR 521)
/// against this gateway's discover document, and `events/list` answers a 2026
/// request with `resultType` "complete". Subscribe and unsubscribe pin the
/// same in the shared delivery helpers, on every successful answer.
#[tokio::test]
async fn discover_and_events_methods_pass_the_conformance_discovery_checks() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;

    let discover = gw.rpc(Some(ALICE), "server/discover", json!({})).await;
    let settings = &discover["result"]["capabilities"]["extensions"][EVENTS_EXT];
    assert!(settings.is_object(), "the entry is an object: {discover}");
    assert!(
        settings.get("listChanged").is_none_or(Value::is_boolean),
        "listChanged, when present, is a boolean: {discover}"
    );

    let listed = gw.rpc(Some(ALICE), "events/list", json!({})).await;
    assert_eq!(listed["result"]["resultType"], "complete", "{listed}");
}

/// WIRE.2: declaring the identifier negotiates Events and not declaring it
/// does not, but `events/*` is served either way (SEP-3415: the client MAY
/// declare; gateway policy). The negotiated value is read back from the
/// dispatcher's debug record, so a dispatcher that stops recording it, or
/// records one constant, fails here.
#[tokio::test]
async fn events_is_served_whether_or_not_the_client_declares_it() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start_with_env(
        root.path(),
        config(root.path(), &json!({})),
        &[("RUST_LOG", "info,mcp_gateway::gateway::router=debug")],
    )
    .await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    for (capabilities, negotiated) in [
        (json!({"extensions": {EVENTS_EXT: {}}}), "events_negotiated=true"),
        (json!({}), "events_negotiated=false"),
    ] {
        let recorded = || {
            gw.logs()
                .lines()
                .map(gateway::without_ansi)
                .filter(|line| line.contains("events request") && line.contains(negotiated))
                .count()
        };
        let before = recorded();
        let answer = gw
            .rpc_declaring(Some(ALICE), "events/list", json!({}), capabilities.clone())
            .await;
        assert!(
            answer["result"]["events"].is_array(),
            "events/list with client capabilities {capabilities}: {answer}"
        );
        // The log is written by the child; poll for the line, never sleep.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while recorded() == before && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            recorded(),
            before + 1,
            "client capabilities {capabilities} must record `{negotiated}` once: {}",
            gw.logs()
        );
    }
}

/// WIRE.4, discovery half: a 2025 session asking `server/discover` is not
/// offered Events, even with the 2026 revision on and a populated catalogue,
/// because `events/*` answers it -32601. An unversioned probe (no session, no
/// revision header) still sees the offer: it has not said it cannot use it.
#[tokio::test]
async fn a_2025_session_discover_omits_events_with_the_revision_on() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    let names = gw.event_names(Some(ALICE), Some(EVENT)).await;
    assert!(
        names.iter().any(|n| n == EVENT),
        "premise: the catalogue is populated: {names:?}"
    );

    let (_, session) = gw.legacy_initialize(ALICE).await;
    let legacy = gw
        .legacy_rpc(ALICE, &session, "server/discover", json!({}))
        .await;
    let caps = &legacy["result"]["capabilities"];
    assert_eq!(
        caps["extensions"].get(TASKS_EXT),
        Some(&json!({})),
        "premise: a 2025 session's discover answers a document: {legacy}"
    );
    assert!(
        caps["extensions"].get(EVENTS_EXT).is_none(),
        "a 2025 session was offered Events: {legacy}"
    );

    let probe: Value = gw
        .client
        .post(format!("{}/mcp", gw.url))
        .bearer_auth(ALICE)
        .json(&json!({"jsonrpc": "2.0", "id": 9, "method": "server/discover", "params": {}}))
        .send()
        .await
        .expect("POST /mcp")
        .json()
        .await
        .expect("JSON answer");
    assert_eq!(
        probe["result"]["capabilities"]["extensions"].get(EVENTS_EXT),
        Some(&json!({})),
        "an unversioned discovery probe keeps the Events offer: {probe}"
    );
}

/// WIRE.4 (operator decision 12-08): a 2025-revision peer is offered no
/// Events at all. `initialize` selects a 2025 revision and lists neither the
/// top-level key nor the extension entry, and `events/*` answers -32601.
#[tokio::test]
async fn a_2025_revision_peer_gets_no_events() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let (result, _) = gw.legacy_initialize(ALICE).await;
    assert_eq!(result["protocolVersion"], "2025-11-25", "{result}");
    let caps = &result["capabilities"];
    assert!(caps.get("events").is_none(), "{result}");
    assert!(caps["extensions"].get(EVENTS_EXT).is_none(), "{result}");

    // A 2026-era `initialize` still SELECTS a 2025 revision, and the Events
    // offer follows the selected revision: Tasks, never Events.
    let modern_init = gw
        .rpc(
            Some(ALICE),
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "events-test", "version": "1"}}),
        )
        .await;
    let result = &modern_init["result"];
    assert_eq!(result["protocolVersion"], "2025-11-25", "{modern_init}");
    assert!(
        result["capabilities"].get("events").is_none(),
        "{modern_init}"
    );
    assert!(
        result["capabilities"]["extensions"]
            .get(EVENTS_EXT)
            .is_none(),
        "{modern_init}"
    );
}

/// WIRE.4, the method half: on a 2025 session every `events/*` method the
/// gateway serves is answered Method not found, as SEP-3415 says a server that
/// does not offer the extension answers. HTTP 200, as every other legacy
/// Method not found is: a 404 on a session request reads as an expired session.
#[tokio::test]
async fn a_2025_revision_events_call_is_method_not_found() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let (_, legacy) = gw.legacy_initialize(ALICE).await;
    let calls = [
        ("events/list", json!({})),
        ("events/subscribe", subscribe_params(NOWHERE, &whsec(32))),
        ("events/unsubscribe", subscribe_params(NOWHERE, &whsec(32))),
        // The revision gate is shared: every request method new in 2026-07-28
        // gets the same answer (`notifications/tasks` is a notification).
        ("subscriptions/listen", json!({"notifications": {}})),
        ("tasks/get", json!({"taskId": "t-1"})),
        ("tasks/update", json!({"taskId": "t-1"})),
        ("tasks/cancel", json!({"taskId": "t-1"})),
    ];
    for (name, body) in calls {
        let response = gw
            .client
            .post(format!("{}/mcp", gw.url))
            .bearer_auth(ALICE)
            .header("mcp-session-id", &legacy)
            .json(&json!({"jsonrpc": "2.0", "id": 8, "method": name, "params": body}))
            .send()
            .await
            .expect("POST /mcp");
        let status = response.status().as_u16();
        let reply: Value = response.json().await.expect("JSON answer");
        assert_eq!(error(&reply)["code"], -32601, "2025 {name}: {reply}");
        assert_eq!(status, 200, "2025 {name} answers HTTP 200: {reply}");
    }
}

/// S4: a 2025-revision search returns its tool rows unchanged: no event row
/// and no event counted, since that peer cannot reach `events/*`. A 2026
/// search on the same gateway still finds the event.
#[tokio::test]
async fn a_2025_revision_search_returns_no_event_rows() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let modern = gw
        .tool_call(ALICE, "gateway_search_tools", json!({"query": "push"}))
        .await;
    assert!(
        modern["matches"]
            .as_array()
            .is_some_and(|m| m.iter().any(|e| e["kind"] == "event")),
        "premise: a 2026 search finds the event: {modern}"
    );

    let (_, session) = gw.legacy_initialize(ALICE).await;
    let answer = gw
        .legacy_rpc(
            ALICE,
            &session,
            "tools/call",
            json!({"name": "gateway_search_tools", "arguments": {"query": "push"}}),
        )
        .await;
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("search answers content text: {answer}"));
    let found: Value = serde_json::from_str(text).expect("search document");
    let rows = found["matches"].as_array().expect("matches");
    assert!(
        rows.iter().all(|e| e["kind"] != "event"),
        "a 2025 search returned an event row: {found}"
    );
    let tool_rows = rows.len() as u64;
    assert_eq!(found["total"].as_u64(), Some(tool_rows), "{found}");
    assert!(
        found["total_available"].as_u64().unwrap_or(0)
            < modern["total_available"].as_u64().unwrap_or(0),
        "a 2025 search counted the event in total_available: {found} vs {modern}"
    );
}

/// A backend that itself answers `events/list` and records every method.
async fn events_speaking_backend() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(req): axum::Json<Value>| {
            let log = Arc::clone(&log);
            async move {
                let method = req["method"].as_str().unwrap_or_default().to_owned();
                log.lock().expect("log").push(method.clone());
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                axum::Json(match method.as_str() {
                    "initialize" => json!({"jsonrpc": "2.0", "id": id, "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}, "events": {"listChanged": true}},
                        "serverInfo": {"name": "mock", "version": "1"}}}),
                    "tools/list" => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}}),
                    "events/list" => json!({"jsonrpc": "2.0", "id": id, "result": {
                        "events": [{"name": "backend.native.thing", "delivery": ["webhook"]}]}}),
                    _ => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let url = format!("http://{}/", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, seen)
}

/// `cfg` with the events-speaking backend at `url` attached as `mock`.
fn with_mock(mut cfg: Value, url: &str) -> Value {
    cfg["backends"] = json!({"mock": {"http_url": url, "streamable_http": true}});
    cfg["security"]["trust_configured_backends"] = json!(true);
    cfg["auth"]["api_keys"][0]["backends"] = json!(["hooks", "mock"]);
    cfg
}

/// T2 (EVENTS.1): off means -32601; on means gateway-derived names only, and
/// no `events/*` request ever reaches a backend.
#[tokio::test]
async fn events_methods_are_not_found_when_disabled_and_never_proxied() {
    // Events off, with an events-speaking backend attached: the methods are
    // not found, and the backend, which the gateway does reach, sees none.
    let root = tempfile::tempdir().expect("root");
    let (backend, seen_off) = events_speaking_backend().await;
    let off = Gateway::start(
        root.path(),
        with_mock(config(root.path(), &json!({"enabled": false})), &backend),
    )
    .await;
    for method in ["events/list", "events/subscribe", "events/unsubscribe"] {
        let answer = off.rpc(Some(ALICE), method, json!({})).await;
        assert_eq!(error(&answer)["code"], -32601, "{method} with events off");
    }
    let _ = off
        .tool_call(ALICE, "gateway_list_tools", json!({"server": "mock"}))
        .await;
    let methods = seen_off.lock().expect("log").clone();
    assert!(
        methods.iter().any(|m| m == "tools/list"),
        "premise: the gateway reached the backend: {methods:?}"
    );
    assert!(
        !methods.iter().any(|m| m.starts_with("events/")),
        "events/* reached the backend with events off: {methods:?}"
    );
    drop(off);

    let root = tempfile::tempdir().expect("root");
    let (backend, seen) = events_speaking_backend().await;
    let on = Gateway::start(
        root.path(),
        with_mock(config(root.path(), &json!({})), &backend),
    )
    .await;
    let answer = on.rpc(Some(ALICE), "events/list", json!({})).await;
    let events = answer["result"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("events/list must answer a result with events on: {answer}"));
    for event in events {
        let name = event["name"].as_str().unwrap_or_default();
        assert!(
            name.starts_with("webhook.")
                || name.starts_with("backend.mock.")
                || name.starts_with("backend.hooks.")
                || name == "task.settled",
            "a gateway-derived name only, got {name}"
        );
        assert_ne!(
            name, "backend.native.thing",
            "a backend's own catalogue leaked"
        );
    }
    let _ = on.rpc(Some(ALICE), "tools/list", json!({})).await;
    let proxied: Vec<String> = seen
        .lock()
        .expect("log")
        .iter()
        .filter(|m| m.starts_with("events/"))
        .cloned()
        .collect();
    assert!(
        proxied.is_empty(),
        "events/* reached the backend: {proxied:?}"
    );
}

/// A callback host that never resolves; rows using it must refuse first.
const NOWHERE: &str = "https://receiver.invalid/h";

/// T3 (EVENTS.2), webhook clause: a caller who may not reach the capability
/// backend sees none of its events.
#[tokio::test]
async fn events_list_is_filtered_by_backend_visibility() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    let alice = gw.event_names(Some(ALICE), Some(EVENT)).await;
    assert!(
        alice.iter().any(|n| n == EVENT),
        "alice sees {EVENT}: {alice:?}"
    );
    let answer = gw.rpc(Some(BOB), "events/list", json!({})).await;
    let bob = answer["result"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("bob gets a result too: {answer}"));
    assert!(
        bob.iter().all(|e| !e["name"]
            .as_str()
            .unwrap_or_default()
            .starts_with("webhook.")),
        "bob may not reach backend hooks, so no webhook event: {bob:?}"
    );
    let full = gw.rpc(Some(ALICE), "events/list", json!({})).await;
    let push = full["result"]["events"]
        .as_array()
        .and_then(|events| events.iter().find(|e| e["name"] == EVENT))
        .cloned()
        .unwrap_or_default();
    assert_eq!(push["delivery"], json!(["webhook"]));
    assert!(push["inputSchema"].is_object() && push["payloadSchema"].is_object());
}

/// T4 (EVENTS.2): an invisible event and a missing one answer the same -32011.
#[tokio::test]
async fn subscribe_to_an_invisible_event_is_not_found() {
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let secret = whsec(32);
    let hidden = gw
        .rpc(
            Some(BOB),
            "events/subscribe",
            subscribe_params(NOWHERE, &secret),
        )
        .await;
    let mut missing_params = subscribe_params(NOWHERE, &secret);
    missing_params["name"] = json!("webhook.github.nothing.received");
    let missing = gw.rpc(Some(BOB), "events/subscribe", missing_params).await;
    assert_eq!(error(&hidden)["code"], -32011, "{hidden}");
    assert_eq!(error(&hidden)["data"]["kind"], "event");
    assert_eq!(
        error(&hidden),
        error(&missing),
        "an invisible event must be indistinguishable from a missing one"
    );
}

/// T5 (EVENTS.3): only an absolute https URL with a host is accepted, and a
/// refused URL causes no outbound request.
#[tokio::test]
async fn subscribe_rejects_non_https_and_malformed_urls() {
    let counter = ConnCounter::start().await;
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(
        root.path(),
        config(
            root.path(),
            &json!({"callback_allow_private": ["127.0.0.0/8"]}),
        ),
    )
    .await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let port = counter.port;
    for url in [
        format!("http://127.0.0.1:{port}/hook"),
        format!("ftp://127.0.0.1:{port}/hook"),
        "https://".to_string(),
        "not a url".to_string(),
    ] {
        let answer = gw
            .rpc(
                Some(ALICE),
                "events/subscribe",
                subscribe_params(&url, &whsec(32)),
            )
            .await;
        assert_eq!(error(&answer)["code"], -32602, "{url}: {answer}");
        assert_eq!(error(&answer)["data"]["field"], "delivery.url", "{url}");
    }
    assert_eq!(
        counter.connections(),
        0,
        "a refused URL must not be contacted"
    );
}

/// T11 (EVENTS.3, EVENTS.7): webhook mode needs an authenticated principal.
#[tokio::test]
async fn webhook_methods_require_an_authenticated_principal() {
    let unsub = json!({"name": EVENT, "arguments": {}, "delivery": {"url": NOWHERE}});
    // Auth on, `/mcp` public, no credential presented.
    let root = tempfile::tempdir().expect("root");
    let mut cfg = config(root.path(), &json!({}));
    cfg["auth"]["public_paths"] = json!(["/health", "/mcp"]);
    let gw = Gateway::start(root.path(), cfg).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let sub = gw
        .rpc(
            None,
            "events/subscribe",
            subscribe_params(NOWHERE, &whsec(32)),
        )
        .await;
    assert_eq!(error(&sub)["code"], -32012, "no credential: {sub}");
    let un = gw.rpc(None, "events/unsubscribe", unsub.clone()).await;
    assert_eq!(error(&un)["code"], -32012, "no credential: {un}");
    drop(gw);

    // Auth off: no principal exists at all.
    let root = tempfile::tempdir().expect("root");
    let mut cfg = config(root.path(), &json!({}));
    cfg["auth"] = json!({"enabled": false});
    let gw = Gateway::start(root.path(), cfg).await;
    gw.event_names(None, Some(EVENT)).await;
    let sub = gw
        .rpc(
            None,
            "events/subscribe",
            subscribe_params(NOWHERE, &whsec(32)),
        )
        .await;
    assert_eq!(error(&sub)["code"], -32012, "auth disabled: {sub}");
    let un = gw.rpc(None, "events/unsubscribe", unsub).await;
    assert_eq!(error(&un)["code"], -32012, "auth disabled: {un}");
}

/// Every property `old` names still exists in `new` with the same type, and
/// `new` requires nothing `old` did not. Recurses into object properties.
fn assert_additive(path: &str, old: &Value, new: &Value) {
    assert_eq!(old.get("type"), new.get("type"), "{path}: type changed");
    let old_required: Vec<&Value> = old["required"]
        .as_array()
        .map_or(vec![], |r| r.iter().collect());
    for required in new["required"].as_array().into_iter().flatten() {
        assert!(
            old_required.contains(&required),
            "{path}: newly required {required}"
        );
    }
    for (name, schema) in old["properties"].as_object().into_iter().flatten() {
        let current = new["properties"]
            .get(name)
            .unwrap_or_else(|| panic!("{path}.{name}: property removed or renamed"));
        assert_additive(&format!("{path}.{name}"), schema, current);
    }
}

/// T12 (EVENTS.2): built-in descriptors evolve additively only.
#[tokio::test]
async fn event_schemas_change_only_additively() {
    let snapshot: Value =
        serde_json::from_str(include_str!("snapshots/mik_7630_event_schemas.json"))
            .expect("snapshot parses");
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let answer = gw.rpc(Some(ALICE), "events/list", json!({})).await;
    let events = answer["result"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for (name, old) in snapshot.as_object().expect("snapshot object") {
        let current = events
            .iter()
            .find(|e| e["name"] == *name)
            .unwrap_or_else(|| panic!("descriptor {name} is missing from events/list: {answer}"));
        for schema in ["inputSchema", "payloadSchema"] {
            assert_additive(&format!("{name}.{schema}"), &old[schema], &current[schema]);
        }
    }
}

/// T13 (EVENTS.5): private callback addresses are refused before any
/// connection, both as IP literals and as names that resolve privately.
#[tokio::test]
async fn delivery_refuses_private_addresses() {
    let counter = ConnCounter::start().await;
    let root = tempfile::tempdir().expect("root");
    let gw = Gateway::start(root.path(), config(root.path(), &json!({}))).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let port = counter.port;
    for url in [
        format!("https://127.0.0.1:{port}/hook"),
        format!("https://localhost:{port}/hook"),
        "https://10.0.0.1/hook".to_string(),
        "https://169.254.169.254/latest".to_string(),
        format!("https://[::1]:{port}/hook"),
        "https://[fc00::1]/hook".to_string(),
    ] {
        let answer = gw
            .rpc(
                Some(ALICE),
                "events/subscribe",
                subscribe_params(&url, &whsec(32)),
            )
            .await;
        assert_eq!(error(&answer)["code"], -32015, "{url}: {answer}");
        assert_eq!(
            error(&answer)["data"]["reason"],
            "connection_refused",
            "{url}"
        );
    }
    assert_eq!(
        counter.connections(),
        0,
        "nothing may reach a private address"
    );
}

/// T42 (EVENTS.2): an `event:` block needs a field mapping to project from.
#[test]
fn webhook_routes_without_a_mapping_cannot_become_events() {
    let yaml = r#"
name: bare
description: a route with no mapping
providers: {}
webhooks:
  ping:
    path: /bare/ping
    event:
      description: "would have to fall back to the raw body"
"#;
    let capability = mcp_gateway::capability::parse_capability(yaml).expect("parses");
    let refusal = mcp_gateway::capability::validate_capability(&capability)
        .expect_err("an event block on a route without transform.data must be refused");
    assert!(
        refusal.to_string().contains("ping"),
        "names the route: {refusal}"
    );
}

/// T53 (EVENTS.3): the challenge compare uses the constant-time primitive.
#[test]
fn challenge_comparison_uses_the_constant_time_primitive() {
    fn walk(dir: &std::path::Path, sources: &mut String) {
        for entry in std::fs::read_dir(dir).expect("read a src/events directory") {
            let entry = entry.expect("a directory entry");
            let path = entry.path();
            if path.is_dir() {
                walk(&path, sources);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources.push_str(
                    &std::fs::read_to_string(&path).expect("read a src/events source file"),
                );
            }
        }
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/events");
    let mut sources = String::new();
    walk(&dir, &mut sources);
    assert!(
        sources.contains("ct_eq(") || sources.contains("ConstantTimeEq"),
        "src/events must compare the challenge with subtle::ConstantTimeEq"
    );
    assert!(
        !sources.contains("challenge ==") && !sources.contains("== challenge"),
        "no plain equality on the challenge"
    );
}

/// T56 (EVENTS.3): a SOURCE check, not a timing proof. `ct_eq` and `!=` return
/// the same answer for every input, so no behavioural test can tell them apart.
/// This check pins that `CallbackClient::verify` compares the echoed challenge
/// with `ct_eq` and with no `==`/`!=`. T53 searches all of `src/events` and also
/// passes on the `ct_eq` in `services.rs`; this one is scoped to the one
/// function.
#[test]
fn the_verify_challenge_compare_is_ct_eq_source_check() {
    fn mentions_target(expr: &syn::Expr) -> bool {
        struct Probe {
            found: bool,
        }
        impl<'ast> syn::visit::Visit<'ast> for Probe {
            fn visit_ident(&mut self, ident: &'ast syn::Ident) {
                if ident == "got" || ident == "challenge" {
                    self.found = true;
                }
            }
        }
        let mut probe = Probe { found: false };
        syn::visit::Visit::visit_expr(&mut probe, expr);
        probe.found
    }
    struct Compare {
        ct_eq: usize,
        plain: usize,
    }
    impl<'ast> syn::visit::Visit<'ast> for Compare {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "ct_eq" {
                let receiver = mentions_target(&node.receiver);
                let argument = node.args.iter().any(mentions_target);
                if receiver || argument {
                    self.ct_eq += 1;
                }
            }
            syn::visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_))
                && (mentions_target(&node.left) || mentions_target(&node.right))
            {
                self.plain += 1;
            }
            syn::visit::visit_expr_binary(self, node);
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/events/client.rs");
    let source = std::fs::read_to_string(&path)
        .expect("read src/events/client.rs for the verify source check");
    let file = syn::parse_file(&source).expect("parse src/events/client.rs");
    let mut verifies: Vec<&syn::ImplItemFn> = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(item_impl) = item
            && let syn::Type::Path(type_path) = &*item_impl.self_ty
            && type_path.qself.is_none()
            && type_path.path.is_ident("CallbackClient")
        {
            for impl_item in &item_impl.items {
                if let syn::ImplItem::Fn(item_fn) = impl_item
                    && item_fn.sig.ident == "verify"
                {
                    verifies.push(item_fn);
                }
            }
        }
    }
    assert!(
        !verifies.is_empty(),
        "CallbackClient::verify not found in src/events/client.rs; a rename must fail this test",
    );
    assert_eq!(
        verifies.len(),
        1,
        "expected exactly one CallbackClient::verify across CallbackClient impls, found {}",
        verifies.len(),
    );
    let verify = verifies[0];
    assert!(
        !verify.block.stmts.is_empty(),
        "CallbackClient::verify has no statements; fixture broken"
    );
    let mut compare = Compare { ct_eq: 0, plain: 0 };
    syn::visit::Visit::visit_block(&mut compare, &verify.block);
    assert!(
        compare.ct_eq >= 1,
        "ct_eq compare of got/challenge missing in CallbackClient::verify: found {}",
        compare.ct_eq
    );
    assert_eq!(
        compare.plain, 0,
        "plain ==/!= compare of got/challenge in CallbackClient::verify: found {}",
        compare.plain
    );
}
