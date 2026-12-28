// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An empty search over servers whose tool lists are missing or cut short says
//! so; a complete one answers exactly as before. `gateway_list_tools` without
//! a server says the same about the list it returns.
//!
//! The note counts only what the caller may see: a server outside its scope or
//! profile, or withheld by the multi-user rule, never causes one. Every row
//! compares the whole answer, so a server name in a note fails it too.
use super::*;
use crate::backend::Backend;
use crate::capability::CapabilityExecutor;
use crate::config::{BackendConfig, FailsafeConfig, OAuthConfig};
use crate::gateway::meta_mcp::authz_tests::ctx;
use crate::gateway::meta_mcp::{MetaMcpCallerContext, anonymous_caller, identified_caller};
use crate::identity_propagation::{
    IdentityPropagationConfig, PropagationStrategyKind, SessionMode,
};
use crate::protocol::{JsonRpcResponse, RequestId};

const NOT_LOADED: &str = "Some servers' tool lists have not loaded yet. \
                          Searching again in a few seconds may help.";
const CUT: &str = "Some servers' tool lists could not be read to their end. \
                   A tool missing here may still exist.";

const SERVER: &str = "coldstorage_hub";
/// Matches no tool, server or tag in this file.
const ABSENT: &str = "walrus";

/// How a test server answers `tools/list`.
#[derive(Clone, Copy)]
enum Answer {
    /// One tool, `note_read`, and no further page.
    Whole,
    /// A complete list with no tools in it.
    Empty,
    /// `note_read`, then a page cursor that repeats, which stops the read.
    Cut,
    /// A transport error.
    Fails,
    /// No answer at all: the list stays unloaded for the whole test.
    Never,
}

struct Lists {
    answer: parking_lot::Mutex<Answer>,
}

#[async_trait::async_trait]
impl crate::transport::Transport for Lists {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        assert_eq!(method, "tools/list", "fixture serves only tools/list");
        let tool = json!({ "name": "note_read", "inputSchema": { "type": "object" } });
        let answer = *self.answer.lock();
        let result = match answer {
            Answer::Whole => json!({ "tools": [tool] }),
            Answer::Empty => json!({ "tools": [] }),
            Answer::Cut if params.is_some_and(|p| p.get("cursor").is_some()) => {
                json!({ "tools": [], "nextCursor": "again" })
            }
            Answer::Cut => json!({ "tools": [tool], "nextCursor": "again" }),
            Answer::Fails => {
                return Err(crate::Error::Transport("connection refused".to_string()));
            }
            Answer::Never => std::future::pending().await,
        };
        Ok(JsonRpcResponse::success(RequestId::Number(1), result))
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

/// A server whose list was never read.
fn cold_with(
    name: &str,
    config: BackendConfig,
    ttl: Duration,
    answer: Answer,
) -> (Arc<Backend>, Arc<Lists>) {
    let wire = Arc::new(Lists {
        answer: parking_lot::Mutex::new(answer),
    });
    let backend = Arc::new(Backend::new(name, config, &FailsafeConfig::default(), ttl));
    backend.set_transport_for_test(Arc::clone(&wire) as Arc<dyn crate::transport::Transport>);
    (backend, wire)
}

fn cold(name: &str, answer: Answer) -> Arc<Backend> {
    let ttl = Duration::from_secs(300);
    cold_with(name, BackendConfig::default(), ttl, answer).0
}

/// A server whose list was read once, to its end or to where it was cut.
async fn read(name: &str, answer: Answer) -> Arc<Backend> {
    let backend = cold(name, answer);
    backend.get_tools_shared().await.expect("the list is read");
    assert!(backend.cached_tools_known(), "premise: the list is held");
    backend
}

/// A gateway over `servers`, with `denied` outside its profile.
fn gateway(servers: &[Arc<Backend>], denied: Option<&str>) -> MetaMcp {
    let backends = Arc::new(BackendRegistry::new());
    for server in servers {
        assert!(backends.register(Arc::clone(server)), "server registers");
    }
    MetaMcp::with_features(
        backends,
        None,
        None,
        Some(Arc::new(SearchRanker::new())),
        Duration::from_secs(60),
    )
    .with_profile_registry(registry_with_default(
        "under_test",
        RoutingProfileConfig {
            description: "the profile under test".to_string(),
            deny_backends: denied.map(|name| vec![name.to_string()]),
            ..Default::default()
        },
    ))
}

/// The three surfaces that carry the note.
#[derive(Clone, Copy, Debug)]
enum Route {
    Search,
    CodeMode,
    List,
}

const SEARCHES: [Route; 2] = [Route::Search, Route::CodeMode];
const ROUTES: [Route; 3] = [Route::Search, Route::CodeMode, Route::List];

async fn ask(
    meta: &MetaMcp,
    route: Route,
    query: &str,
    caller: &MetaMcpCallerContext<'_>,
) -> Value {
    let query = json!({ "query": query });
    match route {
        Route::Search => meta.search_tools(&query, None, caller).await,
        Route::CodeMode => meta.code_mode_search(&query, None, caller).await,
        Route::List => meta.list_tools(&json!({}), None, caller).await,
    }
    .unwrap_or_else(|error| panic!("{route:?}: {error}"))
}

/// The whole answer of a search that found nothing, with `note` if any.
fn nothing_found(query: &str, note: Option<&str>) -> Value {
    let mut answer = json!({
        "query": query,
        "matches": [],
        "total": 0,
        "total_available": 0
    });
    if let Some(note) = note {
        answer["incomplete"] = json!(note);
    }
    answer
}

/// The answer of `route` when the caller is shown no tool at all.
fn nothing_shown(route: Route, note: Option<&str>) -> Value {
    let Route::List = route else {
        return nothing_found(ABSENT, note);
    };
    let mut answer = json!({ "tools": [], "total": 0 });
    if let Some(note) = note {
        answer["incomplete"] = json!(note);
    }
    answer
}

#[tokio::test]
async fn an_empty_search_says_a_list_has_not_loaded() {
    let meta = gateway(&[cold(SERVER, Answer::Never)], None);
    for route in SEARCHES {
        assert_eq!(
            ask(&meta, route, ABSENT, &anonymous_caller()).await,
            nothing_found(ABSENT, Some(NOT_LOADED)),
            "{route:?}"
        );
    }
}

#[tokio::test]
async fn an_empty_search_says_a_list_was_cut() {
    let meta = gateway(&[read(SERVER, Answer::Cut).await], None);
    for route in SEARCHES {
        assert_eq!(
            ask(&meta, route, ABSENT, &anonymous_caller()).await,
            nothing_found(ABSENT, Some(CUT)),
            "{route:?}"
        );
    }
}

#[tokio::test]
async fn a_missing_and_a_cut_list_are_both_named() {
    let servers = [
        read(SERVER, Answer::Cut).await,
        cold("second_hub", Answer::Never),
    ];
    let meta = gateway(&servers, None);
    for route in SEARCHES {
        assert_eq!(
            ask(&meta, route, ABSENT, &anonymous_caller()).await,
            nothing_found(ABSENT, Some(&format!("{NOT_LOADED} {CUT}"))),
            "{route:?}"
        );
    }
}

/// A search that found something is not doubted, whatever else is missing.
#[tokio::test]
async fn a_search_with_a_hit_carries_no_note() {
    let servers = [
        read(SERVER, Answer::Cut).await,
        cold("second_hub", Answer::Never),
    ];
    let meta = gateway(&servers, None);
    for route in SEARCHES {
        let answer = ask(&meta, route, "note_read", &anonymous_caller()).await;
        assert_eq!(answer["total"], 1, "{route:?}: premise: a hit: {answer}");
        assert!(answer.get("incomplete").is_none(), "{route:?}: {answer}");
    }
}

/// Complete lists, one of them with no tools at all: the answer is unchanged.
#[tokio::test]
async fn an_empty_search_over_complete_lists_is_unchanged() {
    let servers = [
        read(SERVER, Answer::Whole).await,
        read("second_hub", Answer::Empty).await,
    ];
    let meta = gateway(&servers, None);
    for route in SEARCHES {
        assert_eq!(
            ask(&meta, route, ABSENT, &anonymous_caller()).await,
            nothing_found(ABSENT, None),
            "{route:?}"
        );
    }
}

/// A server outside the caller's scope or profile leaves no trace: the answer
/// is the one a gateway without that server gives.
#[tokio::test]
async fn a_server_the_caller_may_not_see_causes_no_note() {
    for server in [cold(SERVER, Answer::Never), read(SERVER, Answer::Cut).await] {
        let open = gateway(std::slice::from_ref(&server), None);
        let locked = gateway(std::slice::from_ref(&server), Some(SERVER));
        for route in ROUTES {
            let shown = ask(&open, route, ABSENT, &anonymous_caller()).await;
            assert!(
                shown.get("incomplete").is_some(),
                "{route:?}: control: a caller who may see it gets the note: {shown}"
            );
            let no_scope = super::cold_backend::NoBackends;
            assert_eq!(
                ask(&open, route, ABSENT, &ctx(&no_scope)).await,
                nothing_shown(route, None),
                "{route:?}: outside the caller's scope"
            );
            assert_eq!(
                ask(&locked, route, ABSENT, &anonymous_caller()).await,
                nothing_shown(route, None),
                "{route:?}: outside the caller's profile"
            );
        }
    }
}

/// A server behind the gateway's own login is left out for everyone on a
/// multi-user gateway, and leaving it out must not show.
#[tokio::test]
async fn a_server_withheld_by_the_multi_user_rule_causes_no_note() {
    let gateway_login = BackendConfig {
        oauth: Some(OAuthConfig {
            enabled: true,
            shared_account: false,
            scopes: vec![],
            client_id: None,
            client_secret: None,
            callback_host: None,
            callback_port: None,
            callback_path: None,
            token_refresh_buffer_secs: Some(300),
        }),
        ..Default::default()
    };
    let ttl = Duration::from_secs(300);
    let (server, _wire) = cold_with(SERVER, gateway_login, ttl, Answer::Never);
    let meta = gateway(&[server], None);
    for (multi_user, note) in [(false, Some(NOT_LOADED)), (true, None)] {
        meta.set_multi_user(multi_user);
        for route in ROUTES {
            assert_eq!(
                ask(&meta, route, ABSENT, &anonymous_caller()).await,
                nothing_shown(route, note),
                "{route:?}, multi-user: {multi_user}"
            );
        }
    }
}

/// `server:` in Code Mode waits for that server's list, so the note is about
/// the list the search read, not about the empty one it started from.
#[tokio::test]
async fn a_search_that_waits_for_a_list_reports_what_it_read() {
    let query = format!("{SERVER}:{ABSENT}");
    for (answer, note) in [
        (Answer::Whole, None),
        (Answer::Empty, None),
        (Answer::Cut, Some(CUT)),
        (Answer::Fails, Some(NOT_LOADED)),
    ] {
        let meta = gateway(&[cold(SERVER, answer)], None);
        assert_eq!(
            ask(&meta, Route::CodeMode, &query, &anonymous_caller()).await,
            nothing_found(&query, note)
        );
    }
}

/// A caller's own list that aged out and could not be read again is not
/// searched, so it counts as not loaded.
#[tokio::test]
async fn a_per_user_list_whose_refresh_failed_is_not_loaded() {
    let per_user = BackendConfig {
        identity_propagation: Some(IdentityPropagationConfig {
            strategy: PropagationStrategyKind::SignedAssertion,
            audience: "aud".to_string(),
            required: true,
            session_mode: SessionMode::PerUser,
            token_exchange_endpoint: None,
            token_exchange_scope: None,
        }),
        ..Default::default()
    };
    let log = crate::security::transparency_log::temp::TempLog::new();
    let (server, wire) = cold_with(SERVER, per_user, Duration::ZERO, Answer::Whole);
    let mut meta = gateway(&[server], None);
    super::super::catalogue_per_caller_tests::install_minting(&mut meta, &log);
    let alpha = super::super::catalogue_per_caller_tests::identity("alpha");
    meta.seed_caller_slot_for_test(SERVER, &alpha).await;

    let caller = identified_caller(&alpha);
    let first = ask(&meta, Route::Search, "note_read", &caller).await;
    assert_eq!(first["total"], 1, "premise: the caller's list: {first}");

    *wire.answer.lock() = Answer::Fails;
    for route in ROUTES {
        assert_eq!(
            ask(&meta, route, ABSENT, &caller).await,
            nothing_shown(route, Some(NOT_LOADED)),
            "{route:?}"
        );
    }
}

/// Without a server, `gateway_list_tools` promises every tool, so the note is
/// there whenever a list is missing or cut, beside the tools it does have.
#[tokio::test]
async fn list_tools_says_when_a_list_is_missing_or_cut() {
    for (second, note) in [
        (cold("second_hub", Answer::Never), Some(NOT_LOADED)),
        (read("second_hub", Answer::Cut).await, Some(CUT)),
        (read("second_hub", Answer::Whole).await, None),
        (read("second_hub", Answer::Empty).await, None),
    ] {
        let meta = gateway(&[read(SERVER, Answer::Whole).await, second], None);
        let answer = ask(&meta, Route::List, ABSENT, &anonymous_caller()).await;
        assert!(answer["total"].as_u64() >= Some(1), "premise: {answer}");
        assert_eq!(
            answer.get("incomplete").and_then(Value::as_str),
            note,
            "{answer}"
        );
    }
}

/// A disabled server's tools are still listed, so its cut list still counts.
#[tokio::test]
async fn list_tools_counts_the_cut_list_of_a_disabled_server() {
    let meta = gateway(&[read(SERVER, Answer::Cut).await], None);
    meta.kill_switch.kill(SERVER);
    let answer = ask(&meta, Route::List, ABSENT, &anonymous_caller()).await;
    assert_eq!(
        answer["tools"][0]["status"], "disabled",
        "premise: {answer}"
    );
    assert_eq!(answer["incomplete"], CUT, "{answer}");
}

/// The gateway's own capabilities count like a server's list until their first
/// scan is complete, for the callers who may see them.
#[tokio::test]
async fn an_unfinished_capability_scan_counts_as_not_loaded() {
    for (denied, scanning) in [(None, Some(NOT_LOADED)), (Some(CAP_BACKEND), None)] {
        let capabilities = Arc::new(CapabilityBackend::new(
            CAP_BACKEND,
            Arc::new(CapabilityExecutor::new()),
        ));
        capabilities.begin_initial_scan();
        let meta = gateway(&[], denied);
        meta.set_capabilities(Arc::clone(&capabilities));
        for route in ROUTES {
            assert_eq!(
                ask(&meta, route, ABSENT, &anonymous_caller()).await,
                nothing_shown(route, scanning),
                "{route:?}, denied: {denied:?}"
            );
            let no_scope = super::cold_backend::NoBackends;
            assert_eq!(
                ask(&meta, route, ABSENT, &ctx(&no_scope)).await,
                nothing_shown(route, None),
                "{route:?}, outside the caller's scope"
            );
        }
        capabilities.mark_initial_scan_complete();
        for route in ROUTES {
            assert_eq!(
                ask(&meta, route, ABSENT, &anonymous_caller()).await,
                nothing_shown(route, None),
                "{route:?}, scan complete"
            );
        }
    }
}

/// The published output schema names the field, so a strict client accepts it.
#[test]
fn the_search_output_schema_names_the_note() {
    let listed = gateway(&[], None).handle_tools_list(RequestId::Number(1));
    let listed = serde_json::to_value(listed).expect("tools/list serializes");
    let search = listed["result"]["tools"]
        .as_array()
        .expect("a tools array")
        .iter()
        .find(|tool| tool["name"] == "gateway_search_tools")
        .expect("gateway_search_tools is listed");
    let schema = &search["outputSchema"];
    assert_eq!(
        schema["properties"]["incomplete"]["type"], "string",
        "{schema}"
    );
    assert_eq!(schema["required"], json!(["matches"]), "{schema}");
}
