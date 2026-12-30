// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8055: with gateway authentication and agent authentication both on, a
//! validated agent token is a first-class caller on a public `/mcp`: it owns
//! its tasks as its `client_id`, apart from every other agent (design r2: K1,
//! K6). Each row pairs a refusal with the owner's own access, so an absence is
//! about the caller and not a task that never existed.
use super::super::super::*;
use super::super::support::*;
use super::agent_task_owner::{AGENT_A, AGENT_B, agent_token, listen_as};
use super::helpers::{ReleasedOnDrop, assert_only_its_own_task, assert_receives_nothing};

/// Gateway authentication on with `/mcp` public, agent authentication on,
/// agents A and B registered; returns their tokens.
async fn auth_on_agents(
    mock: &Arc<MockBackend>,
) -> (
    Arc<AppState>,
    crate::gateway::router::tests::FixtureDir,
    String,
    String,
) {
    let (state, store, token_a, token_b) = agents_with(true, |_, _, _| {}).await;
    register(&state, BACKEND, mock);
    (state, store, token_a, token_b)
}

/// [`auth_on_agents`]'s gateway with agent authentication `enabled` or not,
/// and `edit` applied to its auth config, given both agents' tokens.
async fn agents_with(
    enabled: bool,
    edit: impl FnOnce(&mut AuthConfig, &str, &str),
) -> (
    Arc<AppState>,
    crate::gateway::router::tests::FixtureDir,
    String,
    String,
) {
    let mut auth = two_principal_auth();
    auth.public_paths = vec!["/mcp".to_string()];
    let registry = Arc::new(crate::gateway::oauth::AgentRegistry::new());
    let token_a = agent_token(&registry, AGENT_A);
    let token_b = agent_token(&registry, AGENT_B);
    edit(&mut auth, &token_a, &token_b);
    let (state, store) = agent_fixture_state(
        &auth,
        crate::gateway::oauth::AgentAuthState::new(enabled, registry),
    )
    .await;
    (state, store, token_a, token_b)
}

/// The JSON-RPC error code of `body`, or a failure naming the whole body.
fn error_code(body: &Value, what: &str) -> i64 {
    body.pointer("/error/code")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| panic!("{what} must be refused, got {body}"))
}

/// N1: agent A creates a task and reads it through to its result.
#[tokio::test]
async fn an_agent_creates_and_reads_its_own_task_with_gateway_auth_on() {
    let mock = MockBackend::answering(Answer::ok());
    let (state, _store, token_a, _) = auth_on_agents(&mock).await;
    let created = post(&state, &token_a, task_invoke(80551, "n1-a", json!({}))).await;
    assert!(
        created.get("error").is_none(),
        "agent A's task creation must be admitted: {created}"
    );
    let id = task_id(&created);
    assert_carries_the_backend_result(&poll_until_terminal(&state, &token_a, &id).await);
}

/// N2: agent B can neither read nor cancel agent A's task; A can read it.
#[tokio::test]
async fn an_agent_cannot_reach_another_agents_task_with_gateway_auth_on() {
    let mock = MockBackend::answering(Answer::ok());
    let (state, _store, token_a, token_b) = auth_on_agents(&mock).await;
    let created = post(&state, &token_a, task_invoke(80552, "n2-a", json!({}))).await;
    assert!(created.get("error").is_none(), "{created}");
    let id = task_id(&created);
    let own = get_task(&state, &token_a, &id).await;
    assert!(
        !status_of(&own).is_empty(),
        "agent A reads its own task: {own}"
    );

    let foreign = get_task(&state, &token_b, &id).await;
    std::assert_eq!(
        error_code(&foreign, "agent B's tasks/get on agent A's task"),
        -32602,
        "{foreign}"
    );
    let cancel = post(
        &state,
        &token_b,
        task_method(80553, "tasks/cancel", json!({ "taskId": id })),
    )
    .await;
    std::assert_eq!(
        error_code(&cancel, "agent B's tasks/cancel on agent A's task"),
        -32602,
        "{cancel}"
    );
}

/// N2, held leg: while A's task is still working, B's update is answered as
/// absent and A's own update and cancel are served.
#[tokio::test]
async fn an_agent_cannot_update_another_agents_task_with_gateway_auth_on() {
    let (mock, gate) = MockBackend::holding(Answer::ok());
    let mut gate = ReleasedOnDrop(gate);
    let (state, _store, token_a, token_b) = auth_on_agents(&mock).await;
    let created = post(&state, &token_a, task_invoke(80561, "n2-held", json!({}))).await;
    assert!(created.get("error").is_none(), "{created}");
    let id = task_id(&created);
    gate.0.wait_for_dispatch().await;

    let update = |rpc| task_method(rpc, "tasks/update", json!({ "taskId": id }));
    let foreign = post(&state, &token_b, update(80562)).await;
    std::assert_eq!(
        foreign.pointer("/error/message").and_then(Value::as_str),
        Some("no such task"),
        "agent B's tasks/update on agent A's task is answered as absent: {foreign}"
    );
    let own = post(&state, &token_a, update(80563)).await;
    assert!(
        own.get("error").is_none(),
        "agent A updates its own task: {own}"
    );
    let cancel = post(
        &state,
        &token_a,
        task_method(80564, "tasks/cancel", json!({ "taskId": id })),
    )
    .await;
    assert!(
        cancel.get("error").is_none(),
        "agent A cancels its own task: {cancel}"
    );
    std::assert_eq!(
        status_of(&get_task(&state, &token_a, &id).await),
        "cancelled"
    );
}

/// N3: A's listen for its own task receives its transition; B's listen
/// naming A's task receives nothing.
#[tokio::test]
async fn an_agents_listen_carries_only_its_own_task_with_gateway_auth_on() {
    let (mock, gate) = MockBackend::holding(Answer::ok());
    let mut gate = ReleasedOnDrop(gate);
    let (state, _store, token_a, token_b) = auth_on_agents(&mock).await;
    let created = post(&state, &token_a, task_invoke(80554, "n3-a", json!({}))).await;
    assert!(created.get("error").is_none(), "{created}");
    let own = task_id(&created);
    gate.0.wait_for_dispatch().await;
    let mut a = listen_as(&state, &token_a, 80555, json!({ "taskIds": [&own] })).await;
    let mut b = listen_as(&state, &token_b, 80556, json!({ "taskIds": [&own] })).await;

    gate.0.release_all();
    poll_until_terminal(&state, &token_a, &own).await;

    assert_only_its_own_task(&mut a, &own, 80555, "agent A, the owner").await;
    assert_receives_nothing(&mut b, "agent B named agent A's task").await;
}

/// N6: A replaying its idempotency key gets its own task back; B reusing the
/// same key gets a task of its own, never A's.
#[tokio::test]
async fn idempotency_keys_stay_per_agent_with_gateway_auth_on() {
    let mock = MockBackend::answering(Answer::ok());
    let (state, _store, token_a, token_b) = auth_on_agents(&mock).await;
    let first = post(&state, &token_a, task_invoke(80557, "n6-key", json!({}))).await;
    assert!(first.get("error").is_none(), "{first}");
    let first = task_id(&first);
    let replay = task_id(&post(&state, &token_a, task_invoke(80558, "n6-key", json!({}))).await);
    std::assert_eq!(replay, first, "agent A's replay returns its own task");
    let other = task_id(&post(&state, &token_b, task_invoke(80559, "n6-key", json!({}))).await);
    std::assert_ne!(other, first, "agent B never gets agent A's task back");
}

/// `events/subscribe` for an event no catalogue holds, as `bearer`, on
/// `state` with an events hub installed.
async fn subscribe_unknown(
    state: &Arc<AppState>,
    bearer: &str,
    store: &tempfile::TempDir,
) -> Value {
    let hub = crate::events::EventsHub::open(
        &crate::config::EventsConfig::default(),
        &store.path().join("events"),
    )
    .expect("the events hub opens");
    state.meta_mcp.set_events(hub);
    post(
        state,
        bearer,
        task_method(
            80560,
            "events/subscribe",
            json!({ "name": "no.such.event", "delivery": { "mode": "webhook", "url": "https://hooks.example/n8" } }),
        ),
    )
    .await
}

/// N8 (K6): an agent-only caller still has no events principal, so its
/// `events/subscribe` is refused at the principal gate (`-32024`). Twin: a
/// gateway key caller with the same params passes that gate and is refused
/// later, for the unknown event (`-32023`), so the agent's refusal is the
/// principal and not the params.
#[tokio::test]
async fn an_agent_only_caller_has_no_events_principal() {
    let mock = MockBackend::answering(Answer::ok());
    let (agents, agents_store, token_a, _) = auth_on_agents(&mock).await;
    let agent = subscribe_unknown(&agents, &token_a, &agents_store).await;
    std::assert_eq!(
        error_code(&agent, "the agent-only subscribe"),
        -32024,
        "{agent}"
    );

    let (keyed, keyed_store) = fixture_state(&two_principal_auth()).await;
    let key = subscribe_unknown(&keyed, "key-a", &keyed_store).await;
    std::assert_eq!(
        error_code(&key, "the key caller's subscribe"),
        -32023,
        "{key}"
    );
}

/// R12's probe route, listed public beside `/mcp`.
const PROBE: &str = "/r12-probe";

/// What gateway auth attached to the request, as a handler inside the auth
/// layers reads it: the client's name and standing, and the agent, if any.
async fn attached(request: axum::extract::Request) -> axum::Json<Value> {
    let client = request
        .extensions()
        .get::<crate::gateway::auth::AuthenticatedClient>();
    let agent = request
        .extensions()
        .get::<crate::gateway::oauth::OAuthAgentIdentity>();
    axum::Json(json!({
        "name": client.map(|c| c.name.clone()),
        "authenticated": client.map(|c| c.authenticated),
        "agent": agent.map(|a| a.client_id.clone()),
    }))
}

/// The probe route wrapped as production wraps its routes: gateway auth and
/// agent auth (`authenticate`), the state, then the generation pin and error
/// counting (`outermost`). Without the pin, gateway auth answers 500.
fn probe_router(state: &Arc<AppState>) -> axum::Router {
    let routes = axum::Router::new().route(PROBE, axum::routing::post(attached));
    let routes = crate::gateway::router::assemble::authenticate(
        routes,
        state.agent_auth.clone(),
        None,
        crate::gateway::router::build_auth_state(state),
    );
    crate::gateway::router::assemble::outermost(
        routes.with_state(Arc::clone(state)),
        Arc::clone(&state.live_config),
    )
}

async fn probe(router: &axum::Router, authorization: Option<&str>) -> (StatusCode, Value) {
    let mut builder = axum::http::Request::builder().method("POST").uri(PROBE);
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    let request = builder.body(axum::body::Body::empty()).expect("a request");
    let response = router.clone().oneshot(request).await.expect("an answer");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// `key-expired`, past its date, and `key-rotated-old`, the previous secret
/// of a key that rotated and then expired inside its grace.
fn expired_keys(auth: &mut AuthConfig) {
    let past = crate::clock::utc_now().expect("the test host clock reads")
        - crate::duration_bound::delta!(seconds, 5);
    let later = crate::clock::utc_now().expect("the test host clock reads")
        + crate::duration_bound::delta!(hours, 1);
    let mut expired = auth.api_keys[0].clone();
    expired.name = "expired".to_string();
    expired.key_sha256 = Some(crate::config::api_key_digest_spec(b"key-expired"));
    expired.expires_at = Some(past);
    let mut rotated = expired.clone();
    rotated.name = "rotated".to_string();
    rotated.key_sha256 = Some(crate::config::api_key_digest_spec(b"key-rotated-new"));
    rotated.previous_key_sha256 = Some(crate::config::api_key_digest_spec(b"key-rotated-old"));
    rotated.previous_expires_at = Some(later);
    auth.api_keys.extend([expired, rotated]);
    auth.public_paths.push(PROBE.to_string());
}

/// R12: with agent authentication on, a public path keeps the public identity
/// for a valid agent token and lets the agent layer refuse everything else,
/// while gateway auth itself refuses an expired configured key and its
/// previous secret, counted as expired. Its first step proves the probe is
/// wired inside the auth layers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_agent_auth_on_keeps_the_public_identity_and_refuses_an_expired_key() {
    let (off, _off_store, _, _) = agents_with(false, |auth, _, _| expired_keys(auth)).await;
    let router = probe_router(&off);
    let (status, body) = probe(&router, Some("Bearer key-a")).await;
    std::assert_eq!(status, StatusCode::OK, "premise: {body}");
    std::assert_eq!(body["name"], "principal-a", "premise: {body}");
    std::assert_eq!(body["authenticated"], true, "premise: {body}");
    let (status, body) = probe(&router, None).await;
    std::assert_eq!(status, StatusCode::OK, "premise: {body}");
    std::assert_eq!(body["name"], "public", "premise: {body}");

    let (on, _on_store, token_a, _) = agents_with(true, |auth, _, _| expired_keys(auth)).await;
    let router = probe_router(&on);
    for (case, presented) in [("no header", None), ("garbage", Some("Bearer not-a-token"))] {
        let (status, body) = probe(&router, presented).await;
        std::assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}: {body}");
    }
    let (status, body) = probe(&router, Some(&format!("Bearer {token_a}"))).await;
    std::assert_eq!(status, StatusCode::OK, "a valid agent token: {body}");
    std::assert_eq!(body["name"], "public", "{body}");
    std::assert_eq!(body["authenticated"], false, "{body}");
    std::assert_eq!(body["agent"], AGENT_A, "{body}");

    for secret in ["key-expired", "key-rotated-old"] {
        let presented = format!("Bearer {secret}");
        let ((status, body), text) =
            crate::security::metrics_scrape::scrape_if_enabled(probe(&router, Some(&presented)));
        std::assert_eq!(status, StatusCode::UNAUTHORIZED, "{secret}: {body}");
        std::assert_eq!(
            body["error"]["message"],
            "Invalid token",
            "{secret}: {body}"
        );
        // Counted where the metrics feature (a default) is built.
        #[cfg(feature = "metrics")]
        {
            let text = text.expect("a scrape with metrics on");
            std::assert_eq!(
                crate::security::metrics_scrape::series(
                    &text,
                    "mcp_auth_failures_total",
                    r#"kind="expired_api_key""#
                ),
                1,
                "{secret}: {text}"
            );
        }
        #[cfg(not(feature = "metrics"))]
        let _ = text;
    }
}

/// One R10 line: a request's headers, and the two answers it must get.
struct OneAnswer {
    case: &'static str,
    authorization: Option<String>,
    cookie: Option<String>,
    /// The middleware serves the request on public `/mcp`.
    served: bool,
    /// `current_caller` over `held_credential` of the same headers is `Some`.
    held: bool,
}

/// The middleware's answer and the stream side's, for `line`, both absolute.
async fn assert_one_answer(state: &Arc<AppState>, line: &OneAnswer) {
    let mut request = http_request(None, &modern(1, "tools/list", json!({}), false));
    let headers = request.headers_mut();
    if let Some(value) = &line.authorization {
        headers.insert("authorization", value.parse().expect("a header value"));
    }
    if let Some(value) = &line.cookie {
        headers.insert("cookie", value.parse().expect("a header value"));
    }
    let held = crate::gateway::auth::live::held_credential(request.headers());
    let auth = crate::gateway::router::build_auth_state(state);
    let resolved = crate::gateway::auth::live::current_caller(&auth, held.as_ref()).await;
    let status = create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .expect("an answer")
        .status();
    let served = status == StatusCode::OK;
    std::assert_eq!(
        (served, resolved.is_some()),
        (line.served, line.held),
        "R10 {}: HTTP {status}, stream {}",
        line.case,
        if resolved.is_some() { "Some" } else { "None" }
    );
    if !line.served {
        std::assert_eq!(status, StatusCode::UNAUTHORIZED, "R10 {}", line.case);
    }
}

fn line(case: &'static str, authorization: Option<&str>, served: bool, held: bool) -> OneAnswer {
    OneAnswer {
        case,
        authorization: authorization.map(str::to_owned),
        cookie: None,
        served,
        held,
    }
}

/// R10: HTTP and streams give one answer for one credential. Every line is
/// absolute; the two named differences are "none" (served anonymously, held
/// as nothing) and a dead dashboard cookie (served and cleared, never held).
#[tokio::test]
async fn r10_http_and_the_stream_side_judge_a_credential_alike() {
    let (state, _store, _, _) = agents_with(false, |_, _, _| {}).await;
    let live = state.dashboard_bootstrap.issue_session();
    // The fixture seeds its keys into the startup key table, so the reload
    // states the whole new list: `principal-b` left out.
    let mut kept = two_principal_auth().api_keys;
    kept.retain(|key| key.name != "principal-b");
    state.live_config.edit(|config| config.auth.api_keys = kept);
    let cookie = |handle: &str| format!("{}={handle}", crate::gateway::auth::SESSION_COOKIE);
    let lines = [
        line("none (named difference)", None, true, false),
        line("valid key", Some("Bearer key-a"), true, true),
        line("removed key", Some("Bearer key-b"), false, false),
        line("garbage bearer", Some("Bearer not-a-token"), false, false),
        line("Basic", Some("Basic dXNlcjpwYXNz"), false, false),
        OneAnswer {
            cookie: Some(cookie(&live)),
            ..line(
                "Basic beside a live cookie",
                Some("Basic dXNlcjpwYXNz"),
                false,
                false,
            )
        },
    ];
    for one in &lines {
        assert_one_answer(&state, one).await;
    }
    // The second named difference needs an ended session, and only a webui
    // build can age one (`DashboardBootstrap::backdate`).
    #[cfg(feature = "webui")]
    {
        let dead = state.dashboard_bootstrap.issue_session();
        state
            .dashboard_bootstrap
            .backdate(&dead, std::time::Duration::from_secs(31 * 60));
        let one = OneAnswer {
            cookie: Some(cookie(&dead)),
            ..line("dead cookie alone (named difference)", None, true, false)
        };
        assert_one_answer(&state, &one).await;
        // Served, and the ended cookie is cleared on that answer.
        let mut request = http_request(None, &modern(2, "tools/list", json!({}), false));
        request
            .headers_mut()
            .insert("cookie", cookie(&dead).parse().expect("a header value"));
        let answer = create_router(Arc::clone(&state))
            .oneshot(request)
            .await
            .expect("an answer");
        let cleared = answer
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value.starts_with(&format!("{}=;", crate::gateway::auth::SESSION_COOKIE))
                    && value.contains("Max-Age=0")
            });
        std::assert!(
            cleared,
            "R10 dead cookie: the answer clears the ended cookie"
        );
    }

    let (state, _store, token_a, token_b) = agents_with(true, |auth, _, hybrid| {
        let mut key = auth.api_keys[0].clone();
        key.name = "hybrid".to_string();
        key.key_sha256 = Some(crate::config::api_key_digest_spec(hybrid.as_bytes()));
        key.expires_at = Some(
            crate::clock::utc_now().expect("the test host clock reads")
                - crate::duration_bound::delta!(seconds, 5),
        );
        auth.api_keys.push(key);
    })
    .await;
    let valid = format!("Bearer {token_a}");
    let hybrid = format!("Bearer {token_b}");
    for one in [
        line(
            "valid agent token, agent auth on",
            Some(valid.as_str()),
            true,
            true,
        ),
        line(
            "garbage, agent auth on",
            Some("Bearer not-a-token"),
            false,
            false,
        ),
        line(
            "expired key that is also a valid agent token, agent auth on",
            Some(hybrid.as_str()),
            false,
            false,
        ),
    ] {
        assert_one_answer(&state, &one).await;
    }
}
