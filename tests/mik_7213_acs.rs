// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Acceptance-criterion tests for MIK-7213 and MIK-7272 — results, renumbered
//! errors, and the cacheability fields of MCP 2026-07-28.
//!
//! Plan: `docs/requirements/RELEASE-4.0.0-test-plan.md` §"Increment 4".
//!
//! `cacheScope` is the reason this increment is not mechanical. `public` means
//! any intermediary may serve this response across authorization contexts — a
//! statement about every future caller, made by a server that has seen one.

#[path = "common/record_key.rs"]
mod record_key;

use mcp_gateway::protocol::cacheable::{CacheScope, result_type_of};
use mcp_gateway::protocol::era::{
    HEADER_MISMATCH, MISSING_REQUIRED_CLIENT_CAPABILITY, UNSUPPORTED_PROTOCOL_VERSION,
};
use serde_json::json;

// ===========================================================================
// MIK-7272.ERROR.1 / .2 — the renumbered codes.
//
// Pinned as literals, transcribed from the specification's error-code
// allocation policy. Asserting `X == X` against our own constant would pass
// however wrong the constant is.
// ===========================================================================

#[test]
fn ac_error_1_the_renumbered_codes_are_at_their_new_numbers() {
    // -32000..=-32019 stays implementation-defined; -32020..=-32099 is reserved
    // for the specification, which is why these three moved.
    assert_eq!(HEADER_MISMATCH, -32020, "HeaderMismatch, was -32001");
    assert_eq!(
        MISSING_REQUIRED_CLIENT_CAPABILITY, -32021,
        "MissingRequiredClientCapability, was -32003"
    );
    assert_eq!(
        UNSUPPORTED_PROTOCOL_VERSION, -32022,
        "UnsupportedProtocolVersion, was -32004"
    );
}

#[test]
fn ac_error_1_no_renumbered_code_sits_in_the_implementation_defined_range() {
    // The renumbering exists because the old numbers were in the range the
    // specification left to implementations. A code that drifted back would
    // collide with whatever an SDK already put there.
    for code in [
        HEADER_MISMATCH,
        MISSING_REQUIRED_CLIENT_CAPABILITY,
        UNSUPPORTED_PROTOCOL_VERSION,
    ] {
        assert!(
            (-32099..=-32020).contains(&code),
            "{code} must sit in the specification's reserved range, not the \
             implementation-defined one"
        );
    }
}

// ===========================================================================
// MIK-7272.RESULT.2 — as a client, a result from an earlier-protocol server
// omits `resultType`, and the client MUST read it as "complete".
// ===========================================================================

#[test]
fn ac_result_2_a_missing_result_type_reads_as_complete() {
    // Every pre-2026 backend answers this way. Reading the absence as unknown
    // would make every legacy backend's answer unusable.
    assert_eq!(result_type_of(&json!({ "tools": [] })), "complete");
}

#[test]
fn ac_result_2_an_explicit_result_type_is_honoured() {
    assert_eq!(
        result_type_of(&json!({ "resultType": "input_required" })),
        "input_required",
        "an interim result must not be flattened into a completed one"
    );
    assert_eq!(
        result_type_of(&json!({ "resultType": "complete", "tools": [] })),
        "complete"
    );
}

// ===========================================================================
// MIK-7213.CACHE.2 / .3 — the scope of a cached response.
// ===========================================================================

#[test]
fn ac_cache_3_a_filtered_list_is_never_public() {
    // The ticket's stop-the-line, as a rule the code holds: no `public` from a
    // scoped assembly, anywhere. Every assessed method depends on who asked, so
    // every row of the table is private.
    for (method, scope) in mcp_gateway::protocol::cacheable::assessed_methods() {
        assert_eq!(*scope, CacheScope::Private, "{method}");
    }
}

#[test]
fn ac_cache_2_this_gateways_list_is_private() {
    // This gateway's `tools/list` varies by the credential presented — legally,
    // since credentials are per-request input rather than connection state. A
    // response that varies by caller is private by construction. Asked of the
    // table, because the table is what the emitting code asks.
    assert_eq!(
        mcp_gateway::protocol::cacheable::scope_for_method("tools/list"),
        CacheScope::Private
    );
}

#[test]
fn ac_cache_3_public_requires_proof_not_a_default() {
    // The burden runs the other way round: `public` says any intermediary may
    // serve this to a caller the server has never seen. The variant's payload is
    // uninhabited, so the gateway cannot build one. Coercing the constructor to
    // this exact signature compiles only while the payload is `Infallible`: a
    // proof type replacing it is a design change that has to edit this line.
    let public: fn(std::convert::Infallible) -> CacheScope = CacheScope::Public;
    let _ = public;
    assert_eq!(CacheScope::Private.as_str(), "private");
    assert_eq!(
        mcp_gateway::protocol::cacheable::scope_for_method("not/assessed"),
        CacheScope::Private
    );
}

// ===========================================================================
// Through the transport. The rows above prove the rules; these prove the
// gateway applies them to what it actually sends.
// ===========================================================================

mod http {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use mcp_gateway::backend::BackendRegistry;
    use mcp_gateway::config::Config;
    use mcp_gateway::gateway::auth::ResolvedAuthConfig;
    use mcp_gateway::gateway::oauth::{AgentAuthState, AgentRegistry, GatewayKeyPair};
    use mcp_gateway::gateway::proxy::ProxyManager;
    use mcp_gateway::gateway::streaming::NotificationMultiplexer;
    use mcp_gateway::gateway::subscription_registry::SubscriptionRegistry;
    use mcp_gateway::gateway::test_helpers::{
        AppState, MetaMcp, StoreLimits, auth_state, create_router, open_runtime,
    };
    use mcp_gateway::mtls::{MtlsConfig, MtlsPolicy};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    /// The gateway state, plus the directory its task store leases.
    ///
    /// The `TempDir` is returned rather than dropped here: the store holds its
    /// directory for as long as the service lives, and the caller keeps it bound
    /// until the response has been read.
    async fn state() -> (Arc<AppState>, tempfile::TempDir) {
        let mut config = Config::default();
        config.server.modern_protocol = true;
        let backends = Arc::new(BackendRegistry::new());
        let multiplexer = Arc::new(NotificationMultiplexer::new(
            Arc::clone(&backends),
            config.streaming.clone(),
        ));
        let proxy_manager = Arc::new(ProxyManager::new(Arc::clone(&multiplexer)));
        let agent_registry = Arc::new(AgentRegistry::new());

        // One registry, shared with the executor that publishes through it.
        let subscriptions = Arc::new(SubscriptionRegistry::new(
            64,
            auth_state(&config.auth, crate::record_key::RECORD_KEY),
        ));
        let store_dir = tempfile::tempdir().expect("a private task-store directory");
        let (tasks, task_executor) = open_runtime(
            &store_dir.path().join("tasks"),
            config.tasks.max_workers,
            StoreLimits::default(),
            Arc::clone(&subscriptions),
        )
        .await
        .expect("the fixture task store opens");

        let state = Arc::new(AppState {
            process: std::sync::Arc::default(),
            continuation: Arc::new(mcp_gateway::protocol::continuation::ContinuationState::new()),
            session_lifecycle: None,
            env: None,
            meta_mcp: Arc::new(MetaMcp::new(Arc::clone(&backends))),
            backends,
            meta_mcp_enabled: true,
            multiplexer,
            proxy_manager,
            streaming_config: config.streaming.clone(),
            key_server: None,
            mtls_policy: Arc::new(MtlsPolicy::from_config(&MtlsConfig::default())),
            trust_configured_backends: false,
            inflight: Arc::new(tokio::sync::Semaphore::new(100)),
            agent_auth: AgentAuthState::new(false, agent_registry),
            gateway_key_pair: Arc::new(GatewayKeyPair::generate().expect("RSA key gen")),
            capability_dirs: Vec::new(),
            config_path: None,
            #[cfg(feature = "firewall")]
            firewall: None,
            agent_identity_config: mcp_gateway::config::AgentIdentityConfig::default(),
            control_plane_store: None,
            control_plane_base: None,
            live_config: Arc::new(mcp_gateway::gateway::test_helpers::live_config(
                mcp_gateway::gateway::test_helpers::flags_off(config.clone()),
                Arc::new(ResolvedAuthConfig::from_config(
                    &config.auth,
                    crate::record_key::RECORD_KEY,
                )),
            )),
            export_status: None,
            transparency_log: None,
            governance_log: None,
            dashboard_bootstrap: Arc::new(mcp_gateway::gateway::auth::DashboardBootstrap::new()),
            tasks,
            task_executor,
            subscriptions,
        });
        (state, store_dir)
    }

    /// Drive one request against a gateway the caller already built.
    ///
    /// Separate from `post` because `post` builds a fresh gateway per call,
    /// which is what the cross-caller row below wants and the opposite of what
    /// a same-gateway repeat needs.
    async fn post_to(
        app: Arc<AppState>,
        body: Value,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("content-type", "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let response = create_router(app)
            .oneshot(
                builder
                    .body(Body::from(serde_json::to_vec(&body).expect("body")))
                    .expect("request"),
            )
            .await
            .expect("router must answer");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body must read");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn post(body: Value, headers: &[(&str, &str)]) -> (StatusCode, Value) {
        // `_store_dir` stays bound until this helper returns, which is after the
        // response body has been read: the store's directory outlives the request.
        let (app, _store_dir) = state().await;
        post_to(app, body, headers).await
    }

    /// The `tools/list` names, in the order the wire carried them.
    fn tool_names(body: &Value) -> Vec<String> {
        body["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("tools array: {body}"))
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect()
    }

    fn modern(method: &str, id: i64) -> Value {
        json!({
            "jsonrpc": "2.0", "id": id, "method": method,
            "params": { "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        })
    }

    fn modern_headers(method: &str) -> Vec<(&'static str, String)> {
        vec![
            ("mcp-protocol-version", "2026-07-28".to_string()),
            ("mcp-method", method.to_string()),
        ]
    }

    async fn post_modern(method: &str, id: i64) -> (StatusCode, Value) {
        let owned = modern_headers(method);
        let borrowed: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        post(modern(method, id), &borrowed).await
    }

    #[tokio::test]
    async fn ac_result_1_every_modern_result_carries_result_type() {
        let (status, body) = post_modern("tools/list", 1).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"]["resultType"], "complete", "{body}");
    }

    #[tokio::test]
    async fn ac_result_1_a_legacy_result_carries_none() {
        // The mirror. Adding the field in the shared builder would change the
        // 2025 wire format for every existing client.
        let (_, body) = post(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &[],
        )
        .await;
        assert!(
            body["result"].get("resultType").is_none(),
            "a 2025 result gains no fields: {body}"
        );
    }

    #[tokio::test]
    async fn ac_cache_1_a_cacheable_result_carries_ttl_and_scope() {
        let (_, body) = post_modern("tools/list", 3).await;
        assert!(
            body["result"]["ttlMs"].as_u64().is_some_and(|t| t > 0),
            "ttlMs is a freshness hint the client uses to stop re-listing: {body}"
        );
        assert_eq!(body["result"]["cacheScope"], "private", "{body}");
    }

    #[tokio::test]
    async fn discovery_carries_private_cache_hints_at_the_list_ttl() {
        // A strict 2026-07-28 client rejects a discovery result without both
        // fields, so the HTTP answer is read here, not only the shaper's rows.
        let (status, body) = post_modern("server/discover", 7).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["result"]["ttlMs"],
            mcp_gateway::protocol::cacheable::LIST_TTL_MS,
            "discovery states the table's list TTL: {body}"
        );
        assert_eq!(body["result"]["cacheScope"], "private", "{body}");
    }

    /// `resources/read` for a gateway-owned guide: the one URI the fixture can
    /// answer successfully, because the gateway serves it without a backend.
    async fn post_guide_read(id: i64) -> (StatusCode, Value) {
        let uri = "gateway://guides/quickstart";
        let mut body = modern("resources/read", id);
        body["params"]["uri"] = json!(uri);
        let mut owned = modern_headers("resources/read");
        owned.push(("mcp-name", uri.to_string()));
        let borrowed: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        post(body, &borrowed).await
    }

    #[tokio::test]
    async fn ac_cache_3_no_response_from_this_gateway_claims_public() {
        // The stop-the-line, asserted across every cacheable method, each a
        // SUCCESSFUL response carrying exactly "private". `!= "public"` passed
        // on errors and on a missing key, which is why it was replaced.
        let mut answers = Vec::new();
        for (i, method) in [
            "tools/list",
            "prompts/list",
            "resources/list",
            "resources/templates/list",
        ]
        .iter()
        .enumerate()
        {
            let id = 100 + i64::try_from(i).expect("a four-element index fits");
            answers.push((*method, post_modern(method, id).await));
        }
        answers.push(("resources/read", post_guide_read(104).await));
        for (method, (status, body)) in answers {
            assert_eq!(status, StatusCode::OK, "{method}: {body}");
            assert!(body.get("error").is_none(), "{method} must succeed: {body}");
            assert_eq!(
                body["result"]["cacheScope"], "private",
                "{method} must claim exactly private: {body}"
            );
        }
    }

    #[tokio::test]
    async fn ac_cache_1_both_fields_are_present_on_every_cacheable_method() {
        // CACHE.1a and CACHE.1b say "all five". The single-method case above
        // and the `!= "public"` loop below both pass while four of the five
        // omit the fields entirely -- a missing key is not "public" either.
        // This is the assertion that makes the "all five" clause falsifiable.
        //
        // Four here, not five: `resources/read` cannot produce a successful
        // result over this fixture (no backend serves any URI, so it answers
        // -32602 and an error carries no result to decorate). The fifth is
        // covered where the decision is actually made, by
        // `every_cacheable_method_gets_both_fields` in
        // `src/gateway/router/handlers.rs`, which is total over
        // `CACHEABLE_METHODS` and so cannot drift as the list grows.
        for (i, method) in [
            "tools/list",
            "prompts/list",
            "resources/list",
            "resources/templates/list",
        ]
        .iter()
        .enumerate()
        {
            let id = 200 + i64::try_from(i).expect("a four-element index fits");
            let (_, body) = post_modern(method, id).await;
            assert!(
                body["result"]["ttlMs"].as_u64().is_some_and(|t| t > 0),
                "{method} must carry a positive ttlMs: {body}"
            );
            assert!(
                body["result"]["cacheScope"].as_str().is_some(),
                "{method} must carry a cacheScope: {body}"
            );
        }
    }

    #[tokio::test]
    async fn ac_cache_1_a_non_cacheable_result_carries_no_cache_fields() {
        // The fields belong to five results and discovery. Putting them on
        // everything would tell a client it may cache a tool call. (`ping`, the
        // obvious probe, was removed in this revision and answers -32601.)
        let name = "gateway_list_servers";
        let mut request = modern("tools/call", 4);
        request["params"]["name"] = json!(name);
        request["params"]["arguments"] = json!({});
        let mut owned = modern_headers("tools/call");
        owned.push(("mcp-name", name.to_string()));
        let borrowed: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (_, body) = post(request, &borrowed).await;
        assert!(body["result"].is_object(), "tools/call must answer: {body}");
        // A tool error is a result object too; only a successful call probes
        // what the shaper does to an ordinary answer.
        assert_ne!(
            body["result"]["isError"], true,
            "the call must succeed: {body}"
        );
        assert!(
            body["result"]["content"].is_array(),
            "a successful call carries content: {body}"
        );
        for key in ["ttlMs", "cacheScope"] {
            assert!(
                body["result"].get(key).is_none(),
                "a tool call must not carry the cache hint {key}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn ac_order_1_the_tool_order_is_stable_across_callers() {
        // A `HashMap` iteration order passes a same-caller repeat and fails
        // this: two independent gateways assembling the same set must agree, or
        // no client can cache the list and no prompt cache can hit.
        let (_, first) = post_modern("tools/list", 5).await;
        let (_, second) = post_modern("tools/list", 6).await;

        assert!(!tool_names(&first).is_empty(), "{first}");
        assert_eq!(
            tool_names(&first),
            tool_names(&second),
            "the order must not depend on who asked or when"
        );
    }

    #[tokio::test]
    async fn ac_order_1_one_unchanged_gateway_repeats_the_same_tool_sequence() {
        // MIK-7272.ORDER.1 word for word: `tools/list` twice, same gateway, no
        // change to the tool set in between. The row above answers a different
        // question, and the difference is narrower than it looks. A stateless
        // per-request permutation reddens both rows, so that is not the gap.
        // What only this row can see is ordering that depends on state the
        // gateway accumulated from an earlier request -- a usage-adaptive
        // surface, an LRU reorder, anything that mutates the list as it is
        // served. `post` builds a fresh `AppState` per call (`:243`), so every
        // request the row above makes arrives at a gateway that has served
        // none.
        //
        // Sequence equality is the whole assertion. Sorting either side, or
        // comparing `HashSet`s, passes under exactly the regression this
        // guards: the same names in a different order.
        //
        // Scope: this fixture surfaces eleven meta-tools, fewer than
        // `build_meta_tools` pushes -- `gateway_kill_server`,
        // `gateway_revive_server` and `gateway_reload_capabilities` are
        // filtered out before the wire. The order pinned here is the order of
        // what is served, not of everything that is built.
        //
        // `_store_dir` stays bound for the whole body -- the task store holds
        // that directory for as long as the service lives, and here the service
        // outlives two requests rather than one.
        let (app, _store_dir) = state().await;
        let owned = modern_headers("tools/list");
        let headers: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let (_, first) = post_to(Arc::clone(&app), modern("tools/list", 7), &headers).await;
        let (_, second) = post_to(Arc::clone(&app), modern("tools/list", 8), &headers).await;

        let first_names = tool_names(&first);
        // Two, not one: a single-element list is sequence-equal and set-equal
        // at once, so a shrinking surface would quietly make this vacuous.
        assert!(
            first_names.len() >= 2,
            "a one-tool surface cannot witness an order at all: {first}"
        );
        assert_eq!(
            first_names,
            tool_names(&second),
            "the second listing reordered a tool set that did not change"
        );
    }
}

// ===========================================================================
// MIK-7213.CACHE.3 — the decision table itself.
//
// The rows above prove the scope is private; the criterion asks for the artifact that
// answers it per method, and for that artifact to be what the emitting code
// consults — not a document beside code that decides on its own.
// ===========================================================================

#[test]
fn ac_cache_3_every_cacheable_method_has_an_assessed_row() {
    // Five methods carry `cacheScope` on the wire. A table missing one of them
    // is a method whose scope was defaulted rather than decided — and asking
    // `scope_for_method` cannot tell the two apart, since the fallback returns
    // what every row returns. So ask the table for its membership, not the
    // lookup for its answer.
    let assessed = mcp_gateway::protocol::cacheable::assessed_methods();
    for method in [
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/templates/list",
        "resources/read",
    ] {
        assert!(
            assessed.iter().any(|(name, _)| *name == method),
            "{method} is emitted with a `cacheScope` but has no assessed row, \
             so its scope is a default wearing a decision's clothes"
        );
        assert_eq!(
            mcp_gateway::protocol::cacheable::scope_for_method(method),
            CacheScope::Private,
            "{method} is served from a caller-scoped assembly"
        );
    }
}

// ===========================================================================
// MIK-7213.CACHE.4 — one row per response-varying input.
// Test plan row 4.b (auth binding) is the only CACHE.4 row covered here. Every
// other row of the plan's CACHE.4 section is uncovered by this file and is not
// claimed otherwise.
// The plan is the authority for that list and names each row's criterion in its
// own first column: the cluster f response cache keying test plan.
// Do not re-enumerate the rows here. A hand-copied list drifted twice, and both
// times it silently dropped 4.g, the policy-epoch revocation race.
// ===========================================================================

#[test]
fn ac_cache_4_two_principals_do_not_share_an_entry() {
    use mcp_gateway::cache::{KeyContext, ResponseCache};
    let arguments = serde_json::json!({ "query": "quarterly numbers" });
    let key = |principal| {
        ResponseCache::response_key(
            "memory",
            "search",
            &arguments,
            "",
            principal,
            KeyContext::default(),
        )
    };

    // Every other input is equal by construction, so a difference can only come
    // from the principal. Identity propagation is off in this case — the
    // shipped default — which is exactly when the two used to collide.
    assert_ne!(
        key(Some("oidc:11:https://idp:1:alice")),
        key(Some("oidc:11:https://idp:1:bob")),
        "two authorization identities sharing one key means one caller is \
         served the other's body"
    );

    // Determinism control: without it the assertion above passes for a key
    // that is merely different every time, which would be a broken cache
    // rather than an isolated one.
    assert_eq!(
        key(Some("oidc:11:https://idp:1:alice")),
        key(Some("oidc:11:https://idp:1:alice"))
    );

    // Two callers the gateway could not identify are one caller as far as the
    // cache can tell. Splitting them would be a key that cannot ever hit.
    assert_eq!(key(None), key(None));
}

#[test]
fn ac_cache_3_an_unlisted_method_is_private() {
    // Fail closed. A method nobody has assessed is exactly the case where
    // `public` would be a claim about callers the gateway has never seen.
    assert_eq!(
        mcp_gateway::protocol::cacheable::scope_for_method("tools/call"),
        CacheScope::Private
    );
    assert_eq!(
        mcp_gateway::protocol::cacheable::scope_for_method(""),
        CacheScope::Private
    );
}

// ===========================================================================
// The second clause: the table is referenced from the emitting code. Source
// lints, and named as such — prose of the same shape keeps them green, so
// these bound the drift rather than proving the reference is meaningful.
// ===========================================================================

fn source(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn ac_cache_3_the_deciding_function_names_the_table() {
    let text = source("src/protocol/cacheable.rs");
    let signature = "pub fn scope_for_method(";
    let body = text
        .split(signature)
        .nth(1)
        .expect("the deciding function exists");
    // The body up to the next item, so a neighbour's mention cannot satisfy it.
    let body = body.split("\n}\n").next().unwrap_or_default();
    assert!(
        body.contains("assessed_methods()"),
        "`{signature}` must read the table, or the table is a document beside \
         the code"
    );
}

#[test]
fn ac_cache_3_the_wire_field_is_filled_from_the_table() {
    // The pair has one writer, which the shaper calls with each method's own
    // name: the scope is the table's answer for that method at both sites.
    let writer = source("src/protocol/cacheable.rs");
    let body = writer
        .split("pub(crate) fn write_cache_hints(")
        .nth(1)
        .expect("the shared writer exists");
    let body = body.split("\n}\n").next().unwrap_or_default();
    let shaper = source("src/gateway/router/handlers/modern_response.rs");
    assert!(
        body.contains("scope_for_method(method)")
            && shaper.contains("write_cache_hints(object, method, ttl)"),
        "the `cacheScope` a client receives must come from the table, not from \
         one method's answer applied to five"
    );
}

#[test]
fn ac_cache_4a_two_routing_profiles_do_not_share_an_entry() {
    use mcp_gateway::cache::{KeyContext, ResponseCache};
    let arguments = serde_json::json!({ "query": "quarterly numbers" });
    let key = |routing_profile| {
        ResponseCache::response_key(
            "memory",
            "search",
            &arguments,
            "",
            None,
            KeyContext {
                routing_profile,
                ..KeyContext::default()
            },
        )
    };

    // The routing profile selects which backends answer and which tools are
    // visible, so two profiles are two different questions. Every other input
    // is equal by construction here, so a shared key can only come from the
    // profile going unkeyed.
    assert_ne!(
        key("readonly"),
        key("admin"),
        "a response that varies with the routing profile is served from one \
         entry, so a restricted caller is handed the permissive answer"
    );

    // Determinism control: without it the assertion above passes for a key
    // that is merely different every time.
    assert_eq!(key("readonly"), key("readonly"));
}

#[test]
fn ac_cache_4e_seam_guard_only_this_does_not_close_the_criterion() {
    // SEAM GUARD ONLY — this does not close CACHE.4e / 4.e on its own. The
    // assertion below proves `KeyContext::digest` reads the field, not that
    // anything on the invoke path supplies a negotiated revision. Production
    // now does supply it (`meta_mcp/invoke.rs:1547-1549`, read at `:1565`,
    // written at `:1934`), and the behavioural proof of that is
    // `ac_cache_4e_two_protocol_revisions_do_not_share_one_cache_entry` in
    // `src/gateway/meta_mcp/tests.rs`. An unlabelled guard becomes false
    // evidence for the criterion within a week, which is why the name says so.
    use mcp_gateway::cache::{KeyContext, ResponseCache};
    let arguments = serde_json::json!({ "query": "quarterly numbers" });
    let key = |protocol_revision| {
        ResponseCache::response_key(
            "memory",
            "search",
            &arguments,
            "",
            None,
            KeyContext {
                protocol_revision,
                ..KeyContext::default()
            },
        )
    };

    assert_ne!(
        key(Some("2025-03-26")),
        key(Some("2025-06-18")),
        "two protocol revisions sharing one key means a body shaped for one \
         era is served to the other — but this is the seam, not production"
    );

    // Same determinism control as 4.d: without it the difference above
    // passes for a key that is merely different every call.
    assert_eq!(key(Some("2025-03-26")), key(Some("2025-03-26")));
}
