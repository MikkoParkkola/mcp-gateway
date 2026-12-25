// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Trace augmentation and the Code Mode tool surface.

use super::*;

// ── augment_with_trace ────────────────────────────────────────────────

#[test]
fn augment_with_trace_inserts_trace_id_field() {
    // GIVEN: a JSON object result and a trace ID
    let result = json!({"content": [{"type": "text", "text": "hello"}]});
    let trace_id = "gw-abc123";
    // WHEN: augmenting with the trace ID
    let augmented = support::augment_with_trace(result, trace_id);
    // THEN: _trace_id field is present with the correct value
    assert_eq!(augmented["_trace_id"], "gw-abc123");
}

#[test]
fn augment_with_trace_preserves_existing_fields() {
    // GIVEN: a result with content and _predicted_next
    let result = json!({
        "content": [{"type": "text", "text": "ok"}],
        "_predicted_next": [{"tool": "foo", "confidence": 0.8}]
    });
    // WHEN: augmenting with a trace ID
    let augmented = support::augment_with_trace(result, "gw-xyz");
    // THEN: existing fields are preserved
    assert!(augmented.get("content").is_some());
    assert!(augmented.get("_predicted_next").is_some());
    assert_eq!(augmented["_trace_id"], "gw-xyz");
}

#[test]
fn augment_with_trace_does_not_modify_non_object_values() {
    // GIVEN: a non-object JSON value (edge case)
    let result = json!(null);
    // WHEN: augmenting
    let augmented = support::augment_with_trace(result, "gw-abc");
    // THEN: null is returned unchanged (no panic)
    assert!(augmented.is_null());
}

#[test]
fn code_mode_search_result_parser_preserves_ranking_policy_signals() {
    let result = support::json_to_code_mode_search_result(&json!({
        "tool": "srv:search_docs",
        "description": "Search documents",
        "status": "disabled",
        "policy_verdict": "block",
        "permission_fit": 0.0,
        "success_rate": 0.7,
        "organization_preference": 0.4
    }))
    .unwrap();

    assert_eq!(result.server, "srv");
    assert_eq!(result.tool, "search_docs");
    assert!((result.signals.runtime_health - 0.0).abs() < f64::EPSILON);
    assert!((result.signals.policy_fit - 0.0).abs() < f64::EPSILON);
    assert!((result.signals.permission_fit - 0.0).abs() < f64::EPSILON);
    assert!((result.signals.success_rate - 0.7).abs() < f64::EPSILON);
    assert!((result.signals.organization_preference - 0.4).abs() < f64::EPSILON);
}

// ── augment_with_predictions ──────────────────────────────────────────

#[test]
fn augment_with_predictions_no_op_when_empty() {
    // GIVEN: empty predictions
    let result = json!({"content": []});
    let original = result.clone();
    // WHEN: augmenting with empty predictions
    let augmented = support::augment_with_predictions(result, vec![]);
    // THEN: result is unchanged
    assert_eq!(augmented, original);
}

#[test]
fn augment_with_predictions_inserts_predicted_next() {
    // GIVEN: one prediction
    let result = json!({"content": []});
    let predictions = vec![json!({"tool": "foo:bar", "confidence": 0.9})];
    // WHEN: augmenting
    let augmented = support::augment_with_predictions(result, predictions);
    // THEN: _predicted_next field is present
    let preds = augmented["_predicted_next"].as_array().unwrap();
    assert_eq!(preds.len(), 1);
    assert_eq!(preds[0]["tool"], "foo:bar");
}

// ── trace ID generation roundtrip ─────────────────────────────────────

#[tokio::test]
async fn invoke_tool_trace_id_is_accessible_inside_scope() {
    // GIVEN: a fresh trace ID
    let id = trace::generate();
    // WHEN: inside a with_trace_id scope
    let observed = trace::with_trace_id(id.clone(), async { trace::current() }).await;
    // THEN: the same ID is visible inside the scope
    assert_eq!(observed, Some(id));
}

#[tokio::test]
async fn trace_id_not_accessible_outside_scope() {
    assert_eq!(trace::current(), None);
}

// ── Code Mode: handle_tools_list ─────────────────────────────────────────

fn make_meta_mcp_code_mode() -> MetaMcp {
    MetaMcp::new(Arc::new(BackendRegistry::new())).with_code_mode(true)
}

#[test]
fn tools_list_wiring_records_real_cache_scope_inputs() {
    use crate::protocol_revision_telemetry::{ListFilters, global_shadow_count};

    let meta = make_meta_mcp();
    let unfiltered = ListFilters::default();
    let before_public = global_shadow_count(unfiltered);
    meta.handle_tools_list(RequestId::Number(7001));
    assert!(global_shadow_count(unfiltered) > before_public);

    let request_filtered = ListFilters {
        request: true,
        ..ListFilters::default()
    };
    let before_private = global_shadow_count(request_filtered);
    meta.handle_tools_list_with_url_override(
        RequestId::Number(7002),
        None,
        None,
        true,
        crate::gateway::meta_mcp::InvokeScope::allow_all(CallerStanding::Admin),
    );
    assert!(global_shadow_count(request_filtered) > before_private);
}

#[test]
fn static_code_mode_does_not_claim_profile_or_session_filtering() {
    let meta = make_meta_mcp_with_profiles().with_code_mode(true);
    meta.session_profiles
        .set_profile("code-mode-session", "coding");
    let shadow = meta.shadow_tools_list_assembly(Some("code-mode-session"), false);

    assert!(!shadow.profile);
    assert!(!shadow.session);
    assert!(!shadow.request);

    let query_shadow = meta.shadow_tools_list_assembly(Some("code-mode-session"), true);
    assert!(query_shadow.profile);
    assert!(query_shadow.request);
}

#[test]
fn restrictive_default_profile_without_surfaced_tools_does_not_shape_standard_list() {
    use crate::protocol_revision_telemetry::{ListFilters, global_shadow_count};

    let meta = make_meta_mcp_with_profiles();
    let unfiltered = ListFilters::default();
    let before = global_shadow_count(unfiltered);

    meta.handle_tools_list(RequestId::Number(7004));

    assert!(global_shadow_count(unfiltered) > before);

    let surfaced = vec![SurfacedToolConfig {
        server: "brave".to_string(),
        tool: "brave_search".to_string(),
    }];
    let surfaced_meta = make_meta_mcp_with_profiles().with_surfaced_tools(surfaced);
    let profile_filtered = surfaced_meta.shadow_tools_list_assembly(None, false);
    assert!(profile_filtered.profile);
}

#[test]
fn new_matches_featureless_constructor_defaults() {
    let backends = Arc::new(BackendRegistry::new());
    let from_new = MetaMcp::new(Arc::clone(&backends));
    let from_with_features =
        MetaMcp::with_features(backends, None, None, None, Duration::from_secs(60));

    assert!(from_new.cache.is_none());
    assert!(from_with_features.cache.is_none());
    assert_eq!(from_new.default_cache_ttl, Duration::from_secs(60));
    assert_eq!(
        from_new.default_cache_ttl,
        from_with_features.default_cache_ttl
    );
    assert!(from_new.stats.is_none());
    assert!(from_with_features.stats.is_none());
    assert!(from_new.ranker.is_none());
    assert!(from_with_features.ranker.is_none());
    assert!(from_new.capabilities.read().is_none());
    assert!(from_with_features.capabilities.read().is_none());
    assert!(from_new.reload_context.read().is_none());
    assert!(from_with_features.reload_context.read().is_none());
    assert!(!from_new.code_mode_enabled);
    assert!(!from_with_features.code_mode_enabled);
    assert!(from_new.surfaced_state_live().tools.is_empty());
    assert!(from_with_features.surfaced_state_live().tools.is_empty());
    assert!(from_new.surfaced_state_live().map.is_empty());
    assert!(from_with_features.surfaced_state_live().map.is_empty());
    // Projection rollout defaults to Off — dormant until an operator opts in.
    assert_eq!(
        from_new.projection_mode,
        crate::projection::ProjectionMode::Off
    );
    assert_eq!(
        from_with_features.projection_mode,
        crate::projection::ProjectionMode::Off
    );
}

#[test]
fn with_projection_mode_sets_the_rollout_gate() {
    use crate::projection::ProjectionMode;
    let mm = MetaMcp::new(Arc::new(BackendRegistry::new()))
        .with_projection_mode(ProjectionMode::Experimental);
    assert_eq!(mm.projection_mode, ProjectionMode::Experimental);
    let mm_on =
        MetaMcp::new(Arc::new(BackendRegistry::new())).with_projection_mode(ProjectionMode::On);
    assert_eq!(mm_on.projection_mode, ProjectionMode::On);
}

#[test]
fn handle_tools_list_code_mode_disabled_returns_meta_tools() {
    // GIVEN: code mode is disabled
    let meta = make_meta_mcp();
    // WHEN: tools/list is called
    let response = meta.handle_tools_list(RequestId::Number(1));
    // THEN: response has no error
    assert!(response.error.is_none());
    let result = response.result.unwrap();
    let tools = result["tools"].as_array().unwrap();
    // Traditional mode returns 9+ meta-tools (none of which are gateway_search/gateway_execute)
    assert!(
        tools.len() >= 9,
        "Expected at least 9 meta-tools, got {}",
        tools.len()
    );
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"gateway_invoke"));
    assert!(names.contains(&"gateway_search_tools"));
    let gateway_invoke = tools
        .iter()
        .find(|tool| tool["name"] == "gateway_invoke")
        .expect("gateway_invoke should be present");
    assert_eq!(
        gateway_invoke["trustCard"]["schemaVersion"],
        "trust_card.v1"
    );
    assert_eq!(gateway_invoke["trustCard"]["serverId"], "gateway:meta");
    assert_eq!(
        gateway_invoke["trustCard"]["trustCardDigestSha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(
        !names.contains(&"gateway_search"),
        "gateway_search should NOT appear in traditional mode"
    );
    assert!(
        !names.contains(&"gateway_execute"),
        "gateway_execute should NOT appear in traditional mode"
    );
}

#[test]
fn handle_tools_list_code_mode_enabled_returns_exactly_two_tools() {
    // GIVEN: code mode is enabled
    let meta = make_meta_mcp_code_mode();
    // WHEN: tools/list is called
    let response = meta.handle_tools_list(RequestId::Number(1));
    // THEN: exactly two tools are returned
    assert!(response.error.is_none());
    let result = response.result.unwrap();
    let tools = result["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2, "Code mode must return exactly 2 tools");
}

#[test]
fn handle_tools_list_code_mode_enabled_first_tool_is_gateway_search() {
    // GIVEN: code mode enabled
    let meta = make_meta_mcp_code_mode();
    // WHEN: tools/list
    let response = meta.handle_tools_list(RequestId::Number(2));
    let tools = response.result.unwrap()["tools"].clone();
    // THEN: first tool is gateway_search
    assert_eq!(tools[0]["name"], "gateway_search");
}

#[test]
fn handle_tools_list_code_mode_enabled_second_tool_is_gateway_execute() {
    // GIVEN: code mode enabled
    let meta = make_meta_mcp_code_mode();
    // WHEN: tools/list
    let response = meta.handle_tools_list(RequestId::Number(3));
    let tools = response.result.unwrap()["tools"].clone();
    // THEN: second tool is gateway_execute
    assert_eq!(tools[1]["name"], "gateway_execute");
}

#[test]
fn handle_tools_list_code_mode_enabled_does_not_include_traditional_tools() {
    // GIVEN: code mode enabled
    let meta = make_meta_mcp_code_mode();
    // WHEN: tools/list
    let response = meta.handle_tools_list(RequestId::Number(4));
    let tools = response.result.unwrap()["tools"].clone();
    let tools = tools.as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    // THEN: traditional meta-tools are absent
    assert!(
        !names.contains(&"gateway_invoke"),
        "gateway_invoke should not appear in code mode"
    );
    assert!(
        !names.contains(&"gateway_search_tools"),
        "gateway_search_tools should not appear in code mode"
    );
    assert!(
        !names.contains(&"gateway_list_servers"),
        "gateway_list_servers should not appear in code mode"
    );
}

// ── Code Mode: with_code_mode builder ────────────────────────────────────

#[test]
fn with_code_mode_false_is_default() {
    // GIVEN: MetaMcp built without code mode
    let meta = make_meta_mcp();
    // WHEN: tools/list
    let response = meta.handle_tools_list(RequestId::Number(10));
    let tools = response.result.unwrap()["tools"].clone();
    // THEN: not code mode (>2 tools)
    assert!(tools.as_array().unwrap().len() > 2);
}

#[test]
fn with_code_mode_true_toggles_behavior() {
    // GIVEN: MetaMcp built with code mode toggled on
    let meta = make_meta_mcp().with_code_mode(true);
    // WHEN: tools/list
    let response = meta.handle_tools_list(RequestId::Number(11));
    let tools = response.result.unwrap()["tools"].clone();
    // THEN: exactly 2 tools returned
    assert_eq!(tools.as_array().unwrap().len(), 2);
}

// ── Code Mode: code_mode_execute error paths ──────────────────────────────

#[tokio::test]
async fn code_mode_execute_missing_tool_parameter_returns_error() {
    // GIVEN: args without 'tool' or 'chain'
    let meta = make_meta_mcp_code_mode();
    let args = json!({ "arguments": {} });
    // WHEN: code_mode_execute is called
    let result = meta.code_mode_execute(&args, None, &allow_all_ctx()).await;
    // THEN: error about missing 'tool'
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("tool") || msg.contains("Missing"),
        "Expected error about missing tool, got: {msg}"
    );
}

#[tokio::test]
async fn code_mode_execute_bare_tool_name_without_server_returns_error() {
    // GIVEN: tool ref without server prefix
    let meta = make_meta_mcp_code_mode();
    let args = json!({ "tool": "my_tool", "arguments": {} });
    // WHEN: code_mode_execute is called
    let result = meta.code_mode_execute(&args, None, &allow_all_ctx()).await;
    // THEN: error about missing server prefix
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("server") || msg.contains("prefix"),
        "Expected error about server prefix, got: {msg}"
    );
}

/// The description every client reads offers only the reference form the two
/// rows around it show the code accepts: `server:tool`, single call and chain.
#[test]
fn code_mode_execute_description_offers_only_prefixed_names() {
    let tool = crate::gateway::meta_mcp_helpers::build_code_mode_execute_tool();
    let properties = &tool.input_schema["properties"];
    let single = properties["tool"]["description"].as_str().unwrap();
    let chain = properties["chain"]["description"].as_str().unwrap();
    assert!(!single.contains("bare"), "{single}");
    for text in [single, chain] {
        assert!(text.contains("server:tool_name"), "{text}");
    }
}

#[tokio::test]
async fn code_mode_execute_chain_empty_array_returns_error() {
    // GIVEN: empty chain
    let meta = make_meta_mcp_code_mode();
    let args = json!({ "chain": [] });
    // WHEN: code_mode_execute is called
    let result = meta.code_mode_execute(&args, None, &allow_all_ctx()).await;
    // THEN: error about empty chain
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("empty") || msg.contains("Chain"),
        "Expected error about empty chain, got: {msg}"
    );
}

#[tokio::test]
async fn code_mode_execute_chain_step_missing_tool_field_returns_error() {
    // GIVEN: chain step without 'tool' field
    let meta = make_meta_mcp_code_mode();
    let args = json!({
        "chain": [
            {"arguments": {}}
        ]
    });
    // WHEN: code_mode_execute is called
    let result = meta.code_mode_execute(&args, None, &allow_all_ctx()).await;
    // THEN: error about missing tool field in step 0
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("step 0") || msg.contains("missing 'tool'"),
        "Expected error about step 0, got: {msg}"
    );
}

#[tokio::test]
async fn code_mode_execute_chain_step_bare_tool_name_returns_error() {
    // GIVEN: chain step with bare tool name (no server prefix)
    let meta = make_meta_mcp_code_mode();
    let args = json!({
        "chain": [
            {"tool": "my_bare_tool"}
        ]
    });
    // WHEN: code_mode_execute is called
    let result = meta.code_mode_execute(&args, None, &allow_all_ctx()).await;
    // THEN: error about missing server prefix for step 0
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("server prefix") || msg.contains("step 0"),
        "Expected error about step 0 server prefix, got: {msg}"
    );
}

// ── Code Mode: gateway_search and gateway_execute are always callable ─────

#[tokio::test]
async fn gateway_search_is_callable_regardless_of_code_mode_flag() {
    // GIVEN: code mode disabled, but calling gateway_search explicitly
    let meta = make_meta_mcp();
    let args = json!({ "query": "nonexistent_xyz_404" });
    let response = Box::pin(meta.handle_tools_call(
        RequestId::Number(99),
        "gateway_search",
        args,
        None,
        allow_all_ctx(),
    ))
    .await;
    // THEN: no JSON-RPC error (-32601 unknown tool), just zero results
    assert!(
        response.error.is_none(),
        "gateway_search should be callable even without code_mode enabled; got: {:?}",
        response.error
    );
}
