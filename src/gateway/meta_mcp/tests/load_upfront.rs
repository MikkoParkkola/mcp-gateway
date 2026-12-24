// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The meta-tools every first backend call goes through are marked to load
//! up front (`_meta["anthropic/alwaysLoad"]`), so a client that defers MCP
//! tools has them in its first request; no other tool carries the mark.

use super::*;

const KEY: &str = "anthropic/alwaysLoad";

/// The names in a served list that carry the mark, and those that don't.
fn marked_and_not(response: &crate::protocol::JsonRpcResponse) -> (Vec<String>, Vec<String>) {
    let result = response.result.as_ref().expect("a tools/list result");
    let tools = result["tools"].as_array().expect("a tools array");
    let mut marked = Vec::new();
    let mut plain = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default().to_owned();
        match tool.pointer(&format!("/_meta/{}", KEY.replace('/', "~1"))) {
            Some(serde_json::Value::Bool(true)) => marked.push(name),
            None => plain.push(name),
            Some(other) => panic!("{name} carries the key as {other}"),
        }
    }
    (marked, plain)
}

/// u1: the full list marks search and invoke and nothing else. Mutants: no
/// mark; every meta-tool marked.
#[test]
fn u1_the_full_list_marks_search_and_invoke_only() {
    let meta = make_meta_mcp();
    let (marked, plain) = marked_and_not(&meta.handle_tools_list(RequestId::Number(1)));
    assert_eq!(
        marked,
        ["gateway_search_tools", "gateway_invoke"],
        "{plain:?}"
    );
    assert!(plain.len() >= 7, "premise: the other meta-tools: {plain:?}");
}

/// u2: static Code Mode marks both of its tools. Mutant: Code Mode's names
/// missing from the list.
#[test]
fn u2_static_code_mode_marks_search_and_execute() {
    let meta = MetaMcp::new(Arc::new(BackendRegistry::new())).with_code_mode(true);
    let (marked, plain) = marked_and_not(&meta.handle_tools_list(RequestId::Number(2)));
    assert_eq!(marked, ["gateway_search", "gateway_execute"]);
    assert!(plain.is_empty(), "{plain:?}");
}

/// u4: a surfaced backend tool in the served list keeps its entry as the
/// backend gave it, unmarked, while the two meta-tools are marked. Mutant:
/// the mark applied after surfaced tools are appended.
#[test]
fn u4_a_surfaced_backend_tool_stays_unmarked() {
    let definition = crate::capability::parse_capability(
        "name: pinned_lookup\ndescription: a surfaced lookup\nproviders:\n  primary:\n    \
         service: rest\n    config:\n      base_url: https://example.invalid\n      path: /x\n",
    )
    .expect("the fixture capability parses");
    let backend = Arc::new(crate::capability::CapabilityBackend::new(
        "pins",
        Arc::new(crate::capability::CapabilityExecutor::new()),
    ));
    backend
        .register_capability(definition)
        .expect("the fixture capability registers");
    let meta = MetaMcp::new(Arc::new(BackendRegistry::new()));
    meta.set_capabilities(backend);
    let meta = meta.with_surfaced_tools(vec![crate::config::SurfacedToolConfig {
        server: "pins".to_owned(),
        tool: "pinned_lookup".to_owned(),
    }]);
    let (marked, plain) = marked_and_not(&meta.handle_tools_list(RequestId::Number(4)));
    assert!(
        plain.iter().any(|name| name == "pinned_lookup"),
        "premise: the surfaced tool is listed: {plain:?}"
    );
    assert_eq!(
        marked,
        ["gateway_search_tools", "gateway_invoke"],
        "{plain:?}"
    );
}

/// u3: Code Mode turned on by the URL takes its own route and is marked the
/// same. Mutant: the mark on the served route only.
#[test]
fn u3_url_code_mode_marks_search_and_execute() {
    let meta = make_meta_mcp();
    let response = meta.handle_tools_list_with_url_override(
        RequestId::Number(3),
        None,
        None,
        true,
        crate::gateway::meta_mcp::InvokeScope::allow_all(CallerStanding::Admin),
    );
    let (marked, plain) = marked_and_not(&response);
    assert_eq!(marked, ["gateway_search", "gateway_execute"]);
    assert!(plain.is_empty(), "{plain:?}");
}
