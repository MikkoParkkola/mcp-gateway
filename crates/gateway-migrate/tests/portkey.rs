// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Saved answers of Portkey's Admin API, case by case.

mod common;
use common::move_it;
use gateway_migrate::model::Product::Portkey;

const INTEGRATION: &str = r#"{"id": "i-1", "slug": "linear", "name": "Linear", "url": "https://mcp.linear.app/mcp", "auth_type": "headers", "transport": "http", "status": "active",
  "configurations": {"custom_headers": {"Authorization": "Bearer lin-very-secret-000001"}}}"#;
const SERVER: &str = r#"{"id": "s-1", "slug": "linear-core", "name": "Linear core", "status": "active", "mcp_integration_id": "i-1", "workspace_id": "core"}"#;
const ORG: &str = r#"{"data": [{"name": "list", "type": "tool", "enabled": true}, {"name": "wipe", "type": "tool", "enabled": false}, {"name": "make", "type": "tool", "enabled": true}]}"#;
const OWN: &str = r#"{"data": [{"name": "list", "type": "tool", "enabled": true}, {"name": "wipe", "type": "tool", "enabled": true}, {"name": "make", "type": "tool", "enabled": false}]}"#;
const PEOPLE: &str = r#"{"default_user_access": "deny", "data": [{"user_id": "u1", "first_name": "Ann", "last_name": "A", "enabled": true}, {"user_id": "u2", "first_name": "Ben", "last_name": "B", "enabled": false}]}"#;

#[test]
fn a_tool_must_be_on_at_both_levels() {
    let m = move_it(
        Portkey,
        &[
            ("mcp-integrations/linear.json", INTEGRATION),
            ("mcp-integrations/linear/capabilities.json", ORG),
            ("mcp-servers/linear-core.json", SERVER),
            ("mcp-servers/linear-core/capabilities.json", OWN),
            ("mcp-servers/linear-core/user-access.json", PEOPLE),
        ],
        &[(
            "MCP_KEY_ANN_A",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )],
    );
    m.check(
        "Ann-A",
        &[
            ("linear-core", "list", true),
            ("linear-core", "wipe", false),
            ("linear-core", "make", false),
            ("linear-core", "later", false),
        ],
    );
    let keys = m.plan.after["auth"]["api_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{keys:#?}");
    assert!(!m.everything().contains("lin-very-secret-000001"));
}

#[test]
fn without_the_lists_nothing_is_open() {
    let m = move_it(
        Portkey,
        &[("integration.json", INTEGRATION), ("server.json", SERVER)],
        &[],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    for key in m.plan.after["auth"]["api_keys"]
        .as_array()
        .into_iter()
        .flatten()
    {
        assert!(!m.may(key, "linear-core", "list"));
    }
    assert!(m.noted("capabilities"));
}
