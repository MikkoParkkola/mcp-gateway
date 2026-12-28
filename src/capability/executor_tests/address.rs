// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A tool whose file still holds the example address stops with a message that
//! says what to fill in, before anything else is looked up.

use super::*;
use crate::capability::{CapabilityDefinition, parse_capability};

/// Never set, so a call that gets as far as the key fails with another message.
const UNSET_KEY: &str = "env:ADDRESS_TEST_KEY_THAT_IS_NEVER_SET";

fn shipped(name: &str) -> CapabilityDefinition {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("capabilities/productivity")
        .join(format!("{name}.yaml"));
    let text = std::fs::read_to_string(path).expect("a shipped file");
    let mut capability = parse_capability(&text).expect("parses");
    capability.auth.key = UNSET_KEY.to_string();
    capability
}

/// A tool of `service` whose address is `field: address`.
fn tool(service: &str, field: &str, address: &str) -> CapabilityDefinition {
    parse_capability(&format!(
        "name: address_probe\ndescription: probe\n\
         providers:\n  primary:\n    service: {service}\n    config:\n      {field}: {address}\n\
         auth:\n  required: true\n  type: bearer\n  key: {UNSET_KEY}\n"
    ))
    .expect("parses")
}

async fn refusal(capability: &CapabilityDefinition) -> String {
    CapabilityExecutor::new()
        .execute(capability, serde_json::json!({}))
        .await
        .expect_err("the address is not filled in")
        .to_string()
}

#[tokio::test]
async fn shipped_tools_stop_until_their_address_is_filled_in() {
    for (name, example) in [
        ("jira_search", "https://acme.atlassian.net"),
        ("confluence_search", "https://acme.atlassian.net"),
        ("salesforce_query", "https://acme.my.salesforce.com"),
    ] {
        let text = refusal(&shipped(name)).await;
        let file = format!("({name}.yaml, unless you renamed it)");
        for part in [file.as_str(), "`base_url`", example] {
            assert!(text.contains(part), "{name} names {part}: {text}");
        }
    }
}

#[tokio::test]
async fn every_request_type_stops_at_an_unfilled_address() {
    for service in ["rest", "graphql", "jsonrpc"] {
        let text = refusal(&tool(service, "endpoint", "https://your-domain.test/v1")).await;
        assert!(text.contains("`endpoint`"), "{service}: {text}");
    }
}

/// Without the refusal this fails on the account, which no catalogue holds.
#[tokio::test]
async fn an_account_is_not_resolved_for_an_unfilled_address() {
    let mut capability = tool("rest", "base_url", "https://your-instance.test");
    capability.auth.account = Some("work".to_string());
    let error = CapabilityExecutor::new()
        .prepare_account_context(&capability, CapabilityExecutionContext::default())
        .await
        .err()
        .expect("the address is not filled in");
    assert!(error.to_string().contains("`base_url`"), "{error}");
}

#[tokio::test]
async fn a_real_address_is_allowed_even_when_it_begins_like_the_example() {
    for host in [
        "acme.atlassian.net",
        "your-domain-shop.test",
        "your-company.test",
        "api.your-domain.test",
    ] {
        let capability = tool("rest", "base_url", &format!("https://{host}"));
        CapabilityExecutor::new()
            .prepare_account_context(&capability, CapabilityExecutionContext::default())
            .await
            .unwrap_or_else(|e| panic!("{host}: {e}"));
    }
}
