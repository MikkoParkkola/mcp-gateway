// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A Google consent client id is never a gateway audience: the load refusal,
//! each audience source on its own, and the controls that must keep loading.

use serde_json::json;

use super::descriptor_config_tests::{google_descriptor, parsed_with};
use super::{Config, EnvOverlay};

const CONSENT: &str = "1000.apps.googleusercontent.com";
const GATEWAY: &str = "gateway-client";
const SCOPE: &str = "https://www.googleapis.com/auth/gmail.readonly";

/// A config declaring one descriptor `gmail` with `client_id` (accounts
/// enabled or not), followed by `rest` (more top-level YAML).
fn config(client_id: &str, enabled: bool, rest: &str) -> Config {
    let root = tempfile::TempDir::new().unwrap();
    let descriptors = json!({ "gmail": google_descriptor(client_id, SCOPE) });
    parsed_with(root.path(), enabled, &descriptors, rest)
}

fn key_server(audience: &str) -> String {
    format!(
        "key_server:\n  enabled: true\n  oidc:\n    - issuer: \"https://idp.example\"\n      \
         audiences: [\"{audience}\"]\n      auto_discover: false\n      \
         jwks_uri: \"https://idp.example/jwks\"\n"
    )
}

fn cloudflare(audience: &str) -> String {
    format!(
        "security:\n  caller_identity:\n    mode: cloudflare_access\n    cloudflare_access:\n      \
         team_domain: team.example.com\n      audiences: [\"{audience}\"]\n"
    )
}

fn agent(audience: &str) -> String {
    format!(
        "agent_auth:\n  enabled: true\n  agents:\n    - client_id: agent-1\n      name: Agent\n      \
         hs256_secret: \"0123456789abcdef0123456789abcdef\"\n      audience: \"{audience}\"\n"
    )
}

fn refusal(config: &Config) -> String {
    match config.validate_client_separation() {
        Err(crate::Error::ConfigValidation(text)) => text,
        other => panic!("expected a ConfigValidation refusal, got {other:?}"),
    }
}

#[test]
fn a_consent_client_listed_as_a_key_server_audience_refuses_load() {
    let config = config(CONSENT, true, &key_server(CONSENT));
    let text = refusal(&config);
    assert!(
        text.contains("accounts.descriptors.gmail.client_id"),
        "{text}"
    );
    assert!(text.contains("key_server.oidc[0].audiences"), "{text}");
    // The wiring: the full load validation reaches the same refusal.
    let loaded = format!("{:?}", config.validate_with_env(&EnvOverlay::none()));
    assert!(loaded.contains("key_server.oidc[0].audiences"), "{loaded}");
}

#[test]
fn a_consent_client_listed_as_a_cloudflare_audience_refuses_load() {
    let text = refusal(&config(CONSENT, true, &cloudflare(CONSENT)));
    assert!(
        text.contains("accounts.descriptors.gmail.client_id"),
        "{text}"
    );
    assert!(
        text.contains("security.caller_identity.cloudflare_access.audiences"),
        "{text}"
    );
}

#[test]
fn a_disabled_accounts_block_still_refuses_the_overlap() {
    refusal(&config(CONSENT, false, &key_server(CONSENT)));
}

#[test]
fn an_agent_audience_equal_to_a_consent_client_refuses_load() {
    let text = refusal(&config(CONSENT, true, &agent(CONSENT)));
    assert!(text.contains("agent_auth.agents[0].audience"), "{text}");
}

#[test]
fn disjoint_client_ids_load() {
    let rest = format!(
        "{}{}{}",
        key_server(GATEWAY),
        cloudflare(GATEWAY),
        agent(GATEWAY)
    );
    config(CONSENT, true, &rest)
        .validate_client_separation()
        .expect("disjoint ids load");
}

#[test]
fn a_padded_audience_equal_to_a_padded_consent_id_refuses_load() {
    refusal(&config(" abc ", true, &key_server(" abc ")));
    // Verbatim: the trimmed text is a different id and does not clash.
    config(" abc ", true, &key_server("abc"))
        .validate_client_separation()
        .expect("`abc` is not ` abc `");
}

#[test]
fn an_all_whitespace_consent_id_and_a_blank_audience_clash_with_nothing() {
    config("   ", true, &key_server("   "))
        .validate_client_separation()
        .expect("a blank id names no client");
}
