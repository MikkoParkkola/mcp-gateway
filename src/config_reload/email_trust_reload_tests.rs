// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A reload is judged by the same email-trust check as startup: a role rule
//! that matches on email for a provider that does not opt in is refused, and
//! the running config stays.

use std::sync::Arc;

use super::*;
use crate::config::{Config, LiveEnv};
use crate::gateway::test_helpers::write_owner_only;

/// A gateway config whose one provider opts in or not, with a group role
/// rule and, when `email` is set, an email role rule ahead of it.
fn yaml(email_trusted: bool, email: Option<&str>) -> String {
    let email_rule = email.map_or(String::new(), |e| {
        format!(
            "      - issuer: \"https://idp.corp.example\"\n        email: \"{e}\"\n        role: auditor\n"
        )
    });
    // The key is written only when set, as an operator would leave it out.
    let opt_in = if email_trusted {
        "\n      email_trusted: true"
    } else {
        ""
    };
    format!(
        "key_server:\n  enabled: true\n  oidc:\n    - issuer: \"https://idp.corp.example\"\n      \
         audiences: [\"gateway\"]{opt_in}\n  policies:\n    - match: \
         {{ issuer: \"https://idp.corp.example\", group: \"engineers\" }}\n      scopes: {{ backends: \
         [\"*\"] }}\ncontrol_plane:\n  role_mapping:\n    rules:\n{email_rule}      - issuer: \
         \"https://idp.corp.example\"\n        group: \"engineers\"\n        role: auditor\n"
    )
}

#[test]
fn a_reload_refuses_an_email_rule_its_provider_does_not_trust() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("gateway.yaml");
    write_owner_only(&config, &yaml(false, None)).expect("write config");
    let startup = Config::load_evaluated(Some(&config)).expect("startup loads");
    let live = Arc::new(LiveConfig::new(startup.config.clone()));
    let env = LiveEnv::new(startup.overlay, startup.env_paths);

    write_owner_only(&config, &yaml(false, Some("bob@corp.example"))).expect("add the email rule");
    let refused = load_config_patch(&config, &live, &env)
        .err()
        .expect("a reload adding an untrusted email rule is refused");
    assert!(refused.to_string().contains("email_trusted"), "{refused}");

    // Falsifier: the same rule loads once the provider opts in.
    write_owner_only(&config, &yaml(true, Some("bob@corp.example"))).expect("opt in");
    load_config_patch(&config, &live, &env)
        .unwrap_or_else(|e| panic!("an opted-in provider's email rule reloads: {e}"));
}
