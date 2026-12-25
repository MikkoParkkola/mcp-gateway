// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Holds the crate's reading of a finished `gateway.yaml` to the matchers the gateway runs: whatever the crate says
//! a key may call, the gateway's own policy, key scope and server filter say too, tool by tool.

use gateway_migrate::dest::Dest;
use gateway_migrate::expr::{Point, Truth};
use serde_json::Value;

use crate::config::Config;
use crate::security::policy::ToolPolicy;

const FILES: &[&str] = &[
    "auth: {enabled: true, api_keys: [{name: a, key_sha256: D, backends: [one], allowed_tools: ['one:re*', make], denied_tools: ['read_secret']}]}\nbackends: {one: {command: x}, two: {command: x}}\n",
    "auth: {enabled: true, api_keys: [{name: a, key_sha256: D, backends: ['*'], denied_tools: ['two:*', 'wipe*']}]}\nbackends: {one: {command: x, allowed_tools: ['r*', wipe]}, two: {command: x}}\nsecurity: {tool_policy: {deny: ['one:read_x'], allow: ['one:read_x', 'one:write_file']}}\n",
    "auth: {enabled: true, api_keys: [{name: a, key_sha256: D, backends: [one, two]}]}\nbackends: {one: {command: x}, two: {command: x}}\nsecurity: {tool_policy: {default_action: deny, allow: ['two:*', 'one:make'], use_default_deny: false}}\n",
    "auth: {enabled: true, api_keys: [{name: a, key_sha256: D, backends: [two], allowed_tools: []}]}\nbackends: {one: {command: x}, two: {command: x}}\nsecurity: {tool_policy: {enabled: false}}\n",
    "auth: {enabled: true, api_keys: [{name: a, key_sha256: D, backends: []}]}\nbackends: {one: {command: x}, two: {command: x}}\n",
];

const TOOLS: &[&str] = &[
    "read",
    "read_x",
    "read_secret",
    "re",
    "make",
    "make2",
    "wipe",
    "wipe_all",
    "write_file",
    "write_files",
    "delete_file",
    "r",
    "other",
];

#[test]
fn the_crate_reads_a_finished_file_as_the_gateway_does() {
    let secret = "a-key-for-this-test-only";
    let digest = crate::hashing::sha256_tagged(secret.as_bytes());
    for file in FILES {
        let text = file.replace("key_sha256: D", &format!("key_sha256: \"{digest}\""));
        let tree: Value = super::parse(&text).unwrap();
        let config = Config::from_file_text(&text).unwrap();
        let policy = ToolPolicy::from_config(&config.security.tool_policy);
        let keys = crate::gateway::auth::ResolvedAuthConfig::from_config(
            &config.auth,
            "a-record-key-of-32-bytes-or-more",
        );
        let client = keys.validate_token(secret).unwrap();
        let dest = Dest::new(&tree);
        for server in ["one", "two"] {
            for tool in TOOLS {
                let point = Point::Name((*tool).to_owned());
                let crate_says = dest.server_rule(server).at(&point) == Truth::Yes
                    && Dest::key_rule(&dest.keys()[0], server).at(&point) == Truth::Yes;
                let kept = config.backends[server]
                    .allowed_tools
                    .as_ref()
                    .is_none_or(|only| {
                        crate::config::tool_pattern_matches(only, tool, &format!("{server}:{tool}"))
                    });
                let gateway_says = policy.check(server, tool).is_ok()
                    && kept
                    && client.can_access_backend(server)
                    && client.check_tool_scope(server, tool).is_ok();
                assert_eq!(crate_says, gateway_says, "{server}:{tool} in\n{text}");
            }
        }
    }
}
