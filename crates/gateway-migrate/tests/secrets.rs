// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A secret in every place a file can hold one: none may reach the report,
//! the new configuration or a debug print, and a command still says where
//! each value goes.

mod common;
use common::{Setup, move_it, try_move};
use gateway_migrate::model::Product::{self, AgentGateway, Docker, Kong, LiteLlm, Obot};

/// What must not be seen. Some look like nothing in particular.
const SECRETS: &[&str] = &[
    "ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222",
    "Zk9mQ2vX7pLw3RtY8sNc",
    "correct-horse-battery",
    "hunter2hunter2",
    "sk-proj-abcdefghijklmnopqrstuv",
    "querytoken00112233",
    "userinfopass",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
];

fn quiet(product: Product, name: &str, text: &str) {
    let m = move_it(product, &[(name, text)], &[]);
    let all = m.everything();
    for s in SECRETS.iter().filter(|s| text.contains(**s)) {
        let at = all.find(s);
        assert!(
            at.is_none(),
            "{product:?} shows {s}: ...{}...",
            &all[at.unwrap_or(0).saturating_sub(200)..at.unwrap_or(0) + s.len()]
        );
    }
}

#[test]
fn litellm_keeps_them() {
    quiet(
        LiteLlm,
        "config.yaml",
        r"
mcp_servers:
  one:
    transport: stdio
    command: npx
    args: [-y, some-mcp, --api-key, Zk9mQ2vX7pLw3RtY8sNc, --password=correct-horse-battery, -p, hunter2hunter2]
    env: {GITHUB_TOKEN: ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222, DB: 'postgres://u:userinfopass@db/x', PLAIN: sk-proj-abcdefghijklmnopqrstuv}
  two:
    url: https://a.example.com/mcp?key=querytoken00112233
  three:
    url: https://user:userinfopass@b.example.com/mcp
    extra_headers: [x-one]
    static_headers: {X-Thing: Zk9mQ2vX7pLw3RtY8sNc, Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl'}
  four:
    url: https://c.example.com/mcp
    auth_type: bearer_token
    auth_value: correct-horse-battery
general_settings: {master_key: sk-proj-abcdefghijklmnopqrstuv, database_url: 'postgres://u:userinfopass@db/x'}
",
    );
}

#[test]
fn agentgateway_keeps_them() {
    quiet(
        AgentGateway,
        "config.yaml",
        r#"
binds:
- port: 3000
  listeners:
  - routes:
    - policies:
        apiKey:
          mode: strict
          keys: [{key: Zk9mQ2vX7pLw3RtY8sNc, metadata: {user: ann}}]
        requestHeaderModifier: {set: {x-up: hunter2hunter2}}
        backendAuth: {key: sk-proj-abcdefghijklmnopqrstuv}
        mcpAuthorization: {rules: ['request.headers["x"].size() > 3 || request.headers["x"] == "ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222"']}
      backends:
      - mcp:
          targets:
          - name: one
            stdio: {cmd: npx, args: ["some-mcp", "--token=ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222"], env: {PW: hunter2hunter2, SOMETHING: correct-horse-battery}}
          - name: two
            mcp: {host: "https://x.example.com/mcp?token=querytoken00112233"}
"#,
    );
}

#[test]
fn kong_keeps_them() {
    quiet(
        Kong,
        "kong.yaml",
        r#"
_format_version: "3.0"
consumers:
- username: ann
  keyauth_credentials: [{key: Zk9mQ2vX7pLw3RtY8sNc}]
  basicauth_credentials: [{username: ann, password: hunter2hunter2}]
services:
- name: one
  url: https://user:userinfopass@up.example.com/mcp?k=querytoken00112233
  routes:
  - paths: [/one]
    plugins:
    - {name: key-auth}
    - {name: request-transformer, config: {add: {headers: ["Authorization: Bearer sk-proj-abcdefghijklmnopqrstuv"]}}}
    - {name: ai-mcp-proxy, config: {mode: passthrough-listener}}
"#,
    );
}

#[test]
fn obot_keeps_them() {
    quiet(
        Obot,
        "one.yaml",
        r"
name: One
description: try it with ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222 today
entryKey: one
runtime: npx
npxConfig: {package: some-mcp, args: ['--secret', Zk9mQ2vX7pLw3RtY8sNc]}
config:
- {name: Token, key: TOKEN, value: ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222, sensitive: true}
- {name: Plain, key: PLAIN, value: correct-horse-battery, sensitive: true}
",
    );
}

#[test]
fn docker_keeps_them() {
    let compose = r#"
services:
  gateway:
    image: docker/mcp-gateway
    command: ["--transport=streaming", "--servers=one"]
    environment: {MCP_GATEWAY_AUTH_TOKEN: Zk9mQ2vX7pLw3RtY8sNc, OTHER: hunter2hunter2}
"#;
    let catalog = r"
registry:
  one:
    type: server
    image: some/mcp
    command: ['--key=sk-proj-abcdefghijklmnopqrstuv']
    env: [{name: GH_TOKEN, value: ghp_AAAABBBBCCCCDDDDEEEEFFFF000011112222}]
";
    let files = [("catalog.yaml", catalog), ("compose.yaml", compose)];
    let m = try_move(Docker, &files, &Setup::default()).unwrap();
    let all = m.everything();
    for s in SECRETS
        .iter()
        .filter(|s| catalog.contains(**s) || compose.contains(**s))
    {
        assert!(!all.contains(s), "{s} is shown");
    }
}
