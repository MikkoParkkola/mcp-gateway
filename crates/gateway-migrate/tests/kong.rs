// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Kong's declarative file, case by case.

mod common;
use common::{Setup, move_it, try_move};
use gateway_migrate::model::Product::Kong;

const FILE: &str = r#"
_format_version: "3.0"
consumer_groups: [{name: admin}, {name: developer}]
consumers:
- username: alice
  groups: [{name: admin}]
  keyauth_credentials: [{key: alice-long-enough-key-0001}]
- username: bob
  groups: [{name: developer}]
  keyauth_credentials: [{key: bobby-long-enough-key-0002}]
- username: carol
  groups: [{name: suspended}]
  keyauth_credentials: [{key: carol-long-enough-key-0003}]
services:
- name: market
  url: http://market.example.com:3000/mcp
  routes:
  - name: market-route
    paths: [/market]
    plugins:
    - name: key-auth
    - name: ai-mcp-proxy
      config:
        mode: passthrough-listener
        include_consumer_groups: true
        default_acl:
        - scope: tools
          allow: [developer, admin]
          deny: [suspended]
        tools:
        - name: list_users
          acl: {allow: [admin], deny: [developer]}
        - name: get_user
        - name: broken
          acl: {deny: [bob]}
- name: weather
  url: https://api.example.com
  routes:
  - paths: [/weather]
    plugins:
    - name: ai-mcp-proxy
      config:
        mode: conversion-listener
        tools: [{name: forecast, method: GET, path: /forecast, description: x}]
"#;

#[test]
fn a_tool_list_of_its_own_replaces_the_default() {
    let m = move_it(Kong, &[("kong.yaml", FILE)], &[]);
    m.check(
        "alice",
        &[
            ("market", "list_users", true),
            ("market", "get_user", true),
            ("market", "later", true),
            ("market", "broken", true),
        ],
    );
    m.check(
        "bob",
        &[
            ("market", "list_users", false),
            ("market", "get_user", true),
            ("market", "broken", false),
        ],
    );
    // Refused by default, yet the tool with a denial of bob alone is open.
    m.check(
        "carol",
        &[
            ("market", "get_user", false),
            ("market", "later", false),
            ("market", "broken", true),
        ],
    );
    assert!(m.noted("weather"), "a server made of REST calls is named");
}

#[test]
fn groups_count_only_when_the_plugin_says_so() {
    let m = move_it(
        Kong,
        &[(
            "kong.yaml",
            &FILE.replace("        include_consumer_groups: true\n", ""),
        )],
        &[],
    );
    m.check(
        "alice",
        &[
            ("market", "get_user", false),
            ("market", "list_users", false),
        ],
    );
}

#[test]
fn a_plugin_nobody_knows_shuts_the_server() {
    for plugin in [
        "pre-function",
        "ip-restriction",
        "request-termination",
        "opa",
    ] {
        let m = move_it(
            Kong,
            &[(
                "kong.yaml",
                &FILE.replace(
                    "    - name: key-auth\n",
                    &format!("    - name: key-auth\n    - name: {plugin}\n"),
                ),
            )],
            &[],
        );
        assert_eq!(m.plan.gained, Vec::<String>::new());
        for key in m.plan.after["auth"]["api_keys"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(!m.may(key, "market", "get_user"), "{plugin}");
        }
        assert!(m.noted(plugin), "{plugin} is not named");
    }
}

#[test]
fn an_old_format_stops() {
    let e = try_move(
        Kong,
        &[("kong.yaml", &FILE.replace("\"3.0\"", "\"1.1\""))],
        &Setup::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("1.1"), "{e}");
}

#[test]
fn a_limit_below_one_call_a_minute_is_not_no_limit() {
    let slow = FILE.replace(
        "    - name: key-auth\n",
        "    - name: key-auth\n    - {name: rate-limiting, config: {hour: 30, limit_by: consumer}}\n",
    );
    assert_ne!(slow, FILE);
    let m = move_it(Kong, &[("kong.yaml", &slow)], &[]);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert!(m.noted("below one call a minute"), "{:#?}", m.plan.notes);
    for key in m.plan.after["auth"]["api_keys"]
        .as_array()
        .into_iter()
        .flatten()
    {
        assert!(!m.may(key, "market", "get_user"));
    }
}
