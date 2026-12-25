// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8298: a pattern its section cannot match is refused at load.
//!
//! Tool sections match an exact name or a trailing `prefix*`; backend
//! sections and agent scope segments match an exact name or `*` alone. Any
//! other `*` used to load as a literal and match nothing (an inert deny, or an
//! allow that grants nothing). Each row loads a written YAML file through
//! `Config::load`, the path start-up and hot reload share.

use super::*;
use crate::gateway::oauth::{Action, Scope, check_scopes};

const KEY: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn load(yaml: &str) -> Result<Config> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    write_owner_only(&path, yaml).expect("write config");
    Config::load(Some(&path))
}

/// The load is refused, and the one-line error names `key` and the pattern.
fn assert_refused(yaml: &str, key: &str, pattern: &str) {
    let err = match load(yaml) {
        Ok(_) => panic!("{key} = {pattern:?} loaded; it must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains(key), "error does not name {key}: {err}");
    assert!(
        err.contains(&format!("{pattern:?}")),
        "error does not quote {pattern:?}: {err}"
    );
    assert!(err.contains("matches no"), "error does not say why: {err}");
    assert!(!err.contains('\n'), "error is not one line: {err}");
}

fn tool_policy(list: &str, pattern: &str, enabled: bool) -> String {
    format!("security:\n  tool_policy:\n    enabled: {enabled}\n    {list}: [{pattern:?}]\n")
}

fn api_key(field: &str, pattern: &str) -> String {
    let backends = if field == "backends" {
        format!("[{pattern:?}]")
    } else {
        "[\"*\"]".into()
    };
    let extra = if field == "backends" {
        String::new()
    } else {
        format!("\n      {field}: [{pattern:?}]")
    };
    format!(
        "auth:\n  enabled: false\n  api_keys:\n    - name: ci\n      key_sha256: {KEY:?}\n      backends: {backends}{extra}\n"
    )
}

fn key_server(field: &str, pattern: &str) -> String {
    let (backends, tools) = if field == "backends" {
        (format!("[{pattern:?}]"), "[\"*\"]".to_string())
    } else {
        ("[\"*\"]".to_string(), format!("[{pattern:?}]"))
    };
    format!(
        "key_server:\n  enabled: false\n  policies:\n    - match:\n        issuer: https://issuer.example\n      scopes:\n        backends: {backends}\n        tools: {tools}\n"
    )
}

fn agent(scope: &str) -> String {
    format!(
        "agent_auth:\n  enabled: false\n  agents:\n    - client_id: ci\n      name: ci\n      scopes: [{scope:?}]\n"
    )
}

/// Tool-section patterns with a `*` before their last character.
const INNER: &[&str] = &["*_delete", "a*b", "*search*", "**"];

// ── LOAD.1: refused, per section, whatever `enabled` says ──────────────────

#[test]
fn tool_policy_deny_with_an_inner_star_is_refused() {
    for p in INNER {
        assert_refused(
            &tool_policy("deny", p, true),
            "security.tool_policy.deny[0]",
            p,
        );
    }
}

#[test]
fn tool_policy_allow_with_an_inner_star_is_refused() {
    for p in INNER {
        assert_refused(
            &tool_policy("allow", p, true),
            "security.tool_policy.allow[0]",
            p,
        );
    }
}

#[test]
fn a_disabled_tool_policy_is_still_checked() {
    assert_refused(
        &tool_policy("deny", "*_delete", false),
        "security.tool_policy.deny[0]",
        "*_delete",
    );
}

#[test]
fn api_key_tool_lists_with_an_inner_star_are_refused() {
    for field in ["denied_tools", "allowed_tools"] {
        for p in INNER {
            assert_refused(
                &api_key(field, p),
                &format!("auth.api_keys[0].{field}[0]"),
                p,
            );
        }
    }
}

#[test]
fn key_server_scope_tools_with_an_inner_star_are_refused_while_disabled() {
    for p in INNER {
        assert_refused(
            &key_server("tools", p),
            "key_server.policies[0].scopes.tools[0]",
            p,
        );
    }
}

#[test]
fn backend_lists_take_an_exact_name_or_a_lone_star() {
    for p in ["gh*", "a*b", "*gh", "**"] {
        assert_refused(&api_key("backends", p), "auth.api_keys[0].backends[0]", p);
        assert_refused(
            &key_server("backends", p),
            "key_server.policies[0].scopes.backends[0]",
            p,
        );
    }
}

#[test]
fn agent_scope_segments_take_an_exact_name_or_a_lone_star() {
    for scope in [
        "tools:gh*:search",
        "tools:gh:a*b",
        "tools:*gh",
        "tools:gh:*x:read",
    ] {
        assert_refused(&agent(scope), "agent_auth.agents[0].scopes[0]", scope);
    }
}

#[test]
fn a_backend_name_holding_a_star_is_refused() {
    let err = load("backends:\n  \"my*be\":\n    command: echo\n")
        .expect_err("a backend named my*be loaded; it must be refused")
        .to_string();
    assert!(err.contains("my*be"), "{err}");
    assert!(err.contains('*'), "{err}");
}

#[test]
fn an_agent_scope_action_must_be_a_known_action() {
    for scope in ["tools:gh:search:reed", "tools:gh:search:read*"] {
        let Err(err) = load(&agent(scope)) else {
            panic!("{scope:?} loaded; it must be refused");
        };
        let err = err.to_string();
        assert!(err.contains("agent_auth.agents[0].scopes[0]"), "{err}");
        assert!(err.contains(&format!("{scope:?}")), "{err}");
        assert!(err.contains("not an action"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }
}

#[test]
fn an_agent_scope_without_the_tools_prefix_is_refused() {
    let err = load(&agent("surreal:*"))
        .expect_err("'surreal:*' loaded; it grants nothing and must be refused")
        .to_string();
    assert!(err.contains("agent_auth.agents[0].scopes[0]"), "{err}");
    assert!(err.contains("\"surreal:*\""), "{err}");
    assert!(err.contains("tools:"), "{err}");
}

#[test]
fn a_capability_backend_name_holding_a_star_is_refused() {
    let err = load("capabilities:\n  name: \"my*caps\"\n")
        .expect_err("capabilities.name my*caps loaded; it must be refused")
        .to_string();
    assert!(err.contains("capabilities.name"), "{err}");
    assert!(err.contains("my*caps"), "{err}");
}

// ── an API key's tool lists, matched on the server-qualified name ──────────

/// A client with these tool lists.
fn client_with(
    allowed: Option<&[&str]>,
    denied: Option<&[&str]>,
) -> crate::gateway::auth::AuthenticatedClient {
    let list = |l: Option<&[&str]>| l.map(|l| l.iter().map(|p| (*p).to_string()).collect());
    crate::gateway::auth::AuthenticatedClient {
        previous_secret: false,
        quota_principal: None,
        principal: crate::gateway::record_principal::InternalPrincipal::new(String::new()),
        name: "ci".to_string(),
        rate_limit: 0,
        backends: vec!["*".to_string()],
        allowed_tools: list(allowed),
        denied_tools: list(denied),
        admin: false,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    }
}

/// Every pattern of up to four characters over `a`, `b` and `:`, exact and as
/// a prefix, decides as it does on the joined name `server:tool`, with the
/// refusal's words unchanged.
#[test]
fn a_keys_tool_list_decides_as_the_joined_name_does() {
    let mut patterns = vec![String::new()];
    let mut longest = patterns.clone();
    for _ in 0..4 {
        longest = longest
            .iter()
            .flat_map(|p| ["a", "b", ":"].map(|c| format!("{p}{c}")))
            .collect();
        patterns.extend(longest.iter().cloned());
    }
    patterns.extend(patterns.clone().iter().map(|p| format!("{p}*")));
    for pattern in &patterns {
        let list = [pattern.as_str()];
        let (allow, deny) = (
            client_with(Some(&list), None),
            client_with(None, Some(&list)),
        );
        for server in ["", "a", "ab", "a:b", "b"] {
            for tool in ["", "a", "ab", "b", "ba"] {
                let joined = format!("{server}:{tool}");
                let matches = match pattern.strip_suffix('*') {
                    Some(prefix) => tool.starts_with(prefix) || joined.starts_with(prefix),
                    None => tool == pattern || joined == *pattern,
                };
                let outside = format!(
                    "Tool '{tool}' on server '{server}' is not in the allowlist for client 'ci'"
                );
                let blocked =
                    format!("Tool '{tool}' on server '{server}' is blocked by client 'ci' policy");
                assert_eq!(
                    allow.check_tool_scope(server, tool),
                    if matches { Ok(()) } else { Err(outside) },
                    "allow {pattern} {joined}"
                );
                assert_eq!(
                    deny.check_tool_scope(server, tool),
                    if matches { Err(blocked) } else { Ok(()) },
                    "deny {pattern} {joined}"
                );
            }
        }
    }
}

/// The edges of the two halves, each answer written out: a key's list and the
/// tool policy agree on all of them.
#[test]
fn the_edges_of_a_server_qualified_match_decide_as_written() {
    for (edge, server, pattern, matches) in [
        ("empty server, exact", "", ":read", true),
        ("empty server, tool alone", "", "read", true),
        ("empty server, its colon as prefix", "", ":*", true),
        ("empty server, another tool", "", ":write", false),
        ("colon in the server, exact", "a:b", "a:b:read", true),
        ("colon in the server, prefix up to it", "a:b", "a:*", true),
        (
            "colon in the server, its first part only",
            "a:b",
            "a:read",
            false,
        ),
        (
            "colon in the server, its last part only",
            "a:b",
            "b:read",
            false,
        ),
        ("prefix inside the server name", "gh", "g*", true),
        ("prefix equal to the server name", "gh", "gh*", true),
        ("exact entry equal to the server name", "gh", "gh", false),
        ("prefix just past the server name", "gh", "gh:*", true),
        ("prefix into the tool", "gh", "gh:re*", true),
        ("prefix into another tool", "gh", "gh:wr*", false),
        ("prefix of a longer server name", "gh", "ghx*", false),
        ("every tool", "gh", "*", true),
    ] {
        assert_matches(edge, (server, "read"), pattern, matches);
    }
    for (edge, server, tool, pattern, matches) in [
        ("empty tool, exact", "gh", "", "gh:", true),
        ("empty tool, prefix", "gh", "", "gh:*", true),
        ("empty tool, server alone", "gh", "", "gh", false),
        ("empty tool, a prefix past it", "gh", "", "gh:r*", false),
        ("multibyte, exact", "gé", "読む", "gé:読む", true),
        ("multibyte, prefix in the server", "gé", "読む", "g*", true),
        ("multibyte, prefix equal to it", "gé", "読む", "gé*", true),
        (
            "multibyte, prefix in the tool",
            "gé",
            "読む",
            "gé:読*",
            true,
        ),
        ("multibyte, same first byte", "gé", "読む", "gè*", false),
    ] {
        assert_matches(edge, (server, tool), pattern, matches);
    }
}

/// Whether `pattern` matches the tool, as a key's allow list and as the tool
/// policy's deny list.
fn assert_matches(edge: &str, (server, tool): (&str, &str), pattern: &str, matches: bool) {
    let client = client_with(Some(&[pattern]), None);
    let admitted = client.check_tool_scope(server, tool).is_ok();
    assert_eq!(admitted, matches, "key: {edge}");
    let policy =
        crate::security::ToolPolicy::from_config(&crate::security::policy::ToolPolicyConfig {
            deny: vec![pattern.to_string()],
            use_default_deny: false,
            ..Default::default()
        });
    let refused = policy.check(server, tool).is_err();
    assert_eq!(refused, matches, "policy: {edge}");
}

/// A call the lists admit builds no joined name, with lists or without.
#[test]
fn an_admitted_tool_scope_check_allocates_nothing() {
    for client in [
        client_with(None, None),
        client_with(Some(&["gh:issue_list", "search_*"]), Some(&["gh:drop*"])),
    ] {
        let (verdict, measured) = crate::gateway::alloc_meter::measure(|| {
            client.check_tool_scope("gh", "issue_list").is_ok()
        });
        assert!(verdict, "premise: admitted");
        assert_eq!(measured.calls, 0, "{measured:?}");
    }
}

// ── LOAD.2: what matched before loads and decides the same ─────────────────

#[test]
fn exact_names_and_trailing_prefixes_still_load_and_decide_the_same() {
    let yaml = format!(
        "security:\n  tool_policy:\n    enabled: true\n    use_default_deny: false\n    deny: [\"fs_*\", \"drop_table\"]\n    allow: [\"fs_read\"]\n\
         auth:\n  enabled: false\n  api_keys:\n    - name: ci\n      key_sha256: {KEY:?}\n      backends: [\"gh\", \"*\"]\n      allowed_tools: [\"search_*\", \"gh:issue_list\"]\n      denied_tools: [\"search_admin\"]\n\
         key_server:\n  enabled: false\n  policies:\n    - match:\n        issuer: https://issuer.example\n      scopes:\n        backends: [\"gh\"]\n        tools: [\"brave_*\", \"*\"]\n\
         agent_auth:\n  enabled: false\n  agents:\n    - client_id: ci\n      name: ci\n      scopes: [\"tools:gh:*\", \"tools:*:search:read\", \"tools:gh:*:read\", \"tools:gh:search:read\"]\n"
    );
    let config = load(&yaml).expect("a config of exact names and trailing prefixes loads");

    let policy = crate::security::ToolPolicy::from_config(&config.security.tool_policy);
    assert!(
        policy.check("s", "fs_write").is_err(),
        "fs_* denies fs_write"
    );
    assert!(policy.check("s", "drop_table").is_err(), "exact deny");
    assert!(
        policy.check("s", "fs_read").is_ok(),
        "allow takes precedence"
    );
    assert!(
        policy.check("s", "search").is_ok(),
        "unlisted falls to default allow"
    );

    let key = &config.auth.api_keys[0];
    let client = crate::gateway::auth::AuthenticatedClient {
        previous_secret: false,
        quota_principal: None,
        principal: crate::gateway::record_principal::InternalPrincipal::new(String::new()),
        name: key.name.clone(),
        rate_limit: 0,
        backends: key.backends.clone(),
        allowed_tools: key.allowed_tools.clone(),
        denied_tools: key.denied_tools.clone(),
        admin: false,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    };
    assert!(
        client.check_tool_scope("x", "search_web").is_ok(),
        "prefix allow"
    );
    assert!(
        client.check_tool_scope("gh", "issue_list").is_ok(),
        "qualified exact allow"
    );
    assert!(
        client.check_tool_scope("x", "search_admin").is_err(),
        "exact deny"
    );
    assert!(
        client.check_tool_scope("x", "write").is_err(),
        "outside the allowlist"
    );
    assert!(client.can_access_backend("gh") && client.can_access_backend("other"));

    let scopes: Vec<Scope> = config.agent_auth.agents[0]
        .scopes
        .iter()
        .filter_map(|s| Scope::parse(s))
        .collect();
    let grants = |b: &str, t: &str, a: Action| check_scopes(&scopes, "ci", b, t, &a).is_ok();
    assert!(
        grants("gh", "anything", Action::Write),
        "tools:gh:* grants every tool and action on gh"
    );
    assert!(
        grants("other", "search", Action::Read),
        "tools:*:search:read"
    );
    assert!(!grants("other", "search", Action::Write), "read only");
    assert!(!grants("other", "list", Action::Read), "search only off gh");
}

/// Each narrow grant decides alone, with no broader sibling beside it.
#[test]
fn narrow_grants_decide_on_their_own() {
    let yaml = format!(
        "auth:\n  enabled: false\n  api_keys:\n    - name: ci\n      key_sha256: {KEY:?}\n      backends: [\"gh\"]\n\
         agent_auth:\n  enabled: false\n  agents:\n    - client_id: ci\n      name: ci\n      scopes: [\"tools:gh:*:read\"]\n"
    );
    let config = load(&yaml).expect("exact backends and a lone-star scope load");
    let key = &config.auth.api_keys[0];
    let client = crate::gateway::auth::AuthenticatedClient {
        previous_secret: false,
        quota_principal: None,
        principal: crate::gateway::record_principal::InternalPrincipal::new(String::new()),
        name: key.name.clone(),
        rate_limit: 0,
        backends: key.backends.clone(),
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    };
    assert!(client.can_access_backend("gh"), "the exact backend");
    assert!(
        !client.can_access_backend("other"),
        "only the exact backend"
    );

    let scopes: Vec<Scope> = config.agent_auth.agents[0]
        .scopes
        .iter()
        .filter_map(|s| Scope::parse(s))
        .collect();
    let grants = |b: &str, t: &str, a: Action| check_scopes(&scopes, "ci", b, t, &a).is_ok();
    assert!(
        grants("gh", "any_tool", Action::Read),
        "tools:gh:*:read reads any tool on gh"
    );
    assert!(!grants("gh", "any_tool", Action::Write), "and only reads");
    assert!(!grants("other", "any_tool", Action::Read), "and only on gh");
}

fn refusal(yaml: &str) -> String {
    match load(yaml) {
        Ok(_) => panic!("loaded; it must be refused"),
        Err(e) => e.to_string(),
    }
}

/// A broader `prefix*` only denies more, so a deny hint offers it first; on an
/// allow list it would grant more, so the hint leads with the exact names.
#[test]
fn deny_hints_offer_the_prefix_first_and_allow_hints_the_exact_names() {
    let deny = refusal(&tool_policy("deny", "a*b", true));
    let (use_prefix, exact) = (
        deny.find("Use \"a*\""),
        deny.find("list the exact tool names"),
    );
    assert!(
        matches!((use_prefix, exact), (Some(p), Some(e)) if p < e),
        "{deny}"
    );

    let allow = refusal(&tool_policy("allow", "a*b", true));
    let (exact, prefix) = (
        allow.find("List the exact tool names"),
        allow.find("\"a*\""),
    );
    assert!(
        matches!((exact, prefix), (Some(e), Some(p)) if e < p),
        "{allow}"
    );
    assert!(allow.contains("may be allowed (broader)"), "{allow}");
}

#[test]
fn the_key_server_backend_refusal_says_why_it_depends_on_the_client() {
    let err = refusal(&key_server("backends", "gh*"));
    assert!(
        err.contains("a client that does not name it in its request"),
        "{err}"
    );
    assert!(err.contains("List the exact backend names"), "{err}");
}

#[test]
fn an_agent_segment_refusal_names_the_segment_and_its_fix() {
    let err = refusal(&agent("tools:gh*:search"));
    assert!(err.contains("the backend segment \"gh*\""), "{err}");
    assert!(
        err.contains("Write one backend name there, or '*'"),
        "{err}"
    );
}
