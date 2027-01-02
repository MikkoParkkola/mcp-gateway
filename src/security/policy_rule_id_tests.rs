// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which tool-policy entry decided a call, by its keyed id.

use super::{PolicyAction, ToolPolicy, ToolPolicyConfig};
use crate::gateway::record_principal::test_record_key;
use crate::security::rule_id::RuleId;

/// The id of the entry `(list, pattern as written)`.
fn id(list: &str, pattern: &str) -> RuleId {
    let bytes = serde_json::to_vec(&(list, pattern)).expect("serialises");
    RuleId::of("tool_policy", &test_record_key().rule_id_key(), &bytes)
}

fn policy(allow: &[&str], deny: &[&str], default: PolicyAction, builtin: bool) -> ToolPolicy {
    let config = ToolPolicyConfig {
        enabled: true,
        default_action: default,
        allow: allow.iter().map(|s| (*s).to_string()).collect(),
        deny: deny.iter().map(|s| (*s).to_string()).collect(),
        use_default_deny: builtin,
        log_denied: false,
    };
    ToolPolicy::from_config_keyed(&config, &test_record_key().rule_id_key())
}

/// The id that refused `tool` on server `s`.
fn refused_by(p: &ToolPolicy, tool: &str) -> Option<RuleId> {
    p.check_explained("s", tool)
        .expect_err("refused")
        .1
        .cloned()
}

/// The id that explicitly allowed `tool` on server `s`.
fn allowed_by(p: &ToolPolicy, tool: &str) -> Option<RuleId> {
    p.check_explained("s", tool).expect("allowed").cloned()
}

/// The pattern of `patterns` that decides `tool` on `server`, judged on the
/// joined name: an exact match before a prefix, a longer prefix before a
/// shorter one, then configured order.
fn deciding<'p>(patterns: &[&'p str], server: &str, tool: &str) -> Option<&'p str> {
    let joined = format!("{server}:{tool}");
    let exact = patterns.iter().find(|p| **p == tool || **p == joined);
    let prefix = || {
        let mut held: Vec<_> = patterns
            .iter()
            .filter(|p| {
                p.strip_suffix('*')
                    .is_some_and(|p| tool.starts_with(p) || joined.starts_with(p))
            })
            .collect();
        held.sort_by_key(|p| std::cmp::Reverse(p.len()));
        held.first().copied()
    };
    exact.or_else(prefix).copied()
}

/// Every pair of patterns, as an allow list and as a deny list, over servers
/// and tools whose joined names overlap: the verdict, its words and the entry
/// it names are those of the joined name.
#[test]
fn a_server_qualified_match_decides_as_the_joined_name_does() {
    const PATTERNS: [&str; 15] = [
        "a", "a*", "ab", "ab*", "a:", "a:*", "a:b", "a:b*", "a:ab", "ab:a*", "ab:a", "*", "b*",
        "b_a", "a:b:a",
    ];
    for one in PATTERNS {
        for two in PATTERNS {
            let list = [one, two];
            let allow = policy(&list, &[], PolicyAction::Deny, false);
            let deny = policy(&[], &list, PolicyAction::Allow, false);
            for server in ["", "a", "ab", "a:b", "b"] {
                for tool in ["", "a", "ab", "b", "b_a"] {
                    let case = format!("{list:?} {server} {tool}");
                    let entry = deciding(&list, server, tool);
                    let allowed = allow.check_explained(server, tool);
                    let denied = deny.check_explained(server, tool);
                    if let Some(entry) = entry {
                        let named = allowed.expect("allowed").cloned();
                        assert_eq!(named, Some(id("allow", entry)), "{case}");
                        let (error, named) = denied.expect_err("refused");
                        assert!(error.to_string().contains("is blocked by security policy"));
                        assert_eq!(named.cloned(), Some(id("deny", entry)), "{case}");
                    } else {
                        let (error, named) = allowed.expect_err("refused");
                        assert!(error.to_string().contains("is not in the allow list"));
                        let default = id("default_action", "deny");
                        assert_eq!(named.cloned(), Some(default), "{case}");
                        assert_eq!(denied.expect("allowed"), None, "{case}");
                    }
                }
            }
        }
    }
}

/// The joined name is built only when an exact entry names a server, and then
/// once.
#[test]
fn a_check_builds_the_joined_name_at_most_once() {
    use crate::gateway::alloc_meter::measure;
    let unqualified = policy(&["read*"], &["b:*"], PolicyAction::Allow, true);
    let (verdict, measured) = measure(|| unqualified.check_explained("s", "other").is_ok());
    assert!(verdict, "premise: allowed by default");
    assert_eq!(measured.calls, 0, "{measured:?}");
    // Allowed by an entry, and the entry named for the audit record.
    let (named, measured) = measure(|| unqualified.check_explained("s", "read_file").ok());
    assert_eq!(named.flatten(), Some(&id("allow", "read*")));
    assert_eq!(measured.calls, 0, "naming the entry: {measured:?}");
    let qualified = policy(&["s:foo"], &["s:bar"], PolicyAction::Allow, true);
    let (verdict, measured) = measure(|| qualified.check_explained("s", "other").is_ok());
    assert!(verdict, "premise: allowed by default");
    assert_eq!(measured.calls, 1, "{measured:?}");
}

/// A deny holds for the other spellings of the name it lists, and the refusal
/// still names the entry.
#[test]
fn a_deny_holds_for_other_spellings_of_the_name() {
    let p = policy(
        &[],
        &["list_s3_buckets", "db_*"],
        PolicyAction::Allow,
        false,
    );
    for (tool, entry) in [
        ("ListS3Buckets", "list_s3_buckets"),
        ("listS3buckets", "list_s3_buckets"),
        ("list-s3.buckets", "list_s3_buckets"),
        ("dbRun", "db_*"),
        ("DB-query", "db_*"),
    ] {
        let Err((_, named)) = p.check_explained("s", tool) else {
            panic!("{tool} is allowed, another spelling of {entry}");
        };
        assert_eq!(named.cloned(), Some(id("deny", entry)), "{tool}");
    }
}

#[test]
fn a_builtin_deny_holds_for_other_spellings() {
    let p = policy(&[], &[], PolicyAction::Allow, true);
    for tool in ["writeFile", "DeleteFile", "run-command", "executeCommand"] {
        assert!(p.check("s", tool).is_err(), "{tool} is allowed");
    }
}

/// A server that publishes two tools differing only in case or separator has
/// both blocked when one is denied; an exact allow opens the one it names.
#[test]
fn a_deny_blocks_both_of_two_tools_that_differ_only_in_spelling() {
    let deny = ["delete_item"];
    let both = policy(&[], &deny, PolicyAction::Allow, false);
    let one = policy(&["deleteItem"], &deny, PolicyAction::Allow, false);
    for tool in ["delete_item", "deleteItem"] {
        assert!(both.check("s", tool).is_err(), "{tool} is allowed");
    }
    assert!(one.check("s", "deleteItem").is_ok(), "allowed by its name");
    assert!(one.check("s", "delete_item").is_err(), "still denied");
}

/// An allow entry opens the name as written and no other spelling of it.
#[test]
fn an_allow_does_not_open_other_spellings() {
    let p = policy(&["write_file", "read_*"], &[], PolicyAction::Deny, false);
    for tool in ["write_file", "read_page"] {
        assert!(p.check("s", tool).is_ok(), "premise: {tool} is allowed");
    }
    for tool in ["writeFile", "WRITE_FILE", "write-file", "readPage"] {
        assert!(p.check("s", tool).is_err(), "{tool} is allowed");
    }
}

/// Other names stay open, the server half stays exact, and a pattern of
/// separators alone is no wildcard.
#[test]
fn a_deny_does_not_reach_unrelated_names() {
    let deny = ["db_*", "execute_*", "srv_a:read_file", "_*", "-"];
    let p = policy(&[], &deny, PolicyAction::Allow, false);
    assert!(p.check("s", "db_run").is_err(), "premise: db_* denies");
    for (server, tool) in [
        ("s", "dbt_run"),
        ("s", "executed_queries"),
        ("srvA", "read_file"),
        ("s", "search"),
    ] {
        assert!(p.check(server, tool).is_ok(), "{server}:{tool} is denied");
    }
}

/// Whatever the joined name denies is denied, for every pair of patterns:
/// folding may add refusals and never lifts one.
#[test]
fn no_name_a_deny_holds_as_written_is_let_through() {
    const PATTERNS: [&str; 10] = [
        "write_file",
        "writeFile",
        "write_*",
        "write*",
        "_*",
        "-",
        "*",
        "s:write_*",
        "s:*",
        "WRITE.FILE",
    ];
    const TOOLS: [&str; 9] = [
        "write_file",
        "writeFile",
        "WRITE.FILE",
        "write",
        "write_",
        "writer",
        "_private",
        "-",
        "read",
    ];
    for one in PATTERNS {
        for two in PATTERNS {
            let list = [one, two];
            let p = policy(&[], &list, PolicyAction::Allow, false);
            for server in ["s", "S", "other"] {
                for tool in TOOLS {
                    if let Some(entry) = deciding(&list, server, tool) {
                        let named = p.check_explained(server, tool).map_err(|e| e.1.cloned());
                        let expected = Err(Some(id("deny", entry)));
                        assert_eq!(named.map(|_| ()), expected, "{list:?} {server}:{tool}");
                    }
                }
            }
        }
    }
}

#[test]
fn allow_and_deny_lists_give_different_ids() {
    assert_ne!(id("allow", "foo"), id("deny", "foo"));
    let p = policy(&["foo"], &["foo"], PolicyAction::Allow, false);
    assert_eq!(allowed_by(&p, "foo"), Some(id("allow", "foo")));
}

#[test]
fn an_exact_and_a_prefix_pattern_have_different_ids() {
    assert_ne!(id("deny", "foo"), id("deny", "foo*"));
    let exact = policy(&[], &["foo"], PolicyAction::Allow, false);
    let prefix = policy(&[], &["foo*"], PolicyAction::Allow, false);
    assert_eq!(refused_by(&exact, "foo"), Some(id("deny", "foo")));
    assert_eq!(refused_by(&prefix, "foo"), Some(id("deny", "foo*")));
}

#[test]
fn a_builtin_deny_and_a_configured_deny_have_different_ids() {
    let p = policy(&[], &["write_file"], PolicyAction::Allow, true);
    assert_ne!(id("deny", "write_file"), id("builtin_deny", "write_file"));
    assert_eq!(refused_by(&p, "write_file"), Some(id("deny", "write_file")));
    let builtin_only = policy(&[], &[], PolicyAction::Allow, true);
    assert_eq!(
        refused_by(&builtin_only, "write_file"),
        Some(id("builtin_deny", "write_file"))
    );
}

#[test]
fn a_configured_prefix_deny_is_named_over_a_builtin_exact() {
    let p = policy(&[], &["write*"], PolicyAction::Allow, true);
    assert_eq!(refused_by(&p, "write_file"), Some(id("deny", "write*")));
}

#[test]
fn tool_policy_ties_resolve_exact_then_longest_prefix_then_configured_order() {
    let exact_first = policy(&[], &["fo*", "foo"], PolicyAction::Allow, false);
    assert_eq!(refused_by(&exact_first, "foo"), Some(id("deny", "foo")));
    let longest = policy(&[], &["f*", "foo*", "fo*"], PolicyAction::Allow, false);
    assert_eq!(refused_by(&longest, "food"), Some(id("deny", "foo*")));
    // The tool name and the server-qualified name both match: configured order.
    let order = policy(&[], &["s:foo", "foo"], PolicyAction::Allow, false);
    assert_eq!(refused_by(&order, "foo"), Some(id("deny", "s:foo")));
}

#[test]
fn a_default_deny_records_the_default_action_id() {
    let p = policy(&[], &["x"], PolicyAction::Deny, true);
    let default = id("default_action", "deny");
    assert_eq!(refused_by(&p, "anything"), Some(default.clone()));
    assert_ne!(default, id("deny", "x"));
    assert_ne!(default, id("builtin_deny", "write_file"));
}

#[test]
fn a_default_allow_names_no_entry() {
    let p = policy(&[], &[], PolicyAction::Allow, false);
    assert_eq!(allowed_by(&p, "anything"), None);
}

#[test]
fn an_unkeyed_policy_names_no_entry() {
    let config = ToolPolicyConfig {
        deny: vec!["x".to_string()],
        ..ToolPolicyConfig::default()
    };
    let p = ToolPolicy::from_config(&config);
    assert!(
        p.check_explained("s", "x")
            .expect_err("refused")
            .1
            .is_none()
    );
    assert!(p.check("s", "x").is_err(), "the public check still refuses");
}

#[test]
fn tool_policy_entry_bytes_are_pinned() {
    let cases = [
        (("allow", "read_*"), r#"["allow","read_*"]"#),
        (("deny", "s:write"), r#"["deny","s:write"]"#),
        (
            ("builtin_deny", "write_file"),
            r#"["builtin_deny","write_file"]"#,
        ),
        (("default_action", "deny"), r#"["default_action","deny"]"#),
        (("default_action", "allow"), r#"["default_action","allow"]"#),
    ];
    for ((list, pattern), bytes) in cases {
        assert_eq!(
            serde_json::to_string(&(list, pattern)).expect("serialises"),
            bytes
        );
    }
    // The default action's pattern is its serde name.
    for action in [PolicyAction::Allow, PolicyAction::Deny] {
        let name = serde_json::to_value(action).expect("serialises");
        assert!(matches!(name.as_str(), Some("allow" | "deny")), "{name}");
    }
    assert_eq!(id("deny", "s:write").as_str(), PINNED_DENY_ID);
}

/// Derived outside the crate, as the firewall pins are: a change here rotates
/// every recorded id.
const PINNED_DENY_ID: &str =
    "tool_policy:be9cca2b38f8d0741548ee610baac19b86f5491ff019564ded015766a175b2fb";

/// The generation compiles both policies keyed, never through the unkeyed
/// entry points, which name no rule.
#[test]
fn the_generation_compiles_only_keyed_policies() {
    let source = include_str!("../config_reload/generation.rs");
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("FirewallPolicy::compile("),
        "an unkeyed firewall compile"
    );
    assert!(
        !code.contains("ToolPolicy::from_config("),
        "an unkeyed tool-policy compile"
    );
    assert!(code.contains("FirewallPolicy::compile_keyed("));
    assert!(code.contains("ToolPolicy::from_config_keyed("));
}
