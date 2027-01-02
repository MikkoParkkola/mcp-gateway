// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A firewall rule's `scan` list scopes it to the finding types it names.
//!
//! The list used to be ignored: a rule matching the tool decided every
//! finding, so an `allow` rule written for credentials also allowed a shell
//! injection in the same call. Each finding is now resolved on its own, by
//! the first rule whose glob covers the tool and whose list holds the
//! finding's type (empty holds all), or else by its severity default; the
//! call takes the most restrictive result.

use super::*;
use crate::security::Severity;
use serde_json::json;

fn rule(tool_match: &str, scan: &[ScanType], action: FirewallAction) -> FirewallRule {
    FirewallRule {
        tool_match: tool_match.to_string(),
        action,
        reason: None,
        scan: scan.to_vec(),
        servers: None,
        keys: None,
        except: None,
        allowed_roots: None,
        path_args: None,
    }
}

fn firewall(rules: Vec<FirewallRule>) -> Firewall {
    Firewall::from_config(
        FirewallConfig {
            rules,
            ..FirewallConfig::default()
        },
        None,
    )
}

fn finding(scan_type: ScanType, severity: Severity) -> Finding {
    Finding {
        scan_type,
        severity,
        description: "fixture".to_string(),
        matched: "fixture".to_string(),
        location: FindingLocation::RequestArgs,
    }
}

const CREDENTIAL: (ScanType, Severity) = (ScanType::Credentials, Severity::High);
const SHELL: (ScanType, Severity) = (ScanType::ShellInjection, Severity::High);

fn resolve(fw: &Firewall, tool: &str, found: &[(ScanType, Severity)]) -> FirewallAction {
    let findings: Vec<Finding> = found.iter().map(|&(t, s)| finding(t, s)).collect();
    let target = crate::security::response_policy::RuleTarget {
        server: crate::security::response_policy::ServerOf::Backend("s"),
        tool,
        key: crate::security::response_policy::KeyOf::NoKey,
    };
    super::Firewall::resolve_action(fw.startup_policy(), target, &findings)
}

/// The fail-open this fixes: a credentials `allow` must not carry a shell
/// injection through with it.
#[test]
fn a_credentials_allow_rule_does_not_allow_an_injection_beside_it() {
    let fw = firewall(vec![rule(
        "*",
        &[ScanType::Credentials],
        FirewallAction::Allow,
    )]);
    assert_eq!(
        resolve(&fw, "t", &[CREDENTIAL, SHELL]),
        FirewallAction::Block
    );
}

#[test]
fn a_credentials_allow_rule_allows_a_credential_alone() {
    let fw = firewall(vec![rule(
        "*",
        &[ScanType::Credentials],
        FirewallAction::Allow,
    )]);
    assert_eq!(resolve(&fw, "t", &[CREDENTIAL]), FirewallAction::Allow);
}

/// A scoped `block` rule decides its own type; the others keep their
/// severity default (medium SQL injection warns, it is not blocked).
#[test]
fn a_block_rule_scoped_to_one_type_leaves_the_others_at_their_default() {
    let fw = firewall(vec![rule("*", &[ScanType::Pii], FirewallAction::Block)]);
    let sql = (ScanType::SqlInjection, Severity::Medium);
    assert_eq!(resolve(&fw, "t", &[sql]), FirewallAction::Warn);
    let pii = (ScanType::Pii, Severity::Low);
    assert_eq!(resolve(&fw, "t", &[pii, sql]), FirewallAction::Block);
}

/// An empty list holds every type: the rule decides the whole call, as before.
#[test]
fn an_empty_scan_list_decides_every_finding_as_before() {
    let fw = firewall(vec![rule("*", &[], FirewallAction::Allow)]);
    assert_eq!(
        resolve(&fw, "t", &[CREDENTIAL, SHELL]),
        FirewallAction::Allow
    );
    let none = firewall(vec![]);
    assert_eq!(
        resolve(&none, "t", &[CREDENTIAL, SHELL]),
        FirewallAction::Block
    );
    assert_eq!(resolve(&none, "t", &[]), FirewallAction::Allow);
}

/// Per finding, the first rule covering both the tool and the type wins.
#[test]
fn each_finding_takes_the_first_rule_covering_its_tool_and_type() {
    let fw = firewall(vec![
        rule("exec_*", &[ScanType::ShellInjection], FirewallAction::Block),
        rule("*", &[], FirewallAction::Allow),
    ]);
    assert_eq!(resolve(&fw, "exec_run", &[SHELL]), FirewallAction::Block);
    assert_eq!(resolve(&fw, "read_file", &[SHELL]), FirewallAction::Allow);
    let pii = (ScanType::Pii, Severity::Low);
    assert_eq!(resolve(&fw, "exec_run", &[pii]), FirewallAction::Allow);
}

/// A blocking rule holds for the other spellings of the name it matches, ahead
/// of an `allow` for everything.
#[test]
fn a_block_rule_holds_for_other_spellings_of_the_tool() {
    let fw = firewall(vec![
        rule("write_file", &[], FirewallAction::Block),
        rule("db_*", &[], FirewallAction::Block),
        rule("*", &[], FirewallAction::Allow),
    ]);
    for tool in ["writeFile", "Write-File", "dbQuery"] {
        assert_eq!(
            resolve(&fw, tool, &[SHELL]),
            FirewallAction::Block,
            "{tool}"
        );
    }
    assert_eq!(resolve(&fw, "data_run", &[SHELL]), FirewallAction::Allow);
}

/// An `allow` or `warn` rule covers the name as written only.
#[test]
fn an_allow_or_warn_rule_does_not_cover_other_spellings() {
    for action in [FirewallAction::Allow, FirewallAction::Warn] {
        let fw = firewall(vec![rule("write_file", &[], action)]);
        assert_eq!(resolve(&fw, "write_file", &[SHELL]), action);
        assert_eq!(resolve(&fw, "writeFile", &[SHELL]), FirewallAction::Block);
    }
}

/// A rule for every tool but `write_file`.
fn all_but_write_file(action: FirewallAction) -> FirewallRule {
    FirewallRule {
        except: Some(vec![RuleException {
            tool: Some("write_file".to_string()),
            ..RuleException::default()
        }]),
        ..rule("*", &[], action)
    }
}

/// A tool left out of an `allow` or `warn` rule is left out in its other
/// spellings too, so the stricter rule after it decides.
#[test]
fn an_exception_holds_for_other_spellings() {
    for action in [FirewallAction::Allow, FirewallAction::Warn] {
        let block = rule("*", &[], FirewallAction::Block);
        let fw = firewall(vec![all_but_write_file(action), block]);
        assert_eq!(resolve(&fw, "read", &[SHELL]), action, "premise");
        assert_eq!(resolve(&fw, "writeFile", &[SHELL]), FirewallAction::Block);
    }
}

/// Where the next rule is weaker, another spelling keeps the action the name
/// as written gets.
#[test]
fn a_respelled_exception_never_weakens_the_action() {
    let warn = all_but_write_file(FirewallAction::Warn);
    let fw = firewall(vec![warn, rule("*", &[], FirewallAction::Allow)]);
    assert_eq!(resolve(&fw, "write_file", &[SHELL]), FirewallAction::Allow);
    assert_eq!(resolve(&fw, "writeFile", &[SHELL]), FirewallAction::Warn);
}

/// For every ordered pair of rules, no call gets a weaker action than the
/// first rule matching the name as written gives it.
#[test]
fn no_rule_order_gives_a_weaker_action_than_the_name_as_written() {
    const ACTIONS: [FirewallAction; 3] = [
        FirewallAction::Allow,
        FirewallAction::Warn,
        FirewallAction::Block,
    ];
    let strength = |action| ACTIONS.iter().position(|a| *a == action);
    let patterns = [
        "write_file",
        "writeFile",
        "write_*",
        "*_file",
        "*",
        "w?ite*",
    ];
    let rules: Vec<(&str, FirewallAction)> = patterns
        .iter()
        .flat_map(|p| ACTIONS.iter().map(move |a| (*p, *a)))
        .collect();
    for one in &rules {
        for two in &rules {
            let list = [*one, *two];
            let fw = firewall(list.iter().map(|&(p, a)| rule(p, &[], a)).collect());
            for tool in ["write_file", "writeFile", "WRITE.FILE", "read"] {
                let written = list
                    .iter()
                    .find(|(p, _)| glob::Pattern::new(p).expect("glob").matches(tool))
                    .map_or(FirewallAction::Block, |(_, action)| *action);
                let decided = resolve(&fw, tool, &[SHELL]);
                assert!(
                    strength(decided) >= strength(written),
                    "{list:?} {tool}: {decided:?} is weaker than {written:?}"
                );
            }
        }
    }
}

/// End to end: a path-traversal `allow` does not open a shell injection.
#[test]
fn a_scoped_allow_rule_does_not_let_a_shell_injection_through_a_request() {
    let fw = firewall(vec![rule(
        "*",
        &[ScanType::PathTraversal],
        FirewallAction::Allow,
    )]);
    let args = json!({ "cmd": "; rm -rf /", "path": "../../../etc/passwd" });
    let verdict = fw.check_request("s1", "srv", "shell_run", &args, "caller", "s1");
    assert!(!verdict.allowed, "{verdict:?}");
    let only_path = json!({ "path": "../../../etc/passwd" });
    let verdict = fw.check_request("s1", "srv", "read_file", &only_path, "caller", "s1");
    assert!(verdict.allowed, "{verdict:?}");
}
