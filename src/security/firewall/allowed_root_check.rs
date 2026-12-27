// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The folder check proper: which root rules cover a call, where it is sent,
//! and the path values it carries (design sections 2, 3 and 6).

use serde_json::Value;

use super::super::verdict::{SPELLINGS, candidate_keys, rule_applies};
use super::super::{Finding, FindingLocation, FirewallAction, ScanType};
use super::{CompiledRoot, Item, PathArg, RootOutcome, RootReason, RootRefusal, precheck};
use crate::security::Severity;
use crate::security::response_policy::{RuleTarget, ServerOf};

/// One covering root rule and the action that decides its findings.
struct Covering<'a> {
    root: &'a CompiledRoot,
    action: FirewallAction,
    /// The covering rule's keyed id, when the policy was compiled with one.
    id: Option<&'a crate::security::rule_id::RuleId>,
}

/// The folder check for one call: a forced refusal, or the root findings
/// each covering rule decided. Called first by both entry points.
pub(crate) fn root_check(
    firewall: &super::super::Firewall,
    policy: &super::super::FirewallPolicy,
    target: RuleTarget<'_>,
    args: &Value,
    backend: Option<&crate::backend::Backend>,
) -> RootOutcome {
    // Native tools take no path argument (S3 pins it): never covered.
    let ServerOf::Backend(server) = target.server else {
        return RootOutcome::default();
    };
    // The request's own policy, never the firewall's startup one: folder
    // rules reload with every other rule.
    let covering = covering(policy, target);
    let Some(first) = covering.first() else {
        return RootOutcome::default();
    };
    let refuse = |rule: &Covering<'_>, argument: Option<&str>, reason| RootOutcome {
        forced: Some(RootRefusal {
            rule: rule.root.identity.clone(),
            rule_id: rule.id.cloned(),
            argument: argument.map(str::to_string),
            reason,
        }),
        findings: Vec::new(),
    };
    let owned = match classify(firewall, server, target.tool, backend) {
        Ok(owned) => owned,
        Err(reason) => return refuse(first, None, reason),
    };
    // A secret rule owning a declared path argument would rewrite, or drop,
    // what the check judges: refused before any value is read (design d1).
    for rule in &covering {
        let args = rule.root.args.as_deref().unwrap_or_default();
        if let Some(arg) = super::owned_path_arg(&owned, args) {
            return refuse(rule, Some(&arg_name(arg)), RootReason::InjectedPathArgument);
        }
    }
    // Every value of every covering rule is extracted and prechecked first,
    // then judged together: one resolver slot and one deadline per call.
    let mut items = Vec::new();
    let mut owners = Vec::new();
    for rule in &covering {
        let Some(args_of_rule) = &rule.root.args else {
            return refuse(rule, None, RootReason::RootUnresolvable);
        };
        for arg in args_of_rule {
            let name = arg_name(arg);
            let values = match extract(args, arg) {
                Ok(values) => values,
                Err(reason) => return refuse(rule, Some(&name), reason),
            };
            if let Some(reason) = values.iter().find_map(|v| precheck(v)) {
                return refuse(rule, Some(&name), reason);
            }
            if values.is_empty() {
                continue;
            }
            items.push(Item {
                roots: rule.root.roots.clone(),
                values: values.into_iter().map(str::to_string).collect(),
            });
            owners.push((rule, name));
        }
    }
    let inside = match super::judge(firewall, items) {
        Ok(inside) => inside,
        Err((at, reason)) => {
            let (rule, name) = owners
                .get(at)
                .map_or((first, None), |(r, n)| (*r, Some(n.as_str())));
            return refuse(rule, name, reason);
        }
    };
    let findings = owners
        .iter()
        .zip(inside)
        .filter(|(_, inside)| !inside)
        .map(|((rule, name), _)| {
            (
                outside_finding(rule.root, name),
                rule.action,
                rule.id.cloned(),
            )
        })
        .collect();
    RootOutcome {
        forced: None,
        findings,
    }
}

/// The root rules that apply to `target` under any candidate key and either
/// reading of its name, each once, in rule order: the branch's own coverage, restated nowhere.
fn covering<'a>(
    policy: &'a super::super::FirewallPolicy,
    target: RuleTarget<'a>,
) -> Vec<Covering<'a>> {
    let keys = candidate_keys(&policy.rules, target);
    policy
        .rules
        .iter()
        .filter_map(|rule| {
            let root = rule.root.as_ref()?;
            let applies = |key: Option<&str>| {
                SPELLINGS
                    .iter()
                    .any(|spelling| rule_applies(rule, target, key, *spelling))
            };
            keys.iter().copied().any(applies).then_some(Covering {
                root,
                action: rule.action,
                id: rule.id.as_ref(),
            })
        })
        .collect()
}

/// Where the call is sent, read live: a capability backend alone under that
/// name cannot be checked; a config backend must be a local process. The
/// sending instance, when the caller holds it, is classified, never a fresh
/// lookup. A name that is both is judged as the config backend: resolve
/// refuses the clash on every route that could reach the capability, so
/// this check never builds a second `ambiguous_backend` (design d2).
fn classify(
    firewall: &super::super::Firewall,
    server: &str,
    tool: &str,
    sending: Option<&crate::backend::Backend>,
) -> Result<Vec<String>, RootReason> {
    let registries = &firewall.registries;
    let Some(backends) = &registries.backends else {
        return Err(RootReason::UnknownBackend);
    };
    let capability = registries
        .capabilities
        .as_ref()
        .is_some_and(|slot| slot.read().as_ref().is_some_and(|caps| caps.name == server));
    // One live read per call. `Registry` is the gateway's own type, out of
    // this module's reach, so the read takes the ban's leaf allow.
    #[allow(
        clippy::disallowed_methods,
        reason = "Discovery: the folder check classifies the backend a call is sent to, for any caller"
    )]
    let registered = backends.get(server);
    if capability && registered.is_none() {
        return Err(RootReason::CapabilityNotCheckable);
    }
    let instance = match (sending, registered.as_deref()) {
        (Some(instance), _) => instance,
        (None, Some(live)) => live,
        (None, None) => return Err(RootReason::UnknownBackend),
    };
    if !instance.is_local_process() {
        return Err(RootReason::RemoteBackend);
    }
    // The secret rules this instance's own send will apply (design d1).
    Ok(instance.owned_argument_keys(tool))
}

/// The entry as written in `path_args`, for refusals and findings.
fn arg_name(arg: &PathArg) -> String {
    format!(
        "{}{}",
        arg.segments.join("."),
        if arg.array { "[]" } else { "" }
    )
}

/// The string values `arg` names in `args`: none when an optional argument
/// is omitted; a refusal when a required one is, or when a value has the
/// wrong type on the way or at the leaf.
fn extract<'v>(args: &'v Value, arg: &PathArg) -> Result<Vec<&'v str>, RootReason> {
    let mut at = args;
    for segment in &arg.segments {
        let Some(object) = at.as_object() else {
            return Err(RootReason::WrongType);
        };
        match object.get(segment) {
            Some(next) => at = next,
            None if arg.optional => return Ok(Vec::new()),
            None => return Err(RootReason::MissingArgument),
        }
    }
    if !arg.array {
        return at.as_str().map(|s| vec![s]).ok_or(RootReason::WrongType);
    }
    let items = at.as_array().ok_or(RootReason::WrongType)?;
    items
        .iter()
        .map(|item| item.as_str().ok_or(RootReason::WrongType))
        .collect()
}

fn outside_finding(root: &CompiledRoot, name: &str) -> Finding {
    Finding {
        scan_type: ScanType::PathOutsideRoot,
        severity: Severity::High,
        description: format!("path_outside_root: rule {}, argument {name}", root.identity),
        matched: name.to_string(),
        location: FindingLocation::RequestArgs,
    }
}

/// Fold a folder outcome into the content resolution: a forced refusal
/// blocks, whatever any rule says, and names its covering rule; otherwise the
/// most restrictive of the content action and each root finding's own rule
/// action, content first, then root findings in rule order, naming the first
/// rule that decided the action that stands.
pub(crate) fn apply_roots(
    outcome: RootOutcome,
    content: (FirewallAction, Option<crate::security::rule_id::RuleId>),
) -> (
    (FirewallAction, Option<crate::security::rule_id::RuleId>),
    Vec<Finding>,
) {
    if let Some(refusal) = outcome.forced {
        let code = serde_json::to_value(refusal.reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let argument = refusal
            .argument
            .map_or_else(String::new, |a| format!(", argument {a}"));
        let finding = Finding {
            scan_type: ScanType::RootRefused,
            severity: Severity::Critical,
            description: format!("{code}: rule {}{argument}", refusal.rule),
            matched: String::new(),
            location: FindingLocation::RequestArgs,
        };
        return ((FirewallAction::Block, refusal.rule_id), vec![finding]);
    }
    let mut decided = content;
    let mut findings = Vec::with_capacity(outcome.findings.len());
    for (finding, action, id) in outcome.findings {
        decided = super::super::merge_attributed(decided, (action, id));
        findings.push(finding);
    }
    (decided, findings)
}
