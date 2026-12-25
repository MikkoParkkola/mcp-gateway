// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The access decisions as they were before `gateway_access` took them over,
//! kept to be compared with (ADR-036).
//!
//! In a test build every decision the gateway makes through `gateway_access`
//! is also made here, by the code it replaced, and [`same`] fails the test if
//! the two differ. So every test that makes a call is a comparison, on that
//! test's own configuration and caller. The generated comparisons are in
//! [`generated`].
//!
//! `ACCESS_ORACLE_LOG=<directory>` counts the comparisons: one byte per
//! comparison in a file per decision.

#[path = "access_oracle_tests/certificate.rs"]
pub(crate) mod certificate;
#[cfg(tp3)]
#[path = "access_oracle_tests/generated.rs"]
mod generated;
#[path = "access_oracle_tests/grants.rs"]
pub(crate) mod grants;

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::io::Write as _;

use gateway_access::call::{Judged, Refusal};
use gateway_access::identity::RuleChoice;
use gateway_access::scope::{AdminStanding, ToolScope};
use gateway_access::tools::{ToolRules, ToolVerdict};

use crate::config::{
    KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::config_reload::Generation;
use crate::control_plane::role_mapping::ControlPlaneRoleRule;
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::authz::ToolTarget;
use crate::gateway::oauth::{Action, OAuthAgentIdentity, Scope};
use crate::gateway::test_helpers::AppState;
use crate::key_server::email_trust::{EmailClaims, normalize_domain, normalize_email};
use crate::key_server::oidc::VerifiedIdentity;
use crate::key_server::policy::RequestedScopes;
use crate::mtls::CertIdentity;

/// Fail unless the decision is the one the old code made.
#[track_caller]
pub(crate) fn same<T: PartialEq + Debug>(decision: &'static str, now: &T, before: &T) {
    count(decision);
    assert_eq!(now, before, "{decision}: not the decision made before");
}

fn count(decision: &'static str) {
    thread_local! {
        static FILES: std::cell::RefCell<HashMap<&'static str, Option<std::fs::File>>> =
            std::cell::RefCell::default();
    }
    // `try_with`: a decision made while a thread is torn down is not counted.
    let _ = FILES.try_with(|files| {
        let mut files = files.borrow_mut();
        let file = files.entry(decision).or_insert_with(|| {
            let folder = std::env::var_os("ACCESS_ORACLE_LOG")?;
            let path = std::path::Path::new(&folder).join(decision);
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true).open(path).ok()
        });
        if let Some(file) = file {
            let _ = file.write_all(b".");
        }
    });
}

// ── The key server and the role mapping ─────────────────────────────────────

/// `EmailClaims::trusted`, behind the audience check its caller made.
pub(crate) fn trusted_email(
    claims: &EmailClaims<'_>,
    provider: &KeyServerProviderConfig,
) -> Option<String> {
    if !claims.audience_checked {
        return None;
    }
    let email = normalize_email(claims.email?)?;
    let (_, domain) = email.split_once('@')?;
    let google = ["https://accounts.google.com", "accounts.google.com"];
    let ok = if google.contains(&provider.issuer.as_str()) {
        let hosted = claims.hosted_domain.and_then(normalize_domain);
        claims.verified
            && (["gmail.com", "googlemail.com"].contains(&domain)
                || hosted.as_deref() == Some(domain))
    } else if provider.issuer == "mcp-gateway" {
        provider.email_trusted && claims.marked
    } else {
        provider.email_trusted && claims.verified
    };
    ok.then_some(email)
}

/// The loop of `PolicyEngine::resolve_scopes`.
pub(crate) fn policy_rule(
    rules: &[KeyServerPolicyConfig],
    identity: &VerifiedIdentity,
) -> RuleChoice {
    first_rule(
        rules
            .iter()
            .map(|rule| policy_judge(&rule.match_criteria, identity)),
    )
}

fn first_rule(verdicts: impl Iterator<Item = Option<bool>>) -> RuleChoice {
    for (index, verdict) in verdicts.enumerate() {
        match verdict {
            Some(true) => return RuleChoice::Applies(index),
            Some(false) => {}
            None => return RuleChoice::Stopped(index),
        }
    }
    RuleChoice::NoMatch
}

fn policy_judge(criteria: &PolicyMatchConfig, identity: &VerifiedIdentity) -> Option<bool> {
    if identity.issuer() != criteria.issuer {
        return Some(false);
    }
    if let Some(ref group) = criteria.group
        && !identity.groups().iter().any(|g| g == group)
    {
        return Some(false);
    }
    if criteria.email.is_none() && criteria.domain.is_none() {
        return Some(true);
    }
    let trusted = identity.trusted_email()?;
    let domain_ok = criteria
        .domain
        .as_deref()
        .is_none_or(|d| normalize_domain(d).as_deref() == identity.trusted_domain());
    let email_ok = criteria
        .email
        .as_deref()
        .is_none_or(|e| normalize_email(e).as_deref() == Some(trusted));
    Some(domain_ok && email_ok)
}

/// The loop of `ControlPlaneRoleMappingConfig::resolve_role`.
pub(crate) fn role_rule(rules: &[ControlPlaneRoleRule], identity: &VerifiedIdentity) -> RuleChoice {
    first_rule(rules.iter().map(|rule| role_judge(rule, identity)))
}

fn role_judge(rule: &ControlPlaneRoleRule, identity: &VerifiedIdentity) -> Option<bool> {
    if identity.issuer() != rule.issuer {
        return Some(false);
    }
    if let Some(group) = &rule.group
        && (group.is_empty()
            || !identity
                .groups()
                .iter()
                .any(|g| !g.is_empty() && g == group))
    {
        return Some(false);
    }
    if rule.email.is_none() && rule.domain.is_none() {
        return Some(true);
    }
    let trusted = identity.trusted_email()?;
    let email_ok = rule
        .email
        .as_deref()
        .is_none_or(|e| normalize_email(e).as_deref() == Some(trusted));
    let domain_ok = rule
        .domain
        .as_deref()
        .is_none_or(|d| normalize_domain(d).as_deref() == identity.trusted_domain());
    Some(email_ok && domain_ok)
}

/// `apply_intersection`: the token's backends and tools, or whether it was
/// refused for reaching no backend.
pub(crate) fn apply_intersection(
    policy: &PolicyScopesConfig,
    requested: &RequestedScopes,
) -> Result<(Vec<String>, Vec<String>), bool> {
    let backends = intersect_scope_list(&policy.backends, &requested.backends);
    let tools = if policy.tools.is_empty() {
        requested.tools.clone()
    } else {
        intersect_scope_list(&policy.tools, &requested.tools)
    };
    if backends.is_empty() {
        return Err(true);
    }
    if tools.is_empty() && !requested.tools.is_empty() {
        return Err(false);
    }
    Ok((backends, tools))
}

fn intersect_scope_list(policy: &[String], requested: &[String]) -> Vec<String> {
    let policy_is_wildcard = policy.iter().any(|p| p == "*");
    if requested.is_empty() {
        return policy.to_vec();
    }
    if policy_is_wildcard {
        return requested.to_vec();
    }
    requested
        .iter()
        .filter(|r| policy.iter().any(|p| scope_matches(p, r)))
        .cloned()
        .collect()
}

fn scope_matches(policy_item: &str, request_item: &str) -> bool {
    if let Some(prefix) = policy_item.strip_suffix('*') {
        let requested = request_item.strip_suffix('*').unwrap_or(request_item);
        requested.starts_with(prefix)
    } else {
        policy_item == request_item
    }
}

// ── One caller's scopes ─────────────────────────────────────────────────────

/// `AuthenticatedClient::can_access_backend`.
pub(crate) fn can_access_backend(client: &AuthenticatedClient, backend: &str) -> bool {
    client.backends.iter().any(|b| b == "*" || b == backend)
}

/// `AuthenticatedClient::check_tool_scope`.
pub(crate) fn tool_scope(client: &AuthenticatedClient, server: &str, tool: &str) -> ToolScope {
    let qualified = format!("{server}:{tool}");
    if let Some(ref allowed) = client.allowed_tools
        && !tool_pattern_matches(allowed, tool, &qualified)
    {
        return ToolScope::NotAllowed;
    }
    if let Some(ref denied) = client.denied_tools
        && tool_pattern_matches(denied, tool, &qualified)
    {
        return ToolScope::Denied;
    }
    ToolScope::Inside
}

/// `config::tool_pattern_matches`.
pub(crate) fn tool_pattern_matches(patterns: &[String], tool: &str, qualified: &str) -> bool {
    patterns.iter().any(|pattern| {
        if let Some(prefix) = pattern.strip_suffix('*') {
            tool.starts_with(prefix) || qualified.starts_with(prefix)
        } else {
            tool == pattern || qualified == pattern
        }
    })
}

fn action_allows(held: &Action, required: &Action) -> bool {
    matches!(held, Action::Any) || held == required
}

/// `Scope::grants`.
pub(crate) fn scope_grants(scope: &Scope, backend: &str, tool: &str, action: &Action) -> bool {
    let backend_ok = scope.backend == "*" || scope.backend == backend;
    let tool_ok = scope.tool == "*" || scope.tool == tool;
    let action_ok = action_allows(&scope.action, action);
    backend_ok && tool_ok && action_ok
}

/// `Scope::may_grant_on`.
pub(crate) fn may_grant_on(scope: &Scope, backend: &str, action: &Action) -> bool {
    (scope.backend == "*" || scope.backend == backend) && action_allows(&scope.action, action)
}

// ── The tool policy ─────────────────────────────────────────────────────────

/// `ToolPolicy::check_explained`, which compiled each list to a set of exact
/// names and a list of prefixes.
pub(crate) fn tool_policy(rules: &ToolRules, server: &str, tool: &str) -> ToolVerdict {
    if !rules.enabled {
        return ToolVerdict::Off;
    }
    let qualified = format!("{server}:{tool}");
    let listed = |patterns: &[String]| {
        let mut exact = HashSet::new();
        let mut prefixes = Vec::new();
        for pattern in patterns {
            if let Some(prefix) = pattern.strip_suffix('*') {
                prefixes.push(prefix.to_string());
            } else {
                exact.insert(pattern.clone());
            }
        }
        exact.contains(tool)
            || exact.contains(&qualified)
            || prefixes
                .iter()
                .any(|p| tool.starts_with(p.as_str()) || qualified.starts_with(p.as_str()))
    };
    if listed(&rules.allow) {
        ToolVerdict::AllowList
    } else if listed(&rules.deny) {
        ToolVerdict::DenyList
    } else if rules.default_allow {
        ToolVerdict::Default
    } else {
        ToolVerdict::DefaultDeny
    }
}

// ── Whole calls ─────────────────────────────────────────────────────────────

/// What a call was judged: who admitted it, or the first check that refused.
pub(crate) type Outcome = Result<(bool, Option<usize>), Refusal>;

pub(crate) fn outcome(judged: &Result<Judged<'_>, Refusal>) -> Outcome {
    match judged {
        Ok(judged) => Ok((judged.by_allow_list(), judged.certificate_rule())),
        Err(refusal) => Err(*refusal),
    }
}

fn name_then_backend_then_policy(
    client: Option<&AuthenticatedClient>,
    rules: &ToolRules,
    target: ToolTarget<'_>,
) -> Result<bool, Refusal> {
    let first = target.tool.bytes().next();
    if target.tool.len() > 128
        || first == Some(b'-')
        || !target
            .tool
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '-'))
    {
        return Err(Refusal::Name);
    }
    if client.is_some_and(|client| !can_access_backend(client, target.server)) {
        return Err(Refusal::Backend);
    }
    match tool_policy(rules, target.server, target.tool) {
        ToolVerdict::DenyList => Err(Refusal::ToolDenied),
        ToolVerdict::DefaultDeny => Err(Refusal::ToolNotListed),
        verdict => Ok(verdict == ToolVerdict::AllowList),
    }
}

/// `ToolPolicyAuthorizer::decide` for a call that names a server and a tool.
pub(crate) fn stdio_call(rules: &ToolRules, target: ToolTarget<'_>) -> Outcome {
    name_then_backend_then_policy(None, rules, target).map(|listed| (listed, None))
}

/// `decide_tool_target` up to the address check, for a call that names a
/// server and a tool.
pub(crate) fn http_call(
    state: &AppState,
    generation: &Generation,
    client: Option<&AuthenticatedClient>,
    agent: Option<&OAuthAgentIdentity>,
    certificate: Option<&CertIdentity>,
    target: ToolTarget<'_>,
) -> Outcome {
    let (server, tool) = (target.server, target.tool);
    let listed = name_then_backend_then_policy(client, generation.tool_policy().rules(), target)?;
    match client.map(|client| tool_scope(client, server, tool)) {
        Some(ToolScope::NotAllowed) => return Err(Refusal::NotInAllowList),
        Some(ToolScope::Denied) => return Err(Refusal::InDenyList),
        Some(ToolScope::Inside) | None => {}
    }
    let mut rule = None;
    if let Some(rules) = state.mtls_policy.enforced_rules() {
        let verdict = certificate::evaluate(rules, certificate, server, tool);
        if !verdict.allowed {
            return Err(Refusal::Certificate(verdict.rule));
        }
        rule = verdict.rule;
    }
    if state.agent_auth.enabled {
        let agent = agent.ok_or(Refusal::NoAgent)?;
        let granted = |scope: &Scope| scope_grants(scope, server, tool, &Action::Execute);
        if !agent.scopes.iter().any(granted) {
            return Err(Refusal::AgentScope);
        }
    }
    Ok((listed, rule))
}

/// `authz::admin_standing`.
pub(crate) fn admin_standing(admin: bool, backends: &[String]) -> AdminStanding {
    if !admin {
        AdminStanding::None
    } else if backends.is_empty() || backends.iter().any(|b| b == "*") {
        AdminStanding::Gateway
    } else {
        AdminStanding::InScope
    }
}
