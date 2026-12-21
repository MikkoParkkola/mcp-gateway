// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Exhaustive check of token scope resolution over a small vocabulary.
//!
//! Every policy list and every request list of 0-2 items drawn from a few
//! names and glob patterns is resolved through the public
//! [`PolicyEngine::resolve_scopes`], one dimension at a time, and the issued
//! token is compared with a model of what each list grants over a fixed set
//! of probe names.
//!
//! The model:
//! - Policy and request lists are read in the key server's grammar: `*` is
//!   every name, a trailing `*` is a prefix, anything else is exact. An empty
//!   policy backend list grants none; an empty policy tool list is every tool.
//! - The issued token is read as enforcement reads it: backends are `*` or an
//!   exact name, and an empty list reaches none; tools are an allowlist of
//!   exact names or trailing-`*` prefixes, and an empty list is every tool.
//!   Probes are bare tool names; the `server:tool` form is not modelled.

use super::oidc::VerifiedIdentity;
use super::policy::{PolicyEngine, RequestedScopes};
use super::store::TokenScopes;
use crate::config::{KeyServerPolicyConfig, PolicyMatchConfig, PolicyScopesConfig};

const ISSUER: &str = "https://idp.invalid";
const VOCABULARY: [&str; 9] = ["a", "ab", "b", "*", "**", "a*", "a**", "ab*", "b*"];
const PROBES: [&str; 9] = ["a", "ab", "abc", "b", "ba", "*x", "**", "a*x", "z"];
/// Whether an empty list grants every name: (policy, token).
const BACKENDS_EMPTY_IS_ALL: (bool, bool) = (false, false);
const TOOLS_EMPTY_IS_ALL: (bool, bool) = (true, true);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dimension {
    Backends,
    Tools,
}

/// How one list item grants a probe name.
type Grants = fn(&str, &str) -> bool;

/// The key server's reading of one list item.
fn glob_grants(item: &str, probe: &str) -> bool {
    item.strip_suffix('*')
        .map_or(item == probe, |prefix| probe.starts_with(prefix))
}

/// Enforcement's reading of one issued backend item: `*` or exact.
fn backend_grants(item: &str, probe: &str) -> bool {
    item == "*" || item == probe
}

/// The probes a list grants, with `empty_is_all` deciding the empty list.
fn granted(list: &[String], empty_is_all: bool, grants: Grants) -> Vec<&'static str> {
    PROBES
        .into_iter()
        .filter(|p| (list.is_empty() && empty_is_all) || list.iter().any(|i| grants(i, p)))
        .collect()
}

/// Every list of 0-2 items drawn from the vocabulary, ordered.
fn all_lists() -> Vec<Vec<String>> {
    let mut lists = vec![vec![]];
    for a in VOCABULARY {
        lists.push(vec![a.to_string()]);
        lists.extend(VOCABULARY.map(|b| vec![a.to_string(), b.to_string()]));
    }
    lists
}

/// Resolve one case; the other dimension is held at policy `*`, request empty.
fn issue(dim: Dimension, policy: &[String], request: &[String]) -> Option<TokenScopes> {
    let all = vec!["*".to_string()];
    let (pb, pt, rb, rt) = match dim {
        Dimension::Backends => (policy.to_vec(), all, request.to_vec(), vec![]),
        Dimension::Tools => (all, policy.to_vec(), vec![], request.to_vec()),
    };
    let rule = KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            issuer: ISSUER.to_string(),
            ..PolicyMatchConfig::default()
        },
        scopes: PolicyScopesConfig {
            backends: pb,
            tools: pt,
            rate_limit: 0,
        },
    };
    let identity = VerifiedIdentity::for_test(
        "sub".to_string(),
        "u@corp.invalid".to_string(),
        None,
        vec![],
        ISSUER.to_string(),
    );
    let requested = RequestedScopes {
        backends: rb,
        tools: rt,
    };
    PolicyEngine::new(vec![rule])
        .resolve_scopes(&identity, &requested)
        .ok()
}

/// Checks the three invariants for one case; returns whether a token was issued.
fn check_case(dim: Dimension, policy: &[String], request: &[String]) -> bool {
    let ((policy_all, token_all), token_item): ((bool, bool), Grants) = match dim {
        Dimension::Backends => (BACKENDS_EMPTY_IS_ALL, backend_grants),
        Dimension::Tools => (TOOLS_EMPTY_IS_ALL, glob_grants),
    };
    let policy_set = granted(policy, policy_all, glob_grants);
    let request_set = granted(request, false, glob_grants);
    let token = issue(dim, policy, request);
    let case = format!("{dim:?} policy={policy:?} request={request:?} token={token:?}");
    let Some(token) = token else {
        return false;
    };
    let list = match dim {
        Dimension::Backends => &token.backends,
        Dimension::Tools => &token.tools,
    };
    let token_set = granted(list, token_all, token_item);
    // 1. A token never reaches a name the matched policy does not grant.
    let outside = |set: &[&str]| {
        token_set
            .iter()
            .copied()
            .filter(|p| !set.contains(p))
            .collect::<Vec<_>>()
    };
    let none: Vec<&str> = Vec::new();
    assert_eq!(
        outside(&policy_set),
        none,
        "invariant 1: {case} grants beyond the policy"
    );
    if !request.is_empty() {
        // 2. A token for a specific request never reaches beyond that request.
        assert_eq!(
            outside(&request_set),
            none,
            "invariant 2: {case} grants beyond the request"
        );
        // 3. A specific request the policy grants none of is refused, not issued.
        let overlap = request_set.iter().any(|p| policy_set.contains(p));
        assert!(
            overlap,
            "invariant 3: {case} issued for a request disjoint from the policy"
        );
    }
    true
}

#[test]
fn scope_resolution_invariants_hold_over_small_domain() {
    let lists = all_lists();
    assert_eq!(lists.len(), 91);
    for dim in [Dimension::Backends, Dimension::Tools] {
        let (mut issued, mut refused) = (0_u32, 0_u32);
        for policy in &lists {
            for request in &lists {
                if check_case(dim, policy, request) {
                    issued += 1;
                } else {
                    refused += 1;
                }
            }
        }
        // Guard against a vacuous pass: every case ran, and both outcomes occur.
        assert_eq!(issued + refused, 91 * 91, "{dim:?}");
        assert!(
            issued > 0 && refused > 0,
            "{dim:?}: issued {issued}, refused {refused}"
        );
    }
}
