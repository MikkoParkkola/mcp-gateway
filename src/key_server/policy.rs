// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Access policy engine — maps OIDC identities to token scopes.
//!
//! # Design
//!
//! Policies are evaluated in declaration order. The **first matching rule**
//! wins (identical to the existing `ToolPolicy` evaluation order — operators
//! learn one pattern).
//!
//! ## Match criteria
//!
//! Each rule's `match` block names an `issuer` and may add any combination of
//! the other fields:
//!
//! | Field | Meaning |
//! |-------|---------|
//! | `issuer` | Exact OIDC issuer URL. **Required**, and must be a configured provider |
//! | `domain` | Exact email domain, compared lowercase without a trailing dot (`"company.com"`; subdomains need their own rule) |
//! | `email` | Exact email address: the domain as above, the part before `@` exactly |
//! | `group` | Any group in the identity's `groups` list |
//!
//! All present fields must match for the rule to fire. `email` and `domain`
//! only ever see the address the verifier's email-trust rule accepted. A rule
//! whose other fields match but whose `email` or `domain` has no trusted
//! address to judge stops evaluation and refuses: passing over it could
//! grant a broader rule behind it.
//!
//! ## Scope intersection
//!
//! If the client requests specific scopes, the engine intersects them with the
//! policy's granted scopes: the client receives only what the policy allows AND
//! what it asked for. Requesting no specific scopes grants everything the policy
//! allows (the common case).

use tracing::{debug, info, warn};

use crate::config::{KeyServerPolicyConfig, PolicyMatchConfig, PolicyScopesConfig};

use super::email_trust::{normalize_domain, normalize_email};
use super::oidc::VerifiedIdentity;
use super::store::TokenScopes;

/// The access policy engine.
pub struct PolicyEngine {
    rules: Vec<KeyServerPolicyConfig>,
}

impl PolicyEngine {
    /// Build the engine from the ordered rule list from configuration.
    ///
    /// Warns once per rule that lists no backends: it now grants none
    /// (BACKENDGRANT.1), where 3.x read an empty list as all.
    #[must_use]
    pub fn new(rules: Vec<KeyServerPolicyConfig>) -> Self {
        for (index, rule) in rules.iter().enumerate() {
            if rule.scopes.backends.is_empty() {
                warn!(
                    "key_server.policies[{index}] (issuer {}) grants no backends, so the key server \
                     refuses its tokens; 3.x treated this as all. Set scopes.backends: [\"*\"] to keep that.",
                    rule.match_criteria.issuer
                );
            }
        }
        Self { rules }
    }

    /// Resolve the effective scopes for a verified identity.
    ///
    /// Evaluates rules in order and applies the first matching rule.
    ///
    /// # Errors
    ///
    /// [`ScopeRefusal::NoBackendsGranted`] when the matched grant reaches no
    /// backend; [`ScopeRefusal::Denied`] when no rule matches or the request
    /// has no overlap with the rule's tools.
    pub fn resolve_scopes(
        &self,
        identity: &VerifiedIdentity,
        requested: &RequestedScopes,
    ) -> Result<TokenScopes, ScopeRefusal> {
        for (index, rule) in self.rules.iter().enumerate() {
            match judge(&rule.match_criteria, identity) {
                Verdict::Match => {
                    debug!(rule = index, issuer = %identity.issuer(), "Policy rule matched");
                    return apply_intersection(&rule.scopes, requested);
                }
                Verdict::Miss => {}
                // Passing over a rule that cannot be judged could grant the
                // broader rule behind it, so evaluation stops here.
                Verdict::Stop => {
                    info!(
                        rule = index,
                        issuer = %identity.issuer(),
                        "Policy rule needs a trusted email it cannot judge; refusing"
                    );
                    return Err(ScopeRefusal::Denied);
                }
            }
        }
        debug!(issuer = %identity.issuer(), "No policy rule matched");
        Err(ScopeRefusal::Denied)
    }
}

/// Why no token is issued for a verified identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRefusal {
    /// No rule matched, or the request has no overlap with the rule's tools.
    Denied,
    /// The matched grant reaches no backend: the rule lists none, or the
    /// request names none it lists. A token that reaches nothing is never
    /// minted.
    NoBackendsGranted,
}

/// Scopes requested by the client in the token exchange request.
///
/// An empty `Vec` means "grant everything the policy allows".
#[derive(Debug, Clone, Default)]
pub struct RequestedScopes {
    /// Requested backend names (empty = all).
    pub backends: Vec<String>,
    /// Requested tool names / patterns (empty = all).
    pub tools: Vec<String>,
}

/// How one rule judges an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Every criterion matches.
    Match,
    /// Some criterion does not match; evaluation continues.
    Miss,
    /// The issuer and group match, but the rule's email or domain criterion
    /// has no trusted address to judge: evaluation stops, refusing.
    Stop,
}

/// Judge an identity against a rule's match criteria. Email and domain read
/// only the verifier's trusted address, compared through the one normaliser.
fn judge(criteria: &PolicyMatchConfig, identity: &VerifiedIdentity) -> Verdict {
    // The issuer always applies; every other present criterion must match.
    // A rule naming the `mcp-gateway` entry matches every received assertion.
    let issuer = identity.issuer();
    if issuer != criteria.issuer && super::email_trust::provider_issuer(issuer) != criteria.issuer {
        return Verdict::Miss;
    }
    if let Some(ref group) = criteria.group
        && !identity.groups().iter().any(|g| g == group)
    {
        return Verdict::Miss;
    }
    if criteria.email.is_none() && criteria.domain.is_none() {
        return Verdict::Match;
    }
    let Some(trusted) = identity.trusted_email() else {
        return Verdict::Stop;
    };
    let domain_ok = criteria
        .domain
        .as_deref()
        .is_none_or(|d| normalize_domain(d).as_deref() == identity.trusted_domain());
    let email_ok = criteria
        .email
        .as_deref()
        .is_none_or(|e| normalize_email(e).as_deref() == Some(trusted));
    if domain_ok && email_ok {
        Verdict::Match
    } else {
        Verdict::Miss
    }
}

/// Compute the intersection of policy-granted and client-requested scopes.
///
/// If the client requests a specific subset (`requested` is non-empty), only
/// grant what intersects. An empty `requested` means "grant everything".
///
/// Refuses with `NoBackendsGranted` whenever the result lists no backend,
/// whatever the cause: an empty backend list reaches nothing. Tools keep empty
/// = all, so a tool request that intersects to nothing is refused instead of
/// widened.
fn apply_intersection(
    policy: &PolicyScopesConfig,
    requested: &RequestedScopes,
) -> Result<TokenScopes, ScopeRefusal> {
    let backends = intersect_scope_list(&policy.backends, &requested.backends);
    // An empty policy tool list still means every tool on the granted backends.
    let tools = if policy.tools.is_empty() {
        requested.tools.clone()
    } else {
        intersect_scope_list(&policy.tools, &requested.tools)
    };

    if backends.is_empty() {
        debug!("Matched policy grants no backend for this request");
        return Err(ScopeRefusal::NoBackendsGranted);
    }
    if tools.is_empty() && !requested.tools.is_empty() {
        debug!("Requested tools do not overlap the matched policy");
        return Err(ScopeRefusal::Denied);
    }

    Ok(TokenScopes {
        backends,
        tools,
        rate_limit: policy.rate_limit,
    })
}

/// Compute the intersection of two scope lists.
///
/// `policy` = what the policy grants.
/// `requested` = what the client asked for.
///
/// - An empty `policy` grants nothing; only `"*"` means "all", and then the
///   client gets whatever it requests (or `policy` itself if it requested
///   nothing).
/// - If `requested` is empty, the client wants everything the policy grants.
/// - Otherwise, return only items that appear in both lists (wildcards in
///   `policy` are respected).
fn intersect_scope_list(policy: &[String], requested: &[String]) -> Vec<String> {
    let policy_is_wildcard = policy.iter().any(|p| p == "*");

    if requested.is_empty() {
        // Client wants everything: return policy's list as-is.
        return policy.to_vec();
    }

    if policy_is_wildcard {
        // Policy allows everything: grant exactly what was requested.
        return requested.to_vec();
    }

    // Restrict to intersection.
    requested
        .iter()
        .filter(|r| policy.iter().any(|p| scope_matches(p, r)))
        .cloned()
        .collect()
}

/// Check if a `policy_item` (possibly with `*` wildcard) matches a `request_item`.
fn scope_matches(policy_item: &str, request_item: &str) -> bool {
    if let Some(prefix) = policy_item.strip_suffix('*') {
        // A requested glob is compared by its own prefix: "x*" covers every
        // name starting "x", which a "x**" policy (prefix "x*") does not.
        let requested = request_item.strip_suffix('*').unwrap_or(request_item);
        requested.starts_with(prefix)
    } else {
        policy_item == request_item
    }
}

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{KeyServerPolicyConfig, PolicyMatchConfig, PolicyScopesConfig};

    fn make_identity(email: &str, issuer: &str, groups: &[&str]) -> VerifiedIdentity {
        VerifiedIdentity::for_test(
            "sub123".to_string(),
            email.to_string(),
            None,
            groups
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            issuer.to_string(),
        )
    }

    fn make_engine(rules: Vec<KeyServerPolicyConfig>) -> PolicyEngine {
        PolicyEngine::new(rules)
    }

    fn company_rule() -> KeyServerPolicyConfig {
        KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                domain: Some("company.com".to_string()),
                issuer: "https://accounts.google.com".to_string(),
                email: None,
                group: None,
            },
            scopes: PolicyScopesConfig {
                backends: vec!["*".to_string()],
                tools: vec!["*".to_string()],
                rate_limit: 100,
            },
        }
    }

    fn github_actions_rule() -> KeyServerPolicyConfig {
        KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                domain: None,
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                email: None,
                group: None,
            },
            scopes: PolicyScopesConfig {
                backends: vec!["tavily".to_string(), "brave".to_string()],
                tools: vec!["tavily-search".to_string(), "brave_*".to_string()],
                rate_limit: 50,
            },
        }
    }

    // ── PolicyEngine::resolve_scopes ──────────────────────────────────────

    #[test]
    fn resolve_scopes_matches_domain_rule() {
        // GIVEN: engine with a company domain rule
        let engine = make_engine(vec![company_rule()]);
        let identity = make_identity("alice@company.com", "https://accounts.google.com", &[]);

        // WHEN: resolve with no specific request
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: full access granted
        let scopes = scopes.unwrap();
        assert_eq!(scopes.backends, vec!["*"]);
        assert_eq!(scopes.rate_limit, 100);
    }

    #[test]
    fn resolve_scopes_matches_issuer_rule() {
        // GIVEN: engine with a GitHub Actions issuer rule
        let engine = make_engine(vec![github_actions_rule()]);
        let identity = make_identity(
            "runner@github.invalid",
            "https://token.actions.githubusercontent.com",
            &[],
        );

        // WHEN: resolve with no specific request
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: restricted access granted
        let scopes = scopes.unwrap();
        assert_eq!(scopes.backends, vec!["tavily", "brave"]);
        assert_eq!(scopes.rate_limit, 50);
    }

    #[test]
    fn resolve_scopes_first_match_wins() {
        // GIVEN: engine with two rules for the same issuer; company rule is first
        let mut company = company_rule();
        company.match_criteria.issuer = "https://token.actions.githubusercontent.com".to_string();
        let engine = make_engine(vec![company, github_actions_rule()]);
        let identity = make_identity(
            "alice@company.com",
            "https://token.actions.githubusercontent.com",
            &[],
        );

        // WHEN: resolve — identity matches both rules
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: first rule (company) wins
        let scopes = scopes.unwrap();
        assert_eq!(scopes.backends, vec!["*"]);
    }

    #[test]
    fn resolve_scopes_returns_none_when_no_match() {
        // GIVEN: engine with only a company domain rule
        let engine = make_engine(vec![company_rule()]);
        let identity = make_identity("external@other.com", "https://accounts.google.com", &[]);

        // WHEN: identity has a different domain
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: no match
        assert_eq!(scopes.err(), Some(ScopeRefusal::Denied));
    }

    #[test]
    fn resolve_scopes_matches_exact_email() {
        // GIVEN: a rule that matches a specific email
        let rule = KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                email: Some("admin@company.com".to_string()),
                domain: None,
                issuer: "https://accounts.google.com".to_string(),
                group: None,
            },
            scopes: PolicyScopesConfig {
                backends: vec!["*".to_string()],
                tools: vec!["*".to_string()],
                rate_limit: 0,
            },
        };
        let engine = make_engine(vec![rule]);
        let identity = make_identity("admin@company.com", "https://accounts.google.com", &[]);

        // WHEN: resolve
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: match
        assert!(scopes.is_ok());
        assert_eq!(scopes.unwrap().rate_limit, 0);
    }

    #[test]
    fn resolve_scopes_matches_group() {
        // GIVEN: a rule that matches a group
        let rule = KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                group: Some("ml-engineers".to_string()),
                domain: None,
                issuer: "https://accounts.google.com".to_string(),
                email: None,
            },
            scopes: PolicyScopesConfig {
                backends: vec!["*".to_string()],
                tools: vec!["*".to_string()],
                rate_limit: 0,
            },
        };
        let engine = make_engine(vec![rule]);
        let identity = make_identity(
            "alice@company.com",
            "https://accounts.google.com",
            &["ml-engineers", "developers"],
        );

        // WHEN: resolve
        let scopes = engine.resolve_scopes(&identity, &RequestedScopes::default());

        // THEN: match via group membership
        assert!(scopes.is_ok());
    }

    // ── intersect_scope_list ──────────────────────────────────────────────

    #[test]
    fn intersect_wildcard_policy_returns_requested() {
        // GIVEN: policy with wildcard, client requests specific backends
        let policy = vec!["*".to_string()];
        let requested = vec!["tavily".to_string(), "brave".to_string()];

        // WHEN: intersect
        let result = intersect_scope_list(&policy, &requested);

        // THEN: client's request is honored in full
        assert_eq!(result, vec!["tavily", "brave"]);
    }

    #[test]
    fn intersect_empty_policy_grants_nothing() {
        // BACKENDGRANT.1: an empty policy list grants none; only "*" is a
        // wildcard.
        let policy: Vec<String> = vec![];
        let requested = vec!["tavily".to_string()];
        assert!(intersect_scope_list(&policy, &requested).is_empty());
    }

    #[test]
    fn intersect_restricts_to_policy() {
        // GIVEN: policy allows only tavily; client requests tavily + brave
        let policy = vec!["tavily".to_string()];
        let requested = vec!["tavily".to_string(), "brave".to_string()];

        // WHEN: intersect
        let result = intersect_scope_list(&policy, &requested);

        // THEN: only tavily granted
        assert_eq!(result, vec!["tavily"]);
    }

    #[test]
    fn intersect_empty_requested_returns_policy_list() {
        // GIVEN: policy with specific backends; client requests nothing specific
        let policy = vec!["tavily".to_string(), "brave".to_string()];
        let requested: Vec<String> = vec![];

        // WHEN: intersect
        let result = intersect_scope_list(&policy, &requested);

        // THEN: full policy list granted
        assert_eq!(result, vec!["tavily", "brave"]);
    }

    #[test]
    fn intersect_glob_pattern_in_policy() {
        // GIVEN: policy allows tools matching brave_*; client requests brave_search + brave_images
        let policy = vec!["brave_*".to_string()];
        let requested = vec!["brave_search".to_string(), "brave_images".to_string()];

        // WHEN: intersect
        let result = intersect_scope_list(&policy, &requested);

        // THEN: both granted because policy glob matches
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn intersect_glob_policy_rejects_non_matching_request() {
        // GIVEN: policy allows brave_* only; client also requests tavily-search
        let policy = vec!["brave_*".to_string()];
        let requested = vec!["brave_search".to_string(), "tavily-search".to_string()];

        // WHEN: intersect
        let result = intersect_scope_list(&policy, &requested);

        // THEN: only brave_search granted
        assert_eq!(result, vec!["brave_search"]);
    }

    #[test]
    fn intersect_requested_glob_must_be_inside_the_policy_glob() {
        // Tool enforcement reads a trailing `*` as a prefix glob, and a
        // backend scope of `*` means every backend, so a requested glob is
        // granted only when its own prefix lies inside the policy's. `x**`
        // covers names starting "x*"; a request for `x*` covers every "x"
        // name and `*` covers everything, so neither may pass.
        let policy = vec!["**".to_string(), "brave_**".to_string()];
        let requested = vec!["*".to_string(), "brave_*".to_string()];
        assert_eq!(
            intersect_scope_list(&policy, &requested),
            Vec::<String>::new()
        );

        // A request narrower than the policy glob still passes.
        let policy = vec!["brave_*".to_string()];
        let requested = vec!["brave_web*".to_string(), "brave_*".to_string()];
        assert_eq!(
            intersect_scope_list(&policy, &requested),
            vec!["brave_web*", "brave_*"]
        );
    }

    // ── Out-of-policy requests fail closed ────────────────────────────────

    fn resolve_restricted(backends: &[&str], tools: &[&str]) -> Result<TokenScopes, ScopeRefusal> {
        let engine = make_engine(vec![github_actions_rule()]);
        let identity = make_identity(
            "runner@github.invalid",
            "https://token.actions.githubusercontent.com",
            &[],
        );
        let requested = RequestedScopes {
            backends: backends.iter().map(|s| (*s).to_string()).collect(),
            tools: tools.iter().map(|s| (*s).to_string()).collect(),
        };
        engine.resolve_scopes(&identity, &requested)
    }

    #[test]
    fn resolve_scopes_rejects_backend_request_outside_restricted_policy() {
        // A request that intersects to no backend reaches nothing, so no
        // token is minted for it.
        let scopes = resolve_restricted(&["nope"], &[]);
        assert_eq!(scopes.err(), Some(ScopeRefusal::NoBackendsGranted));
    }

    #[test]
    fn resolve_scopes_rejects_tool_request_outside_restricted_policy() {
        let scopes = resolve_restricted(&[], &["nope"]);
        assert_eq!(scopes.err(), Some(ScopeRefusal::Denied));
    }

    #[test]
    fn resolve_scopes_disjoint_first_match_does_not_fall_through() {
        // First match wins, including its refusal: a later, wider rule for
        // the same identity must not pick up a request the first one refused.
        let mut wide = github_actions_rule();
        wide.scopes.backends = vec!["*".to_string()];
        wide.scopes.tools = vec!["*".to_string()];
        let engine = make_engine(vec![github_actions_rule(), wide]);
        let identity = make_identity(
            "runner@github.invalid",
            "https://token.actions.githubusercontent.com",
            &[],
        );
        let requested = RequestedScopes {
            backends: vec![],
            tools: vec!["admin_x".to_string()],
        };
        let scopes = engine.resolve_scopes(&identity, &requested);
        assert_eq!(scopes.err(), Some(ScopeRefusal::Denied));
    }

    #[test]
    fn resolve_scopes_partial_overlap_grants_only_the_overlap() {
        let scopes = resolve_restricted(&["tavily", "nope"], &["tavily-search", "nope"]).unwrap();
        assert_eq!(scopes.backends, vec!["tavily"]);
        assert_eq!(scopes.tools, vec!["tavily-search"]);
    }

    #[test]
    fn resolve_scopes_empty_request_keeps_restricted_policy_lists() {
        let scopes = resolve_restricted(&[], &[]).unwrap();
        assert_eq!(scopes.backends, vec!["tavily", "brave"]);
        assert_eq!(scopes.tools, vec!["tavily-search", "brave_*"]);
    }

    #[test]
    fn resolve_scopes_wildcard_policy_grants_exact_request() {
        let engine = make_engine(vec![company_rule()]);
        let identity = make_identity("alice@company.com", "https://accounts.google.com", &[]);
        let requested = RequestedScopes {
            backends: vec!["x".to_string()],
            tools: vec!["x".to_string()],
        };
        let scopes = engine.resolve_scopes(&identity, &requested).unwrap();
        assert_eq!(scopes.backends, vec!["x"]);
        assert_eq!(scopes.tools, vec!["x"]);
    }

    // ── BACKENDGRANT.1: an empty policy backend list grants none ─────────

    fn rule_with_backends(backends: &[&str]) -> KeyServerPolicyConfig {
        KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                issuer: "https://idp.invalid".to_string(),
                ..PolicyMatchConfig::default()
            },
            scopes: PolicyScopesConfig {
                backends: backends.iter().map(|b| (*b).to_string()).collect(),
                ..PolicyScopesConfig::default()
            },
        }
    }

    fn resolve_with(backends: &[&str], requested: &[&str]) -> Result<TokenScopes, ScopeRefusal> {
        let engine = make_engine(vec![rule_with_backends(backends)]);
        let identity = make_identity("u@corp.invalid", "https://idp.invalid", &[]);
        let requested = RequestedScopes {
            backends: requested.iter().map(|b| (*b).to_string()).collect(),
            tools: vec![],
        };
        engine.resolve_scopes(&identity, &requested)
    }

    #[test]
    fn policy_without_backends_grants_none() {
        let scopes = resolve_with(&[], &[]);
        assert_eq!(scopes.err(), Some(ScopeRefusal::NoBackendsGranted));
    }

    #[test]
    fn policy_without_backends_refuses_specific_request() {
        let scopes = resolve_with(&[], &["github"]);
        assert_eq!(scopes.err(), Some(ScopeRefusal::NoBackendsGranted));
    }

    #[test]
    fn policy_wildcard_still_grants_request() {
        let scopes = resolve_with(&["*"], &["github"]).expect("wildcard grants");
        assert_eq!(scopes.backends, vec!["github"]);
        let scopes = resolve_with(&["*"], &[]).expect("wildcard grants");
        assert_eq!(scopes.backends, vec!["*"]);
    }

    #[test]
    fn policy_rule_without_backends_warns_at_load() {
        let (_, logs) = crate::test_log_capture::capture_warnings(|| {
            make_engine(vec![rule_with_backends(&["*"]), rule_with_backends(&[])])
        });
        assert_eq!(logs.matches("grants no backends").count(), 1, "{logs}");
        assert!(
            logs.contains("key_server.policies[1]") && logs.contains("https://idp.invalid"),
            "the WARN names the rule index and issuer: {logs}"
        );
    }
}
