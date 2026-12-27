// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Certificate-based tool access control.
//!
//! Compiles the YAML policy list from [`MtlsConfig`] into an efficient
//! runtime structure and evaluates `(cert_identity, backend, tool)` triples
//! against first-match-wins rules.
//!
//! # Evaluation order
//!
//! For the first rule whose `match` criterion matches the certificate:
//! 1. If the **deny** scope matches the tool *or* backend → [`PolicyDecision::Deny`].
//! 2. If the **allow** scope matches both tool *and* backend → [`PolicyDecision::Allow`].
//! 3. Otherwise → [`PolicyDecision::Deny`] (matched rule, not in allow list).
//!
//! If **no rule matches** → [`PolicyDecision::Deny`] (fail-closed).
//!
//! # Glob patterns
//!
//! Both tool and backend lists support the same glob subset as
//! [`crate::routing_profile`]:
//!
//! | Pattern | Semantics |
//! |---------|-----------|
//! | `"*"` | matches everything |
//! | `"prefix_*"` | prefix match |
//! | `"*_suffix"` | suffix match |
//! | `"*contains*"` | contains match |
//! | `"exact"` | exact match |

use crate::mtls::config::{CertMatchConfig, MtlsConfig, PolicyRuleConfig, ToolScopeConfig};
use crate::mtls::identity::CertIdentity;
use crate::security::tool_spelling::respelled;

// ─────────────────────────────────────────────────────────────────────────────
// Public decision type
// ─────────────────────────────────────────────────────────────────────────────

/// Result of evaluating a certificate identity against the mTLS policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// The tool invocation is permitted.
    Allow,
    /// The tool invocation is forbidden.
    Deny,
}

// ─────────────────────────────────────────────────────────────────────────────
// Compiled policy
// ─────────────────────────────────────────────────────────────────────────────

/// Compiled mTLS access control policy.
///
/// A production builder compiles it once at startup with
/// `MtlsPolicy::from_config_keyed`, so each rule carries the keyed id a
/// refusal records; [`MtlsPolicy::from_config`] builds the same policy with
/// no ids. Call [`MtlsPolicy::evaluate`] on every tool invocation.
#[derive(Debug, Clone)]
pub struct MtlsPolicy {
    rules: Vec<CompiledRule>,
    /// Whether mTLS is enabled at all.
    enabled: bool,
}

impl MtlsPolicy {
    /// Compile the policy from gateway configuration.
    ///
    /// If `config.enabled` is `false`, [`MtlsPolicy::evaluate`] always returns
    /// [`PolicyDecision::Allow`] so the gateway behaves as before.
    #[must_use]
    pub fn from_config(config: &MtlsConfig) -> Self {
        Self::compile(config, None)
    }

    /// [`Self::from_config`], each rule carrying its id under `key`: the
    /// HMAC of the rule's serde form, computed in the same pass that compiles
    /// it, so an id can never sit beside another rule.
    ///
    /// The id hashes every field `PolicyRuleConfig` serialises. A field added
    /// later must skip serialising its default, or every configured rule's id
    /// rotates; a golden row pins today's form.
    #[must_use]
    pub(crate) fn from_config_keyed(
        config: &MtlsConfig,
        key: &crate::security::rule_id::RuleKey,
    ) -> Self {
        Self::compile(config, Some(key))
    }

    /// One pass over `config.policies`: each rule compiled, with its id when
    /// `key` is given.
    fn compile(config: &MtlsConfig, key: Option<&crate::security::rule_id::RuleKey>) -> Self {
        let rules = config
            .policies
            .iter()
            .map(|rule| {
                let id = key.map(|key| {
                    // invariant: a derived Serialize of strings and options cannot fail.
                    let bytes = serde_json::to_vec(rule).expect("a policy rule serialises");
                    crate::security::rule_id::RuleId::of("mtls", key, &bytes)
                });
                CompiledRule::from_config(rule, id)
            })
            .collect();
        Self {
            rules,
            enabled: config.enabled,
        }
    }

    /// [`Self::evaluate`], with the id of the rule that decided: the first
    /// rule matching the certificate. `None` when the policy is off, when no
    /// certificate is presented, when no rule matches, and when the policy
    /// was built unkeyed.
    #[must_use]
    pub(crate) fn evaluate_explained(
        &self,
        identity: Option<&CertIdentity>,
        backend: &str,
        tool: &str,
    ) -> (PolicyDecision, Option<&crate::security::rule_id::RuleId>) {
        if !self.enabled {
            return (PolicyDecision::Allow, None);
        }
        let Some(id) = identity else {
            return (PolicyDecision::Deny, None);
        };
        match self.rules.iter().find(|rule| rule.matches(id)) {
            Some(rule) => (rule.decide(backend, tool), rule.id.as_ref()),
            // Fail-closed: no rule matched.
            None => (PolicyDecision::Deny, None),
        }
    }

    /// Evaluate whether `(identity, backend, tool)` is permitted.
    ///
    /// When mTLS is disabled, returns [`PolicyDecision::Allow`] to preserve
    /// backward compatibility.
    ///
    /// When mTLS policy rules are configured but no verified client
    /// certificate identity is present, returns [`PolicyDecision::Deny`].
    #[must_use]
    pub fn evaluate(
        &self,
        identity: Option<&CertIdentity>,
        backend: &str,
        tool: &str,
    ) -> PolicyDecision {
        self.evaluate_explained(identity, backend, tool).0
    }

    /// Whether every tool on `backend` is refused to `identity`, decided from
    /// the backend's name alone: no rule, or the first matching rule (as
    /// [`Self::evaluate`] picks it) denies the backend or leaves it out of its
    /// allow list. `false` when the policy is off, or when the answer depends
    /// on the tool.
    #[must_use]
    pub(crate) fn refuses_backend(&self, identity: Option<&CertIdentity>, backend: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(id) = identity else {
            return true;
        };
        self.rules
            .iter()
            .find(|rule| rule.matches(id))
            .is_none_or(|rule| {
                rule.deny.matches_backend(backend) || !rule.allow.matches_backend(backend)
            })
    }

    /// Returns `true` when the policy has zero rules (no restrictions).
    ///
    /// Useful for short-circuiting when policies are not configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Compiled rule
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CompiledRule {
    criteria: CompiledCriteria,
    allow: CompiledScope,
    deny: CompiledScope,
    /// `deny.tools` as written, which also holds for other spellings.
    deny_tools: Vec<String>,
    /// The rule's keyed id; `None` when the policy was built unkeyed.
    id: Option<crate::security::rule_id::RuleId>,
}

impl CompiledRule {
    fn from_config(rule: &PolicyRuleConfig, id: Option<crate::security::rule_id::RuleId>) -> Self {
        Self {
            id,
            criteria: CompiledCriteria::from_config(&rule.match_criteria),
            allow: CompiledScope::from_config(&rule.allow),
            deny: CompiledScope::from_config(&rule.deny),
            deny_tools: rule.deny.tools.clone(),
        }
    }

    /// Returns `true` if this rule's match criteria apply to `identity`.
    fn matches(&self, identity: &CertIdentity) -> bool {
        self.criteria.matches(identity)
    }

    /// Evaluate allow/deny given that this rule matched.
    fn decide(&self, backend: &str, tool: &str) -> PolicyDecision {
        // Deny scope is checked first (deny overrides allow)
        if self.deny.matches_tool(tool) || self.deny.matches_backend(backend) {
            return PolicyDecision::Deny;
        }
        if self.deny_tools.iter().any(|p| respelled(p, tool)) {
            return PolicyDecision::Deny;
        }
        // Both tool and backend must be in the allow scope
        if self.allow.matches_tool(tool) && self.allow.matches_backend(backend) {
            return PolicyDecision::Allow;
        }
        // Rule matched cert but tool/backend not in allow list → deny
        PolicyDecision::Deny
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Compiled match criteria
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CompiledCriteria {
    cn: Option<GlobPattern>,
    ou: Option<GlobPattern>,
    san_uri: Option<GlobPattern>,
    san_dns: Option<GlobPattern>,
    /// `true` means match-all (catch-all rule)
    any: bool,
}

impl CompiledCriteria {
    fn from_config(cfg: &CertMatchConfig) -> Self {
        Self {
            cn: cfg.cn.as_deref().map(GlobPattern::new),
            ou: cfg.ou.as_deref().map(GlobPattern::new),
            san_uri: cfg.san_uri.as_deref().map(GlobPattern::new),
            san_dns: cfg.san_dns.as_deref().map(GlobPattern::new),
            any: cfg.any.unwrap_or(false),
        }
    }

    fn matches(&self, identity: &CertIdentity) -> bool {
        if self.any {
            return true;
        }

        // All specified criteria must match
        if let Some(ref pat) = self.cn
            && !identity.common_name().is_some_and(|cn| pat.matches(cn))
        {
            return false;
        }
        if let Some(ref pat) = self.ou
            && !identity
                .organizational_unit()
                .is_some_and(|ou| pat.matches(ou))
        {
            return false;
        }
        if let Some(ref pat) = self.san_uri
            && !identity.san_uris().iter().any(|u| pat.matches(u))
        {
            return false;
        }
        if let Some(ref pat) = self.san_dns
            && !identity.san_dns_names().iter().any(|d| pat.matches(d))
        {
            return false;
        }
        // At least one criterion must have been specified (otherwise it's a
        // vacuously-true rule with no match fields — we treat as no-match to
        // avoid accidental allow-all from an empty `match:` block).
        self.cn.is_some() || self.ou.is_some() || self.san_uri.is_some() || self.san_dns.is_some()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Compiled scope (allow / deny list)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CompiledScope {
    backends: Vec<GlobPattern>,
    tools: Vec<GlobPattern>,
}

impl CompiledScope {
    fn from_config(cfg: &ToolScopeConfig) -> Self {
        Self {
            backends: cfg.backends.iter().map(|s| GlobPattern::new(s)).collect(),
            tools: cfg.tools.iter().map(|s| GlobPattern::new(s)).collect(),
        }
    }

    fn matches_tool(&self, tool: &str) -> bool {
        self.tools.iter().any(|p| p.matches(tool))
    }

    fn matches_backend(&self, backend: &str) -> bool {
        self.backends.iter().any(|p| p.matches(backend))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Glob pattern (shared with routing_profile; duplicated for zero coupling)
// ─────────────────────────────────────────────────────────────────────────────

/// A compiled glob pattern supporting `*`, `prefix_*`, `*_suffix`, `*mid*`,
/// and exact matches.
#[derive(Debug, Clone)]
enum GlobPattern {
    Wildcard,
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
}

impl GlobPattern {
    fn new(s: &str) -> Self {
        let starts_star = s.starts_with('*');
        let ends_star = s.ends_with('*');

        if s == "*" {
            return Self::Wildcard;
        }
        match (starts_star, ends_star) {
            (true, true) => {
                let inner = &s[1..s.len() - 1];
                if inner.is_empty() {
                    Self::Wildcard
                } else {
                    Self::Contains(inner.to_string())
                }
            }
            (true, false) => Self::Suffix(s[1..].to_string()),
            (false, true) => Self::Prefix(s[..s.len() - 1].to_string()),
            (false, false) => Self::Exact(s.to_string()),
        }
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Exact(e) => name == e,
            Self::Prefix(p) => name.starts_with(p.as_str()),
            Self::Suffix(s) => name.ends_with(s.as_str()),
            Self::Contains(c) => name.contains(c.as_str()),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "rule_id_tests.rs"]
pub(crate) mod rule_id_tests;
#[cfg(tp4)]
#[cfg(test)]
mod tests;
