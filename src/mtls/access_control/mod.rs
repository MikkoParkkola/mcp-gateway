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

use gateway_access::call::CertificateGate;
use gateway_access::certificate::{CertNames, CertRule, CertScope, first_rule, judge_certificate};

use crate::mtls::config::{MtlsConfig, PolicyRuleConfig, ToolScopeConfig};
use crate::mtls::identity::CertIdentity;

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
    /// The rules, as `gateway_access` judges them (ADR-036).
    rules: Vec<CertRule>,
    /// Each rule's keyed id, in the same order; `None` when built unkeyed.
    ids: Vec<Option<crate::security::rule_id::RuleId>>,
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
        let (rules, ids) = config
            .policies
            .iter()
            .map(|rule| {
                let id = key.map(|key| {
                    // invariant: a derived Serialize of strings and options cannot fail.
                    let bytes = serde_json::to_vec(rule).expect("a policy rule serialises");
                    crate::security::rule_id::RuleId::of("mtls", key, &bytes)
                });
                (compile_rule(rule), id)
            })
            .unzip();
        Self {
            rules,
            ids,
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
        let who = identity.map(names);
        let verdict = judge_certificate(&self.rules, who, backend, tool);
        #[cfg(test)]
        crate::access_oracle::same(
            "certificate",
            &verdict,
            &crate::access_oracle::certificate::evaluate(&self.rules, identity, backend, tool),
        );
        let decision = if verdict.allowed {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny
        };
        (decision, verdict.rule.and_then(|rule| self.rule_id(rule)))
    }

    /// The id of rule number `rule`, on a policy built with a key.
    pub(crate) fn rule_id(&self, rule: usize) -> Option<&crate::security::rule_id::RuleId> {
        self.ids.get(rule)?.as_ref()
    }

    /// The rules in force, if any are.
    #[cfg(test)]
    pub(crate) fn enforced_rules(&self) -> Option<&[CertRule]> {
        (self.enabled && !self.is_empty()).then_some(&self.rules)
    }

    /// This policy as a call by `identity` is judged by it: off when it is
    /// disabled or has no rules.
    pub(crate) fn gate<'a>(&'a self, identity: Option<&'a CertIdentity>) -> CertificateGate<'a> {
        if self.enabled && !self.is_empty() {
            CertificateGate::On(&self.rules, identity.map(names))
        } else {
            CertificateGate::Off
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
        let refused = identity.is_none_or(|id| {
            first_rule(&self.rules, &names(id))
                .is_none_or(|rule| self.rules[rule].refuses_backend(backend))
        });
        #[cfg(test)]
        crate::access_oracle::same(
            "certificate_backend",
            &refused,
            &crate::access_oracle::certificate::refuses_backend(&self.rules, identity, backend),
        );
        refused
    }

    /// Returns `true` when the policy has zero rules (no restrictions).
    ///
    /// Useful for short-circuiting when policies are not configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// One configured rule. Its patterns are read by `gateway_access`, by the
/// table above.
fn compile_rule(rule: &PolicyRuleConfig) -> CertRule {
    let scope = |scope: &ToolScopeConfig| CertScope {
        backends: scope.backends.clone(),
        tools: scope.tools.clone(),
    };
    let who = &rule.match_criteria;
    CertRule {
        any: who.any.unwrap_or(false),
        common_name: who.cn.clone(),
        unit: who.ou.clone(),
        uri: who.san_uri.clone(),
        dns: who.san_dns.clone(),
        allow: scope(&rule.allow),
        deny: scope(&rule.deny),
    }
}

/// The names on a verified certificate.
fn names(identity: &CertIdentity) -> CertNames<'_> {
    CertNames {
        common_name: identity.common_name(),
        unit: identity.organizational_unit(),
        uris: identity.san_uris(),
        dns: identity.san_dns_names(),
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
