// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The certificate policy as `mtls::access_control` compiled and judged it.

use gateway_access::certificate::{CertRule, CertScope, CertVerdict};

use crate::mtls::CertIdentity;
use crate::mtls::access_control::PolicyDecision;

/// `MtlsPolicy::evaluate_explained` on an enabled policy.
pub(crate) fn evaluate(
    rules: &[CertRule],
    identity: Option<&CertIdentity>,
    backend: &str,
    tool: &str,
) -> CertVerdict {
    let refused = CertVerdict {
        allowed: false,
        rule: None,
    };
    let Some(id) = identity else {
        return refused;
    };
    let rules: Vec<_> = rules.iter().map(CompiledRule::from_rule).collect();
    match rules.iter().position(|rule| rule.matches(id)) {
        Some(at) => CertVerdict {
            allowed: rules[at].decide(backend, tool) == PolicyDecision::Allow,
            rule: Some(at),
        },
        None => refused,
    }
}

/// `MtlsPolicy::refuses_backend` on an enabled policy.
pub(crate) fn refuses_backend(
    rules: &[CertRule],
    identity: Option<&CertIdentity>,
    backend: &str,
) -> bool {
    let Some(id) = identity else {
        return true;
    };
    rules
        .iter()
        .map(CompiledRule::from_rule)
        .find(|rule| rule.matches(id))
        .is_none_or(|rule| {
            rule.deny.matches_backend(backend) || !rule.allow.matches_backend(backend)
        })
}

#[derive(Debug, Clone)]
struct CompiledRule {
    criteria: CompiledCriteria,
    allow: CompiledScope,
    deny: CompiledScope,
}

impl CompiledRule {
    fn from_rule(rule: &CertRule) -> Self {
        Self {
            criteria: CompiledCriteria::from_rule(rule),
            allow: CompiledScope::from_rule(&rule.allow),
            deny: CompiledScope::from_rule(&rule.deny),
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
        // Both tool and backend must be in the allow scope
        if self.allow.matches_tool(tool) && self.allow.matches_backend(backend) {
            return PolicyDecision::Allow;
        }
        // Rule matched cert but tool/backend not in allow list → deny
        PolicyDecision::Deny
    }
}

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
    fn from_rule(cfg: &CertRule) -> Self {
        Self {
            cn: cfg.common_name.as_deref().map(GlobPattern::new),
            ou: cfg.unit.as_deref().map(GlobPattern::new),
            san_uri: cfg.uri.as_deref().map(GlobPattern::new),
            san_dns: cfg.dns.as_deref().map(GlobPattern::new),
            any: cfg.any,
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

#[derive(Debug, Clone)]
struct CompiledScope {
    backends: Vec<GlobPattern>,
    tools: Vec<GlobPattern>,
}

impl CompiledScope {
    fn from_rule(cfg: &CertScope) -> Self {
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
