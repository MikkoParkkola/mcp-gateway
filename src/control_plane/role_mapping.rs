// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Map a verified identity (OIDC/SCIM) to a control-plane role (MIK-6688).
//!
//! Mirrors the key-server policy engine (issuer/email/domain/group match,
//! first-match-wins) but with one hard rule: **every rule is issuer-scoped**.
//! A group (or email/domain) match is only honoured together with the exact
//! issuer, so a group name minted by one identity provider cannot map into a
//! privileged role via a different provider (cross-IdP collision).
//!
//! Fallbacks (resolved by the caller, not here):
//! - verified identity present but no rule matches -> `Auditor` (least privilege);
//! - no verified identity / no mapping configured  -> legacy admin-key behaviour.
//!
//! Admin is grantable only by an explicit `role: admin` rule; there is no
//! implicit path to Admin. Invalid config fails closed at load/reload.

use serde::{Deserialize, Serialize};

use crate::key_server::oidc::{VerifiedIdentity, normalize_domain, normalize_email};
use crate::{Error, Result};

use super::ControlPlaneRole;

/// Control-plane configuration section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlPlaneConfig {
    /// Identity-to-role mapping for the governance surface.
    pub role_mapping: ControlPlaneRoleMappingConfig,
    /// SIEM evidence-export runtime configuration (MIK-6703). Opt-in.
    pub export: super::ExportConfig,
}

/// Ordered, first-match-wins identity-to-role rules.
///
/// Hot-reloadable (MIK-6702): a `/reload` that changes this section takes effect
/// without a restart — the control-plane handlers read the mapping through the
/// live config per request, so removing a `role: admin` rule revokes Admin on
/// the next request. The mapping is validated fail-closed on every load/reload,
/// so an invalid change is always rejected.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlPlaneRoleMappingConfig {
    /// Rules evaluated in declaration order; the first match wins.
    pub rules: Vec<ControlPlaneRoleRule>,
}

/// One issuer-scoped identity-to-role rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneRoleRule {
    /// Exact OIDC issuer URL. **Required** — the rule only fires for this
    /// issuer, so one provider's group names grant nothing to another
    /// provider's people. Not so for the bare `mcp-gateway`: it covers every
    /// person from a received gateway assertion, so a group rule there spans
    /// all of the sender's login providers. The full
    /// `mcp-gateway:<n>:<provider>` limits it to one provider.
    pub issuer: String,
    /// Optional group membership discriminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Optional exact email discriminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional email-domain discriminator (e.g. `"company.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Role granted when the rule matches.
    pub role: ControlPlaneRole,
}

impl ControlPlaneRoleRule {
    /// Judge `identity` against this rule: the issuer must match exactly AND
    /// every present discriminator must match. `None` means the rule cannot
    /// be judged: its issuer and group match, but it has an email or domain
    /// discriminator and the identity has no trusted email. Resolution then
    /// stops, so passing over the rule never grants the one behind it.
    fn judge(&self, identity: &VerifiedIdentity) -> Option<bool> {
        // A rule on the `mcp-gateway` entry covers every received assertion.
        if identity.issuer != self.issuer
            && crate::key_server::oidc::entry_issuer(&identity.issuer) != self.issuer
        {
            return Some(false);
        }
        if let Some(group) = &self.group {
            // An empty rule group, or an empty identity group entry, must
            // never match.
            if group.is_empty() || !identity.groups.iter().any(|g| !g.is_empty() && g == group) {
                return Some(false);
            }
        }
        if self.email.is_none() && self.domain.is_none() {
            return Some(true);
        }
        // Email and domain read only the address the verifier's email-trust
        // rule accepted, normalised the same way. An empty or malformed
        // discriminator normalises to nothing and never matches.
        let trusted = identity.trusted_email()?;
        let email_ok = self
            .email
            .as_deref()
            .is_none_or(|e| normalize_email(e).as_deref() == Some(trusted));
        let domain_ok = self
            .domain
            .as_deref()
            .is_none_or(|d| normalize_domain(d).as_deref() == identity.trusted_domain());
        Some(email_ok && domain_ok)
    }
}

impl ControlPlaneRoleMappingConfig {
    /// Validate the mapping, failing closed on any unusable rule.
    ///
    /// Each rule must carry a non-empty issuer AND at least one discriminator
    /// (group/email/domain). A rule with no discriminator would map every
    /// identity from an issuer to a role — too broad to allow implicitly,
    /// especially for Admin.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ConfigValidation`] describing the first offending rule.
    pub fn validate(&self) -> Result<()> {
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.issuer.trim().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "control_plane.role_mapping rule {i} must set a non-empty issuer \
                     (issuer-scoped rules block cross-provider role escalation)"
                )));
            }
            // A discriminator that is present but empty/whitespace is rejected:
            // an empty `email`/`domain` would otherwise match a token that has
            // no email claim (email == ""), silently widening the rule.
            for (field, value) in [
                ("group", &rule.group),
                ("email", &rule.email),
                ("domain", &rule.domain),
            ] {
                if let Some(v) = value
                    && v.trim().is_empty()
                {
                    return Err(Error::ConfigValidation(format!(
                        "control_plane.role_mapping rule {i} (issuer '{}') has an empty '{field}' \
                         discriminator; omit it or give it a non-empty value",
                        rule.issuer
                    )));
                }
            }
            let has_discriminator =
                rule.group.is_some() || rule.email.is_some() || rule.domain.is_some();
            if !has_discriminator {
                return Err(Error::ConfigValidation(format!(
                    "control_plane.role_mapping rule {i} (issuer '{}') must set at least one of \
                     group/email/domain; an issuer-only rule maps every identity to '{:?}'",
                    rule.issuer, rule.role
                )));
            }
        }
        Ok(())
    }

    /// Resolve the role for `identity` using first-match-wins. Returns `None`
    /// when no rule matches, or when a rule cannot be judged for lack of a
    /// trusted email (the caller applies the least-privilege fallback).
    #[must_use]
    pub fn resolve_role(&self, identity: &VerifiedIdentity) -> Option<ControlPlaneRole> {
        for (index, rule) in self.rules.iter().enumerate() {
            match rule.judge(identity) {
                Some(true) => return Some(rule.role),
                Some(false) => {}
                None => {
                    tracing::info!(
                        rule = index,
                        issuer = %identity.issuer,
                        "Role rule needs a trusted email it cannot judge; no role"
                    );
                    return None;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An identity as the verifier yields it with a trusted `email`.
    fn identity(issuer: &str, email: &str, groups: &[&str]) -> VerifiedIdentity {
        VerifiedIdentity::new(
            "sub-1".to_string(),
            email.to_string(),
            None,
            groups.iter().map(|g| (*g).to_string()).collect(),
            issuer.to_string(),
        )
        .with_trusted_email()
    }

    fn rule(
        issuer: &str,
        group: Option<&str>,
        email: Option<&str>,
        domain: Option<&str>,
        role: ControlPlaneRole,
    ) -> ControlPlaneRoleRule {
        ControlPlaneRoleRule {
            issuer: issuer.to_string(),
            group: group.map(str::to_string),
            email: email.map(str::to_string),
            domain: domain.map(str::to_string),
            role,
        }
    }

    // MIK-6688.ROLE.1 — issuer-scoped group rule maps to a specific role.
    #[test]
    fn issuer_scoped_group_maps_to_role() {
        let m = ControlPlaneRoleMappingConfig {
            rules: vec![
                rule(
                    "https://idp.corp",
                    Some("sec-review"),
                    None,
                    None,
                    ControlPlaneRole::SecurityReviewer,
                ),
                rule(
                    "https://idp.corp",
                    Some("devs"),
                    None,
                    None,
                    ControlPlaneRole::Developer,
                ),
                rule(
                    "https://idp.corp",
                    Some("cp-admins"),
                    None,
                    None,
                    ControlPlaneRole::Admin,
                ),
            ],
        };
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "a@corp", &["sec-review"])),
            Some(ControlPlaneRole::SecurityReviewer)
        );
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "a@corp", &["cp-admins"])),
            Some(ControlPlaneRole::Admin)
        );
    }

    // MIK-6688.ROLE.2 — no matching rule -> None (caller defaults to Auditor).
    // First-match-wins order is honoured.
    #[test]
    fn no_match_returns_none_and_first_match_wins() {
        let m = ControlPlaneRoleMappingConfig {
            rules: vec![
                rule(
                    "https://idp.corp",
                    Some("multi"),
                    None,
                    None,
                    ControlPlaneRole::Developer,
                ),
                rule(
                    "https://idp.corp",
                    Some("multi"),
                    None,
                    None,
                    ControlPlaneRole::Admin,
                ),
            ],
        };
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "a@corp", &["other"])),
            None
        );
        // Identity in "multi" matches both rules; the first (Developer) wins.
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "a@corp", &["multi"])),
            Some(ControlPlaneRole::Developer)
        );
    }

    // MIK-6688.ROLE.4 — the same group name from a DIFFERENT issuer does not match.
    #[test]
    fn cross_idp_group_collision_is_blocked() {
        let m = ControlPlaneRoleMappingConfig {
            rules: vec![rule(
                "https://trusted.idp",
                Some("cp-admins"),
                None,
                None,
                ControlPlaneRole::Admin,
            )],
        };
        // Same group name, attacker-controlled issuer -> no match.
        assert_eq!(
            m.resolve_role(&identity("https://evil.idp", "a@evil", &["cp-admins"])),
            None
        );
        // Correct issuer -> match.
        assert_eq!(
            m.resolve_role(&identity("https://trusted.idp", "a@corp", &["cp-admins"])),
            Some(ControlPlaneRole::Admin)
        );
    }

    // MIK-6688.ROLE.5 — invalid config fails closed: issuer-less and
    // discriminator-less rules are rejected.
    #[test]
    fn invalid_config_fails_closed() {
        let no_issuer = ControlPlaneRoleMappingConfig {
            rules: vec![rule("", Some("g"), None, None, ControlPlaneRole::Auditor)],
        };
        assert!(no_issuer.validate().is_err());

        let no_discriminator = ControlPlaneRoleMappingConfig {
            rules: vec![rule(
                "https://idp.corp",
                None,
                None,
                None,
                ControlPlaneRole::Admin,
            )],
        };
        assert!(no_discriminator.validate().is_err());

        let ok = ControlPlaneRoleMappingConfig {
            rules: vec![rule(
                "https://idp.corp",
                None,
                None,
                Some("corp"),
                ControlPlaneRole::Developer,
            )],
        };
        assert!(ok.validate().is_ok());
    }

    // MIK-6688.ROLE.5 — an empty discriminator is rejected: an empty email/domain
    // would otherwise match a token with a missing email claim (email == "").
    #[test]
    fn empty_discriminator_rejected_and_missing_email_never_matches() {
        for bad in [
            rule(
                "https://idp.corp",
                None,
                Some(""),
                None,
                ControlPlaneRole::Admin,
            ),
            rule(
                "https://idp.corp",
                None,
                None,
                Some("  "),
                ControlPlaneRole::Admin,
            ),
            rule(
                "https://idp.corp",
                Some(""),
                None,
                None,
                ControlPlaneRole::Admin,
            ),
        ] {
            let m = ControlPlaneRoleMappingConfig { rules: vec![bad] };
            assert!(
                m.validate().is_err(),
                "empty discriminator must be rejected"
            );
        }

        // Defense in depth: even if an empty-email rule existed, a token with no
        // email claim must not match it.
        let sneaky = ControlPlaneRoleRule {
            issuer: "https://idp.corp".to_string(),
            group: None,
            email: Some(String::new()),
            domain: None,
            role: ControlPlaneRole::Admin,
        };
        let no_email = identity("https://idp.corp", "", &[]);
        assert_ne!(sneaky.judge(&no_email), Some(true));

        // Group parity: an empty rule group never matches, and an identity group
        // entry that is empty cannot satisfy a group rule.
        let sneaky_group = ControlPlaneRoleRule {
            issuer: "https://idp.corp".to_string(),
            group: Some(String::new()),
            email: None,
            domain: None,
            role: ControlPlaneRole::Admin,
        };
        let empty_group_member = identity("https://idp.corp", "a@corp", &[""]);
        assert_ne!(sneaky_group.judge(&empty_group_member), Some(true));
    }

    // Email + domain discriminators, still issuer-scoped.
    #[test]
    fn email_and_domain_discriminators() {
        let m = ControlPlaneRoleMappingConfig {
            rules: vec![
                rule(
                    "https://idp.corp",
                    None,
                    Some("boss@corp.com"),
                    None,
                    ControlPlaneRole::Admin,
                ),
                rule(
                    "https://idp.corp",
                    None,
                    None,
                    Some("corp.com"),
                    ControlPlaneRole::Developer,
                ),
            ],
        };
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "boss@corp.com", &[])),
            Some(ControlPlaneRole::Admin)
        );
        assert_eq!(
            m.resolve_role(&identity("https://idp.corp", "staff@corp.com", &[])),
            Some(ControlPlaneRole::Developer)
        );
        // Right domain, wrong issuer -> no match.
        assert_eq!(
            m.resolve_role(&identity("https://other.idp", "staff@corp.com", &[])),
            None
        );
    }
}
