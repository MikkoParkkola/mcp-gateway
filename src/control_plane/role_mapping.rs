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

use crate::key_server::oidc::VerifiedIdentity;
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
    /// issuer, which blocks cross-provider group-name collisions.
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
    /// True when `identity` satisfies this rule: the issuer must match exactly
    /// AND every present discriminator must match.
    fn matches(&self, identity: &VerifiedIdentity) -> bool {
        if identity.issuer != self.issuer {
            return false;
        }
        if let Some(group) = &self.group {
            // Symmetric with email/domain: an empty rule group, or an empty
            // identity group entry, must never match.
            if group.is_empty() || !identity.groups.iter().any(|g| !g.is_empty() && g == group) {
                return false;
            }
        }
        // Email and domain read only what the shared email-trust rule
        // accepts (verified, never Entra's, Google domains backed by `hd`).
        // Empty values never match: a token without `email` must not satisfy
        // a discriminator, and validation refuses an empty one.
        let evidence = identity.email_evidence();
        let trusted = |want: &str, got: Option<&str>| !want.is_empty() && got == Some(want);
        if let Some(email) = self.email.as_deref()
            && !trusted(email, evidence.trusted_email().ok())
        {
            return false;
        }
        if let Some(domain) = self.domain.as_deref()
            && !trusted(domain, evidence.trusted_domain().ok())
        {
            return false;
        }
        true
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
            let on_email = rule.email.is_some() || rule.domain.is_some();
            if on_email && crate::key_server::oidc::entra_tenant(&rule.issuer).is_some() {
                return Err(Error::ConfigValidation(format!(
                    "control_plane.role_mapping rule {i} (issuer '{}') matches on email or \
                     domain, but a Microsoft Entra `email` is unverified and user-editable, so \
                     it would never match; use a `group` discriminator (a group the tenant \
                     assigns, or one per user subject) instead",
                    rule.issuer
                )));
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
    /// when no rule matches (the caller applies the least-privilege fallback).
    #[must_use]
    pub fn resolve_role(&self, identity: &VerifiedIdentity) -> Option<ControlPlaneRole> {
        self.rules
            .iter()
            .find(|rule| rule.matches(identity))
            .map(|rule| rule.role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(issuer: &str, email: &str, groups: &[&str]) -> VerifiedIdentity {
        VerifiedIdentity {
            subject: "sub-1".to_string(),
            email: email.to_string(),
            groups: groups.iter().map(|g| (*g).to_string()).collect(),
            issuer: issuer.to_string(),
            // Verified unless a test says otherwise: these rules read email.
            email_verified: true,
            ..Default::default()
        }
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
        assert!(!sneaky.matches(&no_email));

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
        assert!(!sneaky_group.matches(&empty_group_member));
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

    const ENTRA_V2: &str =
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
    const ENTRA_V1: &str = "https://sts.windows.net/9188040d-6c67-4c5b-b112-36a304b66dad/";

    fn email_rules(issuer: &str) -> ControlPlaneRoleMappingConfig {
        let by_email = rule(
            issuer,
            None,
            Some("boss@corp.com"),
            None,
            ControlPlaneRole::Admin,
        );
        let by_domain = rule(
            issuer,
            None,
            None,
            Some("corp.com"),
            ControlPlaneRole::Developer,
        );
        ControlPlaneRoleMappingConfig {
            rules: vec![by_email, by_domain],
        }
    }

    /// Pre-existing finding: an Entra user who sets `email` to a rule's
    /// address or domain gets no role, in either issuer spelling.
    #[test]
    fn entra_email_or_domain_never_grants_a_role() {
        for iss in [ENTRA_V2, ENTRA_V1] {
            let m = email_rules(iss);
            for email in ["boss@corp.com", "staff@corp.com"] {
                assert_eq!(
                    m.resolve_role(&identity(iss, email, &[])),
                    None,
                    "{iss} {email}"
                );
            }
        }
        // Falsifier: a verified non-Entra identity still matches both rules.
        let m = email_rules("https://idp.corp");
        let boss = identity("https://idp.corp", "boss@corp.com", &[]);
        assert_eq!(m.resolve_role(&boss), Some(ControlPlaneRole::Admin));
    }

    #[test]
    fn entra_email_or_domain_rule_refused_at_startup() {
        for (email, domain) in [(Some("boss@corp.com"), None), (None, Some("corp.com"))] {
            let bad = ControlPlaneRoleMappingConfig {
                rules: vec![rule(ENTRA_V2, None, email, domain, ControlPlaneRole::Admin)],
            };
            let msg = bad.validate().unwrap_err().to_string();
            assert!(msg.contains("rule 0") && msg.contains("`group`"), "{msg}");
        }
        // Falsifier: a group rule on the same Entra issuer is valid.
        let ok = ControlPlaneRoleMappingConfig {
            rules: vec![rule(
                ENTRA_V2,
                Some("g"),
                None,
                None,
                ControlPlaneRole::Admin,
            )],
        };
        ok.validate().unwrap();
    }

    /// One email-trust rule: an unverified email selects no role, and a
    /// Google domain rule also needs `hd` naming that domain.
    #[test]
    fn unverified_email_or_missing_hd_grants_no_role() {
        let m = email_rules("https://idp.corp");
        let mut boss = identity("https://idp.corp", "boss@corp.com", &[]);
        boss.email_verified = false;
        assert_eq!(m.resolve_role(&boss), None);
        let google = "https://accounts.google.com";
        let m = email_rules(google);
        let staff = identity(google, "staff@corp.com", &[]);
        assert_eq!(m.resolve_role(&staff), None, "no hd");
        // Falsifier: the matching `hd` grants the domain rule.
        let mut staff = staff;
        staff.hosted_domain = Some("corp.com".to_string());
        assert_eq!(m.resolve_role(&staff), Some(ControlPlaneRole::Developer));
    }
}
