// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one email-trust rule. An email address decides authorization
//! (`allowed_domains`, policy `email`/`domain`, control-plane role mapping)
//! only when this rule trusts it, and every decision compares through the
//! same normalisers. The verifier applies the rule once, after a passed
//! audience check; nothing else may make an address trusted.
//!
//! The rule itself is [`gateway_access::identity::trust_email`], which is
//! proved (ADR-036). This module gives it the facts and normalises addresses.

use gateway_access::identity::{EmailFacts, TrustedEmail, restore_trusted_email, trust_email};

use crate::config::KeyServerProviderConfig;

/// Whether `issuer` is Google, whose email trust is built in (the `hd` rule)
/// rather than opted in.
pub(crate) fn is_google_issuer(issuer: &str) -> bool {
    gateway_access::identity::is_google_issuer(issuer)
}

/// Whether a provider's email can ever be trusted: Google always (under the
/// `hd` rule), any other provider only when its config opts in.
pub(crate) fn provider_trusts_email(provider: &KeyServerProviderConfig) -> bool {
    provider.email_trusted || is_google_issuer(&provider.issuer)
}

/// What a verified token says about its email, judged by [`Self::trusted`].
pub(crate) struct EmailClaims<'a> {
    /// The token's audience was checked against a configured one. Without
    /// that nothing proves whom the token was for, so no address is trusted.
    pub(crate) audience_checked: bool,
    /// The `email` claim.
    pub(crate) email: Option<&'a str>,
    /// `email_verified` counted as true (JSON `true` or `"true"`).
    pub(crate) verified: bool,
    /// Google's `hd` (Workspace domain) claim.
    pub(crate) hosted_domain: Option<&'a str>,
    /// The gateway assertion's `email_trusted` mark, as JSON `true`.
    pub(crate) marked: bool,
}

impl EmailClaims<'_> {
    /// The normalised address `provider`'s token may decide with, or `None`:
    /// - Google: verified, and `hd` names its domain (or it is a Google
    ///   consumer domain). The opt-in neither grants nor waives this.
    /// - The gateway's own assertion: the provider opts in and the sender
    ///   marked the address trusted.
    /// - Any other provider: it opts in, and marked the address verified.
    pub(crate) fn trusted(&self, provider: &KeyServerProviderConfig) -> Option<TrustedEmail> {
        let address = normalize_email(self.email?)?;
        let domain = domain_of(&address)?.to_owned();
        let hosted = self.hosted_domain.and_then(normalize_domain);
        let facts = EmailFacts {
            issuer: &provider.issuer,
            audience_checked: self.audience_checked,
            opted_in: provider.email_trusted,
            verified: self.verified,
            marked: self.marked,
            hosted_domain: hosted.as_deref(),
        };
        #[cfg(test)]
        let before = crate::access_oracle::trusted_email(self, provider);
        let trusted = trust_email(&facts, address, domain);
        #[cfg(test)]
        crate::access_oracle::same(
            "email",
            &trusted.as_ref().map(TrustedEmail::address),
            &before.as_deref(),
        );
        trusted
    }
}

/// An address this rule accepted before, read back from the gateway's own
/// event store. `None` when what the store holds is not an address.
pub(super) fn stored(address: String) -> Option<TrustedEmail> {
    let domain = domain_of(&address)?.to_owned();
    restore_trusted_email(address, domain)
}

/// An address for the crate's own tests, trusted as a verified one from an
/// opted-in provider is.
#[cfg(test)]
pub(crate) fn trusted_for_test(raw: &str) -> Option<TrustedEmail> {
    let address = normalize_email(raw)?;
    let domain = domain_of(&address)?.to_owned();
    let facts = EmailFacts {
        issuer: "https://idp.invalid",
        audience_checked: true,
        opted_in: true,
        verified: true,
        marked: false,
        hosted_domain: None,
    };
    trust_email(&facts, address, domain)
}

/// The one domain normaliser, for addresses, `hd`, rule criteria and
/// `allowed_domains`: one trailing dot dropped, then non-empty DNS labels
/// (ASCII letters, digits, inner hyphens; at most 63 bytes each and 253 in
/// all), lowercased. `None` for anything else, which then never matches.
pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let domain = raw.strip_suffix('.').unwrap_or(raw);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let ok = domain.len() <= 253 && domain.split('.').all(label_ok);
    ok.then(|| domain.to_ascii_lowercase())
}

/// The one address normaliser: exactly one `@`, a non-empty local part of
/// printable ASCII kept verbatim (no whitespace or control characters), and
/// a domain [`normalize_domain`] accepts. `None` for anything else.
pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let (local, domain) = raw.split_once('@')?;
    let local_ok = !local.is_empty() && local.bytes().all(|b| b.is_ascii_graphic() && b != b'@');
    let domain = normalize_domain(domain)?;
    local_ok.then(|| format!("{local}@{domain}"))
}

/// The address's domain, when [`normalize_email`] accepts it.
pub(crate) fn domain_of(normalized: &str) -> Option<&str> {
    normalized.split_once('@').map(|(_, domain)| domain)
}

/// What an identity rule asks of one part: nothing, a normalised value, or a
/// value no address can have.
fn wanted(asked: bool, value: Option<&str>) -> gateway_access::identity::Wanted<'_> {
    use gateway_access::identity::Wanted;
    match value {
        _ if !asked => Wanted::NotAsked,
        Some(value) => Wanted::Is(value),
        None => Wanted::Unusable,
    }
}

/// One identity rule of the configuration, its address and domain normalised
/// once: what the key server's policies and the role mapping both match on.
pub(crate) struct RuleAsks<'a> {
    issuer: &'a str,
    group: gateway_access::identity::Wanted<'a>,
    email: (bool, Option<String>),
    domain: (bool, Option<String>),
}

impl<'a> RuleAsks<'a> {
    pub(crate) fn new(
        issuer: &'a str,
        group: gateway_access::identity::Wanted<'a>,
        email: Option<&str>,
        domain: Option<&str>,
    ) -> Self {
        Self {
            issuer,
            group,
            email: (email.is_some(), email.and_then(normalize_email)),
            domain: (domain.is_some(), domain.and_then(normalize_domain)),
        }
    }

    fn rule(&self) -> gateway_access::identity::IdentityRule<'_> {
        gateway_access::identity::IdentityRule {
            issuer: self.issuer,
            group: self.group,
            email: wanted(self.email.0, self.email.1.as_deref()),
            domain: wanted(self.domain.0, self.domain.1.as_deref()),
        }
    }
}

/// Which of `rules` applies to `identity`: the first that matches, unless one
/// before it needs an address the identity has no trusted one for.
pub(crate) fn choose_rule(
    rules: &[RuleAsks<'_>],
    identity: &super::oidc::VerifiedIdentity,
) -> gateway_access::identity::RuleChoice {
    let rules: Vec<_> = rules.iter().map(RuleAsks::rule).collect();
    gateway_access::identity::choose_rule(&rules, &identity.as_rules_see_it())
}
