// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one email-trust rule. An email address decides authorization
//! (`allowed_domains`, policy `email`/`domain`, control-plane role mapping)
//! only when this rule trusts it, and every decision compares through the
//! same normalisers. The verifier applies the rule once, after a passed
//! audience check; nothing else may make an address trusted. A Google account
//! connect judges its verified claims here too ([`GoogleDomains`]).

use super::oidc::ConsentClaims;
use crate::config::{KeyServerConfig, KeyServerProviderConfig};

/// Google's ID-token issuer, in both spellings its documentation allows.
const GOOGLE_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// Google's own consumer domains: Google is the authority for these, so a
/// verified address there needs no `hd`.
const GOOGLE_CONSUMER_DOMAINS: [&str; 2] = ["gmail.com", "googlemail.com"];

/// The issuer of the gateway's own signed identity assertion.
pub(crate) const ASSERTION_ISSUER: &str = "mcp-gateway";

/// The issuer a received gateway assertion's identity carries: the assertion
/// issuer plus the signed `tenant` (the sender's login provider),
/// length-prefixed, so equal subjects at two providers stay two people and a
/// chain of gateways nests rather than loses the origin.
pub(crate) fn assertion_authority(tenant: &str) -> String {
    format!("{ASSERTION_ISSUER}:{}:{tenant}", tenant.len())
}

/// The tenant inside an [`assertion_authority`] string, or `None` for any
/// other string. Strict: the length must be written exactly as the
/// constructor writes it and name a non-blank tenant.
pub(crate) fn assertion_tenant(authority: &str) -> Option<&str> {
    let rest = authority
        .strip_prefix(ASSERTION_ISSUER)?
        .strip_prefix(':')?;
    let (len, tenant) = rest.split_once(':')?;
    (len == tenant.len().to_string() && !tenant.trim().is_empty()).then_some(tenant)
}

/// The configured provider issuer an identity's issuer came through: the
/// `mcp-gateway` entry for a received assertion, else the issuer itself.
pub(crate) fn provider_issuer(issuer: &str) -> &str {
    if assertion_tenant(issuer).is_some() {
        ASSERTION_ISSUER
    } else {
        issuer
    }
}

/// The login provider at the start of a chain of gateways: the innermost
/// tenant of nested [`assertion_authority`] strings, or `issuer` itself.
pub(crate) fn assertion_origin(issuer: &str) -> &str {
    let mut origin = issuer;
    while let Some(inner) = assertion_tenant(origin) {
        origin = inner;
    }
    origin
}

/// Whether a rule naming `rule_issuer` covers an identity with
/// `identity_issuer`: the exact issuer, or the `mcp-gateway` entry for every
/// received assertion. Policy and role mapping both judge through this.
pub(crate) fn issuer_matches(rule_issuer: &str, identity_issuer: &str) -> bool {
    identity_issuer == rule_issuer || provider_issuer(identity_issuer) == rule_issuer
}

/// Whether `issuer` is Google, whose email trust is built in (the `hd` rule)
/// rather than opted in.
pub(crate) fn is_google_issuer(issuer: &str) -> bool {
    GOOGLE_ISSUERS.contains(&issuer)
}

/// Whether a provider's email can ever be trusted: Google always (under the
/// `hd` rule), any other provider only when its config opts in.
pub(crate) fn provider_trusts_email(provider: &KeyServerProviderConfig) -> bool {
    provider.email_trusted || is_google_issuer(&provider.issuer)
}

/// What a verified token says about its email, judged by [`Self::trusted`].
pub(crate) struct EmailClaims<'a> {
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
    pub(crate) fn trusted(&self, provider: &KeyServerProviderConfig) -> Option<String> {
        let email = normalize_email(self.email?)?;
        let (_, domain) = email.split_once('@')?;
        let ok = if is_google_issuer(&provider.issuer) {
            let hosted = self.hosted_domain.and_then(normalize_domain);
            self.verified
                && (GOOGLE_CONSUMER_DOMAINS.contains(&domain) || hosted.as_deref() == Some(domain))
        } else if provider.issuer == ASSERTION_ISSUER {
            provider.email_trusted && self.marked
        } else {
            provider.email_trusted && self.verified
        };
        ok.then_some(email)
    }
}

/// The domains an account connect at Google is held to: every Google entry of
/// an enabled key server that lists `allowed_domains`. Google's issuer has two
/// spellings, so there can be two entries; a domain either one lists will do.
/// No such entry means no restriction.
#[derive(Clone, Default)]
pub(crate) struct GoogleDomains(Vec<KeyServerProviderConfig>);

impl GoogleDomains {
    pub(crate) fn of(config: &KeyServerConfig) -> Self {
        let listed = config
            .oidc
            .iter()
            .filter(|_| config.enabled)
            .filter(|entry| is_google_issuer(&entry.issuer) && !entry.allowed_domains.is_empty());
        Self(listed.cloned().collect())
    }

    pub(crate) fn restricted(&self) -> bool {
        !self.0.is_empty()
    }

    /// Whether the account that consented is in a listed domain. `hd` decides
    /// when Google sends it. Without it only a verified address in Google's
    /// own consumer domains counts: anyone can open a personal Google account
    /// under an outside address.
    pub(crate) fn admit(&self, claims: &ConsentClaims) -> bool {
        let in_listed = |entry: &KeyServerProviderConfig| {
            let domain = if let Some(hd) = &claims.hd {
                hd.as_str().and_then(normalize_domain)
            } else {
                let address = EmailClaims {
                    email: claims.email.as_deref(),
                    verified: claims.email_verified,
                    hosted_domain: None,
                    marked: false,
                };
                let trusted = address.trusted(entry);
                trusted.as_deref().and_then(domain_of).map(str::to_owned)
            };
            domain.is_some_and(|got| lists_domain(entry, &got))
        };
        !self.restricted() || self.0.iter().any(in_listed)
    }
}

/// Whether `provider` lists the normalised `domain` in `allowed_domains`.
pub(super) fn lists_domain(provider: &KeyServerProviderConfig, domain: &str) -> bool {
    let mut listed = provider.allowed_domains.iter();
    listed.any(|want| normalize_domain(want).as_deref() == Some(domain))
}

/// Whether an ID token's `iss` names the pinned `issuer`: exactly, or for
/// Google in either spelling its documentation allows.
pub(super) fn names_issuer(iss: &str, issuer: &str) -> bool {
    iss == issuer || (is_google_issuer(issuer) && is_google_issuer(iss))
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
