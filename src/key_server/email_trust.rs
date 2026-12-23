// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one email-trust rule, and the address and domain normalisers every
//! email decision compares through.

use super::IdTokenClaims;
use crate::config::KeyServerProviderConfig;

/// Google's ID-token issuer, in both spellings its documentation allows.
const GOOGLE_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// Whether `issuer` is Google, whose email trust is built in (the `hd` rule)
/// rather than opted in.
pub(crate) fn is_google_issuer(issuer: &str) -> bool {
    GOOGLE_ISSUERS.contains(&issuer)
}

/// Google's own consumer domains: Google is the authority for these, so a
/// verified address there needs no `hd`.
const GOOGLE_CONSUMER_DOMAINS: [&str; 2] = ["gmail.com", "googlemail.com"];

/// The one email-trust rule. The address counts, normalised, only when:
/// - Google issued it: verified, and `hd` names its domain (or the domain is
///   Google's own consumer domain). Built in; the opt-in neither grants nor
///   waives this.
/// - the gateway's own signed assertion carries it: the provider opts in and
///   the sender marked the address trusted.
/// - any other provider issued it: the provider opts in (`email_trusted`) and
///   marked it verified.
///
/// Callers apply it only after a passed audience check.
pub(super) fn trusted_email(
    provider: &KeyServerProviderConfig,
    claims: &IdTokenClaims,
) -> Option<String> {
    let email = normalize_email(claims.email.as_deref()?)?;
    let (_, domain) = email.split_once('@')?;
    let verified = is_true(claims.email_verified.as_ref());
    let issuer = provider.issuer.as_str();
    let trusted = if is_google_issuer(issuer) {
        let hd = claims.hd.as_ref().and_then(serde_json::Value::as_str);
        let hosted = hd.and_then(normalize_domain);
        verified && (GOOGLE_CONSUMER_DOMAINS.contains(&domain) || hosted.as_deref() == Some(domain))
    } else if issuer == crate::identity_propagation::SignedAssertionStrategy::ISSUER {
        provider.email_trusted && claims.email_trusted == Some(serde_json::Value::Bool(true))
    } else {
        provider.email_trusted && verified
    };
    trusted.then_some(email)
}

/// `email_verified` counts only as JSON `true` or the string `"true"`.
fn is_true(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => s == "true",
        _ => false,
    }
}

/// The one domain normaliser, for addresses, `hd` and rule criteria: one
/// trailing dot dropped, then non-empty DNS labels (ASCII letters, digits,
/// inner hyphens, at most 63 bytes each, 253 in all), lowercased. `None` for
/// anything else, which then never matches.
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
