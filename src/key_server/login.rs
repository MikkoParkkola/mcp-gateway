// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Bearer and browser-login ID-token rules, and the subject rule that binds a
//! browser login to the requester it was offered to.
//!
//! A child of `oidc.rs`, so it reuses that file's private signature, issuer,
//! expiry and age checks (`verify_signed`) without widening them.
//!
//! # Interpretations of the design
//!
//! - Domain policy is one rule for the bearer and login paths
//!   ([`MembershipError`]). Entra's `email` is unverified and user-editable
//!   ("nOAuth"), so on an Entra issuer `email` never decides: the issuer-path
//!   tenant is the boundary, and `allowed_domains` there is refused at
//!   startup. If one reaches the verifier anyway, only a `tid` equal to that
//!   tenant passes. Elsewhere `allowed_domains` needs a verified email and an
//!   exact domain match, and on Google an `hd` equal to that domain.
//! - `email_verified` counts only as the JSON boolean `true`; a string
//!   `"true"` is refused. Domains compare exactly, case included.
//! - `oid`/`tid` are kept on [`VerifiedIdentity`] only for Entra-shaped
//!   issuers, the only ones whose subject rule reads them.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{IdTokenClaims, OidcError, OidcVerifier, VerifiedIdentity, check_audience};
use crate::config::{KeyServerOidcConfig, KeyServerProviderConfig};

/// Microsoft Entra hosts, matched exactly (sovereign clouds included).
const ENTRA_HOSTS: [&str; 4] = [
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.microsoftonline.cn",
    "login.partner.microsoftonline.cn",
];

/// Microsoft Entra identifiers from a verified ID token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntraIds {
    /// Object id: the user's immutable id within the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// Tenant id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<String>,
}

/// Claims only the login leg and the Entra rule read. Raw JSON on purpose:
/// these also parse every bearer before verification, and a strictly typed
/// field would turn a claim the bearer path ignores into a parse failure.
#[derive(Debug, Default, Deserialize)]
pub(super) struct LoginClaims {
    /// `Some(Value::Null)` for an explicit `null`, so it cannot pass as absent.
    #[serde(default, deserialize_with = "present")]
    azp: Option<Value>,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default)]
    email_verified: Option<Value>,
    #[serde(default)]
    oid: Option<Value>,
    #[serde(default)]
    tid: Option<Value>,
    #[serde(default)]
    hd: Option<Value>,
}

/// A claim that is present, `null` included, is `Some`; only an absent one
/// falls back to the `default` of `None`.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// What the browser-login leg expects of its ID token, fixed when the flow
/// started.
#[derive(Debug, Clone, Copy)]
pub struct LoginExpectation<'a> {
    /// The issuer the flow was started against.
    pub issuer: &'a str,
    /// The login client id: the only acceptable `aud`, and `azp` if present.
    pub client_id: &'a str,
    /// The `nonce` the authorization request carried.
    pub nonce: &'a str,
}

/// Why a browser-login ID token was refused.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// Signature, issuer, expiry or age failed.
    #[error(transparent)]
    Oidc(#[from] OidcError),
    /// The token's issuer is not the one the flow started against.
    #[error("login token issuer does not match the flow")]
    Issuer,
    /// `aud` is not exactly the login client id.
    #[error("login token audience is not exactly the login client")]
    Audience,
    /// `azp` is present and is not the login client id.
    #[error("login token authorized party is not the login client")]
    AuthorizedParty,
    /// `nonce` is missing or differs.
    #[error("login token nonce does not match")]
    Nonce,
    /// The expected client id is not this provider's login client, or the
    /// provider has none.
    #[error("login client is not the provider's configured login client")]
    Client,
    /// The identity is outside the provider's tenant or domain allowlist.
    #[error(transparent)]
    Membership(#[from] MembershipError),
}

/// Why an identity is outside a provider's membership: the Entra issuer
/// tenant, or `allowed_domains`. Shared by the bearer and browser-login paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    /// `email_verified` is not `true` on a domain-restricted provider.
    #[error("token email is not verified")]
    EmailUnverified,
    /// Entra `tid` is not the issuer-path tenant.
    #[error("token tenant is not allowed")]
    Tenant,
    /// The email domain is not exactly one of the allowed domains.
    #[error("token email domain is not allowed")]
    DomainNotAllowed,
    /// Google: `hd` is missing or is not the domain the email matched.
    #[error("token hosted domain does not match the email domain")]
    HostedDomain,
}

/// Why a browser login does not bind to the requester.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubjectMismatch {
    /// The signed-in person is not the requester under the issuer's rule.
    #[error("the signed-in identity is not the requester")]
    Different,
    /// Entra issuer, but the requester's bearer token carried no `oid`.
    #[error("the bearer app must request the `profile` scope so its token carries `oid`")]
    RequesterLacksOid,
}

impl OidcVerifier {
    /// Verify an OIDC ID token presented as a gateway credential.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError`] if the token is invalid, expired, from an unknown
    /// issuer, signed with an unknown key, or violates audience, tenant or domain
    /// restrictions, or names a login client id in `aud` or `azp` (O8).
    pub async fn verify(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
    ) -> Result<VerifiedIdentity, OidcError> {
        let (provider, claims) = self.verify_signed(token, config).await?;
        if self.names_login_client(&claims) {
            return Err(OidcError::ReservedClient);
        }
        // For an enabled key server `audiences` is non-empty (enforced by
        // `KeyServerConfig::validate`); the guard only serves providers built
        // directly in unit tests.
        if !provider.audiences.is_empty() {
            check_audience(&claims.aud, &provider.audiences)?;
        }
        if let Err(refusal) = claims.check_membership(provider) {
            return Err(bearer_refusal(refusal, claims.email.as_deref()));
        }
        Ok(claims.into_identity())
    }

    /// Verify the ID token the browser-login leg received from the `IdP`.
    ///
    /// On top of [`OidcVerifier::verify`]'s signature, issuer, expiry and age
    /// checks: the issuer is the flow's, `expected.client_id` is the
    /// provider's configured login client, `aud` is exactly that id (a
    /// one-element array is fine), `azp` if present is that id as a string
    /// (`null` refused), `nonce` equals the expected one, and the provider's
    /// tenant and domain rule holds. The bearer `audiences` are never
    /// consulted.
    ///
    /// # Errors
    ///
    /// Returns the [`LoginError`] naming the first rule that failed.
    pub async fn verify_login(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
        expected: &LoginExpectation<'_>,
    ) -> Result<VerifiedIdentity, LoginError> {
        let (provider, claims) = self.verify_signed(token, config).await?;
        if provider.issuer != expected.issuer {
            return Err(LoginError::Issuer);
        }
        if provider.login.as_ref().map(|l| l.client_id.as_str()) != Some(expected.client_id) {
            return Err(LoginError::Client);
        }
        claims.check_login(provider, expected)?;
        Ok(claims.into_identity())
    }

    /// O8: any `aud` member, or `azp`, is some provider's login client id.
    /// Every provider counts, not only the token's own issuer.
    fn names_login_client(&self, claims: &IdTokenClaims) -> bool {
        let reserved = |v: Option<&str>| {
            v.is_some_and(|id| {
                self.providers
                    .iter()
                    .any(|p| p.login.as_ref().is_some_and(|l| l.client_id == id))
            })
        };
        let aud = match &claims.aud {
            Value::Array(members) => members.iter().any(|m| reserved(m.as_str())),
            other => reserved(other.as_str()),
        };
        aud || reserved(claims.login.azp.as_ref().and_then(Value::as_str))
    }
}

impl IdTokenClaims {
    fn into_identity(self) -> VerifiedIdentity {
        // Only the Entra subject rule reads these, so only Entra keeps them.
        let entra = entra_tenant(&self.iss).is_some();
        let keep = |v: Option<Value>| match v {
            Some(Value::String(s)) if entra => Some(s),
            _ => None,
        };
        // Evidence for the email-trust rule ([`EmailEvidence`]).
        let email_verified = self.login.email_verified == Some(Value::Bool(true));
        let hosted_domain = match self.login.hd {
            Some(Value::String(hd)) => Some(hd),
            _ => None,
        };
        VerifiedIdentity {
            entra: EntraIds {
                oid: keep(self.login.oid),
                tid: keep(self.login.tid),
            },
            subject: self.sub,
            email: self.email.unwrap_or_default(),
            name: self.name,
            groups: self.groups.unwrap_or_default(),
            issuer: self.iss,
            email_verified,
            hosted_domain,
        }
    }

    /// The login leg's own audience, `azp`, nonce and domain rules.
    fn check_login(
        &self,
        provider: &KeyServerProviderConfig,
        expected: &LoginExpectation<'_>,
    ) -> Result<(), LoginError> {
        let client = Some(expected.client_id);
        let aud = match &self.aud {
            Value::Array(members) if members.len() == 1 => members[0].as_str(),
            other => other.as_str(),
        };
        if expected.client_id.is_empty() || aud != client {
            return Err(LoginError::Audience);
        }
        if self
            .login
            .azp
            .as_ref()
            .is_some_and(|azp| azp.as_str() != client)
        {
            return Err(LoginError::AuthorizedParty);
        }
        let nonce = self.login.nonce.as_ref().and_then(Value::as_str);
        if expected.nonce.is_empty() || nonce != Some(expected.nonce) {
            return Err(LoginError::Nonce);
        }
        Ok(self.check_membership(provider)?)
    }

    /// Domain membership, shared by both paths. Entra's `email` cannot be
    /// trusted (unverified, user-editable), so it is never read there: an
    /// Entra provider restricted by domain, which startup refuses, admits
    /// only its issuer-path tenant. Any other issuer needs a verified email
    /// whose domain is listed exactly, and Google also an `hd` naming it.
    fn check_membership(&self, provider: &KeyServerProviderConfig) -> Result<(), MembershipError> {
        let allow = &provider.allowed_domains;
        if allow.is_empty() {
            return Ok(());
        }
        if let Some(tenant) = entra_tenant(&provider.issuer) {
            let same = self.login.tid.as_ref().and_then(Value::as_str) == Some(tenant);
            return same.then_some(()).ok_or(MembershipError::Tenant);
        }
        let evidence = EmailEvidence {
            issuer: &provider.issuer,
            email: self.email.as_deref().unwrap_or_default(),
            verified: self.login.email_verified == Some(Value::Bool(true)),
            hosted_domain: self.login.hd.as_ref().and_then(Value::as_str),
        };
        let domain = evidence.trusted_domain()?;
        let listed = allow.iter().any(|a| a == domain);
        listed
            .then_some(())
            .ok_or(MembershipError::DomainNotAllowed)
    }
}

/// What a token says about its email, for the one email-trust rule that
/// membership, the key-server policy engine and control-plane role mapping
/// all apply. Entra's `email` is unverified and user-editable, so it never
/// counts; elsewhere only a verified address does, and a domain decided on
/// Google also needs the Workspace `hd` to name it.
pub(crate) struct EmailEvidence<'a> {
    /// The token's issuer, as the provider configured it.
    pub(crate) issuer: &'a str,
    /// The `email` claim (empty when absent).
    pub(crate) email: &'a str,
    /// `email_verified` was the JSON boolean `true`.
    pub(crate) verified: bool,
    /// Google's `hd` claim, if any.
    pub(crate) hosted_domain: Option<&'a str>,
}

impl<'a> EmailEvidence<'a> {
    /// The address, when it may decide anything.
    pub(crate) fn trusted_email(&self) -> Result<&'a str, MembershipError> {
        let usable = self.verified && entra_tenant(self.issuer).is_none();
        usable
            .then_some(self.email)
            .ok_or(MembershipError::EmailUnverified)
    }

    /// The trusted address's domain (it needs a non-empty local part), when
    /// it may decide domain membership.
    pub(crate) fn trusted_domain(&self) -> Result<&'a str, MembershipError> {
        let parts = self.trusted_email()?.rsplit_once('@');
        let Some((_, domain)) = parts.filter(|(l, d)| !l.is_empty() && !d.is_empty()) else {
            return Err(MembershipError::DomainNotAllowed);
        };
        if is_google(self.issuer) && self.hosted_domain != Some(domain) {
            return Err(MembershipError::HostedDomain);
        }
        Ok(domain)
    }
}

impl VerifiedIdentity {
    /// This identity's [`EmailEvidence`].
    pub(crate) fn email_evidence(&self) -> EmailEvidence<'_> {
        EmailEvidence {
            issuer: &self.issuer,
            email: &self.email,
            verified: self.email_verified,
            hosted_domain: self.hosted_domain.as_deref(),
        }
    }
}

/// Google's issuer, in both spellings its ID-token documentation allows.
fn is_google(issuer: &str) -> bool {
    matches!(
        issuer,
        "https://accounts.google.com" | "accounts.google.com"
    )
}

/// Map a refusal to the bearer error. A domain refusal keeps the variant
/// that bearer callers matched before [`MembershipError`] was added, naming
/// the part after the email's last `@` as it did then.
#[allow(deprecated)]
fn bearer_refusal(refusal: MembershipError, email: Option<&str>) -> OidcError {
    if refusal != MembershipError::DomainNotAllowed {
        return OidcError::Membership(refusal);
    }
    let tail = email.unwrap_or_default().split('@').next_back();
    OidcError::DomainNotAllowed(tail.unwrap_or_default().to_string())
}

/// The tenant of a Microsoft Entra issuer, in either spelling Entra signs:
/// v2.0 `https://<entra host>/<tenant>/v2.0`, or v1
/// `https://sts.windows.net/<tenant>/`. `None` for any other issuer. Config
/// validation, membership, policy and role mapping all classify with this,
/// so they agree on what Entra is.
pub(crate) fn entra_tenant(issuer: &str) -> Option<&str> {
    let rest = issuer.strip_prefix("https://")?;
    let (authority, after) = rest.split_once('/')?;
    let candidate = match authority {
        "sts.windows.net" => after.strip_suffix('/'),
        a if ENTRA_HOSTS.contains(&a) => after.strip_suffix("/v2.0"),
        _ => None,
    }?;
    let allowed = |c: u8| c == b'-' || c == b'.' || c.is_ascii_alphanumeric();
    let well_formed = !candidate.is_empty() && candidate.bytes().all(allowed);
    well_formed.then_some(candidate)
}

/// Whether the browser-proven `login` identity is the `requester`, under the
/// rule the issuer picks (never configured).
///
/// - Default: equal `iss` and equal `sub`.
/// - Entra: equal `iss`; `tid` equal to the requester's and to the issuer
///   path tenant; equal `oid`. A requester without `oid` is refused with
///   [`SubjectMismatch::RequesterLacksOid`]; there is no fallback to `sub`.
///
/// # Errors
///
/// Returns the [`SubjectMismatch`] that applies.
pub fn match_subject(
    requester: &VerifiedIdentity,
    login: &VerifiedIdentity,
) -> Result<(), SubjectMismatch> {
    if requester.issuer != login.issuer {
        return Err(SubjectMismatch::Different);
    }
    let Some(tenant) = entra_tenant(&requester.issuer) else {
        let same = !requester.subject.is_empty() && requester.subject == login.subject;
        return same.then_some(()).ok_or(SubjectMismatch::Different);
    };
    let Some(oid) = requester.entra.oid.as_deref().filter(|o| !o.is_empty()) else {
        return Err(SubjectMismatch::RequesterLacksOid);
    };
    let in_tenant = |id: &VerifiedIdentity| id.entra.tid.as_deref() == Some(tenant);
    let same = in_tenant(requester) && in_tenant(login) && login.entra.oid.as_deref() == Some(oid);
    same.then_some(()).ok_or(SubjectMismatch::Different)
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
