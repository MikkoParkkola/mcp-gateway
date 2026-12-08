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
//! - Tenant and domain policy is one rule for the bearer and login paths
//!   ([`MembershipError`]). Entra's `email` is unverified and user-editable
//!   ("nOAuth"), so on an Entra issuer `email` never decides: `tid` must be
//!   the issuer-path tenant and listed in `allowed_tenants`, and
//!   `allowed_domains` is not read. Elsewhere `allowed_domains` needs a
//!   verified email and an exact domain match.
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

/// Why an identity is outside a provider's `allowed_tenants` or
/// `allowed_domains`. Shared by the bearer and browser-login paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    /// `email_verified` is not `true` on a domain-restricted provider.
    #[error("token email is not verified")]
    EmailUnverified,
    /// Entra `tid` is not an allowed tenant.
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
        claims.check_membership(provider)?;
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

    /// `allowed_tenants` and `allowed_domains`, one rule for both paths.
    /// Entra's `email` is unverified and user-editable, so on Entra only `tid`
    /// decides: it must be the issuer-path tenant and listed. Elsewhere a
    /// verified email in an exactly matching domain decides.
    fn check_membership(&self, provider: &KeyServerProviderConfig) -> Result<(), MembershipError> {
        if let Some(tenant) = entra_tenant(&provider.issuer) {
            if provider.allowed_tenants.is_empty() && provider.allowed_domains.is_empty() {
                return Ok(());
            }
            // Domains without tenants is refused at startup; here it admits nobody.
            let tid = self.login.tid.as_ref().and_then(Value::as_str);
            let listed = |t: &str| provider.allowed_tenants.iter().any(|a| a == t);
            let ok = tid.is_some_and(|t| t == tenant && listed(t));
            return ok.then_some(()).ok_or(MembershipError::Tenant);
        }
        if provider.allowed_domains.is_empty() {
            return Ok(());
        }
        if self.login.email_verified != Some(Value::Bool(true)) {
            return Err(MembershipError::EmailUnverified);
        }
        let domain = self
            .email
            .as_deref()
            .and_then(|email| email.rsplit_once('@'))
            .filter(|(local, _)| !local.is_empty())
            .map(|(_, domain)| domain);
        let allowed = domain.is_some_and(|d| provider.allowed_domains.iter().any(|a| a == d));
        allowed
            .then_some(())
            .ok_or(MembershipError::DomainNotAllowed)
    }
}

/// The tenant in an Entra-shaped issuer (`https://<entra host>/<tenant>/v2.0`),
/// or `None` for any other issuer. Config validation reads it too, so the
/// startup tenant rules and the runtime ones agree on what Entra is.
pub(crate) fn entra_tenant(issuer: &str) -> Option<&str> {
    let (host, path) = issuer.strip_prefix("https://")?.split_once('/')?;
    let tenant = path.strip_suffix("/v2.0")?;
    let tenant_ok = !tenant.is_empty()
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    (ENTRA_HOSTS.contains(&host) && tenant_ok).then_some(tenant)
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
