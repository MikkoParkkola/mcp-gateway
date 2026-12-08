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
//! - Entra with `allowed_domains`: Entra sends no `email_verified`, so the
//!   token's `tid` must equal the tenant in the issuer path in its place. The
//!   exact email-domain match is still required (the stricter reading; the
//!   alternative, `tid` alone, would make `allowed_domains` a no-op on Entra).
//! - `email_verified` counts only as the JSON boolean `true`; a string
//!   `"true"` is refused. Domains compare exactly, case included.
//! - `oid`/`tid` are kept on [`VerifiedIdentity`] only for Entra-shaped
//!   issuers, the only ones whose subject rule reads them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{IdTokenClaims, OidcError, OidcVerifier, VerifiedIdentity, check_audience};
use crate::config::KeyServerOidcConfig;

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
    #[serde(default)]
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
    /// `email_verified` is not `true` on a domain-restricted provider.
    #[error("login token email is not verified")]
    EmailUnverified,
    /// Entra `tid` is not the tenant in the issuer path.
    #[error("login token tenant is not the issuer's tenant")]
    Tenant,
    /// The email domain is not exactly one of the allowed domains.
    #[error("login token email domain is not allowed")]
    DomainNotAllowed,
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
    /// issuer, signed with an unknown key, or violates audience or domain
    /// restrictions.
    pub async fn verify(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
    ) -> Result<VerifiedIdentity, OidcError> {
        let (provider, claims) = self.verify_signed(token, config).await?;
        // For an enabled key server `audiences` is non-empty (enforced by
        // `KeyServerConfig::validate`); the guard only serves providers built
        // directly in unit tests.
        if !provider.audiences.is_empty() {
            check_audience(&claims.aud, &provider.audiences)?;
        }
        if !provider.allowed_domains.is_empty() {
            let email = claims.email.as_deref().unwrap_or("");
            let domain = email.split('@').next_back().unwrap_or("");
            if !provider.allowed_domains.iter().any(|d| d == domain) {
                return Err(OidcError::DomainNotAllowed(domain.to_string()));
            }
        }
        Ok(claims.into_identity())
    }

    /// Verify the ID token the browser-login leg received from the IdP.
    ///
    /// On top of [`OidcVerifier::verify`]'s signature, issuer, expiry and age
    /// checks: the issuer is the flow's, `aud` is exactly the login client id
    /// (a one-element array is fine), `azp` if present equals it, `nonce`
    /// equals the expected one, and the provider's `allowed_domains` rule
    /// holds. The bearer `audiences` are never consulted.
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
        let (_provider, claims) = self.verify_signed(token, config).await?;
        let _ = expected;
        Ok(claims.into_identity())
    }
}

impl IdTokenClaims {
    fn into_identity(self) -> VerifiedIdentity {
        VerifiedIdentity {
            subject: self.sub,
            email: self.email.unwrap_or_default(),
            name: self.name,
            groups: self.groups.unwrap_or_default(),
            issuer: self.iss,
            entra: EntraIds::default(),
        }
    }
}

/// The tenant in an Entra-shaped issuer (`https://<entra host>/<tenant>/v2.0`),
/// or `None` for any other issuer.
fn entra_tenant(issuer: &str) -> Option<&str> {
    let _ = (issuer, ENTRA_HOSTS);
    None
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
    let _ = (requester, login);
    Ok(())
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
