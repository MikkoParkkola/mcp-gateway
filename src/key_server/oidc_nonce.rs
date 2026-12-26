// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A consent ID token (OIDC Core §3.1.3.7) verified against a key set the
//! caller fetched through its own guarded transport: this module's signature
//! and expiry checks, then the issuer, the consent client as the only
//! audience and as `azp` when present, a subject, and the sign-in's nonce,
//! every claim read from the verified token.

use jsonwebtoken::jwk::JwkSet;

use super::{
    IdTokenClaims, OidcError, find_key_in_jwks, identity::missing_subject, signed_unexpired_claims,
};

/// What a verified consent ID token says about the person and their login.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ConsentClaims {
    pub(crate) sub: String,
    /// Google's hosted (Workspace) domain, raw.
    pub(crate) hd: Option<serde_json::Value>,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: bool,
    /// When the person signed in, raw: `Some` whenever the token has the key.
    pub(crate) auth_time: Option<serde_json::Value>,
}

impl std::fmt::Debug for ConsentClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsentClaims").finish_non_exhaustive()
    }
}

impl IdTokenClaims {
    /// JSON `true`, or the string `"true"` some providers send.
    pub(super) fn email_is_verified(&self) -> bool {
        match &self.email_verified {
            Some(serde_json::Value::Bool(verified)) => *verified,
            Some(serde_json::Value::String(text)) => text == "true",
            _ => false,
        }
    }
}

/// The claims of a verified consent ID token, or the refusal.
///
/// # Errors
///
/// [`OidcError`] for an unreadable key set or header, an unknown key, a bad
/// signature, expiry, another issuer (Google's has two spellings), any audience but `client_id` alone,
/// another `azp`, no subject, or a `nonce` other than `nonce`.
pub(crate) fn verify_consent_token(
    token: &str,
    jwks: &str,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<ConsentClaims, OidcError> {
    let keys: JwkSet = serde_json::from_str(jwks).map_err(|_| invalid_token())?;
    let header = jsonwebtoken::decode_header(token)?;
    let kid = header.kid.clone().ok_or(OidcError::MissingKeyId)?;
    let key = find_key_in_jwks(&keys, &kid).ok_or_else(|| OidcError::UnknownKeyId(kid))?;
    let (claims, _leeway) = signed_unexpired_claims(token, &header, &key)?;
    if !crate::key_server::email_trust::names_issuer(&claims.iss, issuer) {
        return Err(OidcError::IssuerMismatch {
            expected: issuer.to_owned(),
            actual: claims.iss,
        });
    }
    // The consent client alone: a token also minted for another party is not
    // this sign-in's (OIDC Core §3.1.3.7, steps 3-5).
    let sole = match &claims.aud {
        serde_json::Value::String(aud) => aud == client_id,
        serde_json::Value::Array(auds) => {
            matches!(auds.as_slice(), [only] if only.as_str() == Some(client_id))
        }
        _ => false,
    };
    // A present `azp`, JSON null included, must name the consent client.
    let other_party = claims
        .azp
        .as_ref()
        .is_some_and(|azp| azp.as_str() != Some(client_id));
    if !sole || other_party {
        return Err(OidcError::JwtError(
            jsonwebtoken::errors::ErrorKind::InvalidAudience.into(),
        ));
    }
    if !crate::identity_grants::names_someone(&claims.iss, &claims.sub) {
        return Err(missing_subject());
    }
    let sent = claims.nonce.as_ref().and_then(serde_json::Value::as_str);
    if nonce.is_empty() || sent != Some(nonce) {
        return Err(OidcError::NonceMismatch);
    }
    Ok(ConsentClaims {
        email_verified: claims.email_is_verified(),
        sub: claims.sub,
        hd: claims.hd,
        email: claims.email,
        auth_time: claims.auth_time,
    })
}

fn invalid_token() -> OidcError {
    OidcError::JwtError(jsonwebtoken::errors::ErrorKind::InvalidToken.into())
}

/// A claim kept raw and marked present whenever the key is in the token, a
/// JSON `null` included; an absent key is `None` (via `#[serde(default)]`).
/// Lenient on type, so the shared path keeps ignoring claims it does not
/// judge.
pub(super) fn present<'de, D>(claim: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <serde_json::Value as serde::Deserialize>::deserialize(claim).map(Some)
}
