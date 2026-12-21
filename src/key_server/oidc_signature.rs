// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The step that checks an id token's signature and expiry (moved from
//! `oidc.rs`, size ceiling).

use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use tracing::warn;

use super::{IdTokenClaims, OidcError};

/// An id token's claims once its signature verifies under `key` and it has
/// not expired, with the clock leeway that expiry judgement allowed.
///
/// The audience is left to the caller, which accepts a string or a list and
/// names the mismatch. jsonwebtoken judges no time claim: it would read the
/// clock and panic before 1970, so `exp` is judged here on one
/// clock sample instead; `nbf` is not checked.
pub(super) fn signed_unexpired_claims(
    token: &str,
    header: &Header,
    key: &DecodingKey,
) -> Result<(IdTokenClaims, u64), OidcError> {
    let mut rules = build_validation(header);
    rules.validate_aud = false;
    rules.validate_exp = false;
    rules.validate_nbf = false;
    let claims = jsonwebtoken::decode::<IdTokenClaims>(token, key, &rules)?.claims;
    let window = crate::clock::jwt_window(
        crate::clock::JwtClaimTime::At(claims.exp),
        crate::clock::JwtClaimTime::Absent,
        rules.leeway,
    );
    if window == crate::clock::Validity::Expired {
        return Err(expired_signature());
    }
    Ok((claims, rules.leeway))
}

/// The refusal jsonwebtoken gave an expired token, also given when the clock
/// reads before 1970 and a token's age cannot be judged.
pub(super) fn expired_signature() -> OidcError {
    OidcError::JwtError(jsonwebtoken::errors::ErrorKind::ExpiredSignature.into())
}

/// Build a [`Validation`] from the JWT header algorithm.
pub(super) fn build_validation(header: &Header) -> Validation {
    let alg = match header.alg {
        Algorithm::RS256 => Algorithm::RS256,
        Algorithm::RS384 => Algorithm::RS384,
        Algorithm::RS512 => Algorithm::RS512,
        Algorithm::ES256 => Algorithm::ES256,
        Algorithm::ES384 => Algorithm::ES384,
        other => {
            warn!(alg = ?other, "Unsupported JWT algorithm, defaulting to RS256");
            Algorithm::RS256
        }
    };

    let mut v = Validation::new(alg);
    v.leeway = 60; // 60-second clock skew tolerance
    v
}
