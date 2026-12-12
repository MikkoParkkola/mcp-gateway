// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test entry points into the verifier's claims step, so rows elsewhere in
//! the crate can drive it with plain JSON claims while `IdTokenClaims` stays
//! private to the verifier.

use super::{IdTokenClaims, OidcError, VerifiedIdentity, identity_from_claims};
use crate::config::KeyServerProviderConfig;

/// Run the claims step for `provider` over a JSON claims object.
///
/// # Panics
///
/// On a JSON object that is not a valid claims set (a broken fixture).
pub(crate) fn identity_from_claims_json(
    provider: &KeyServerProviderConfig,
    claims: serde_json::Value,
) -> Result<VerifiedIdentity, OidcError> {
    let claims: IdTokenClaims = serde_json::from_value(claims).expect("fixture claims");
    identity_from_claims(provider, claims)
}
