// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An ID token bound to one sign-in: every check [`OidcVerifier::verify`]
//! makes, then an exact `nonce` match (OIDC Core §3.1.3.7, step 11).

use super::{OidcError, OidcVerifier, VerifiedIdentity, extract_unverified_claims};
use crate::config::KeyServerOidcConfig;

impl OidcVerifier {
    /// [`Self::verify`], refused unless the token's `nonce` is `nonce`.
    ///
    /// # Errors
    ///
    /// Any [`OidcError`] of [`Self::verify`], or
    /// [`OidcError::NonceMismatch`] for an absent or different `nonce`.
    pub(crate) async fn verify_with_nonce(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
        nonce: &str,
    ) -> Result<VerifiedIdentity, OidcError> {
        let identity = self.verify(token, config).await?;
        // `verify` has just checked the signature over these exact bytes, so
        // the claim read here is a verified one.
        let claims = extract_unverified_claims(token)?;
        if claims.nonce.as_deref() != Some(nonce) || nonce.is_empty() {
            return Err(OidcError::NonceMismatch);
        }
        Ok(identity)
    }
}
