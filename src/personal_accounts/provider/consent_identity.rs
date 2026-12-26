// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which Google account consented (OIDC Core §3.1): a Google authorize URL
//! asks for `openid` with a nonce, and the exchange's ID token is checked by
//! the shared OIDC code against keys fetched through this provider's own
//! guarded transport, from the URL its pinned discovery document named.
//! Other providers are not asked for an identity.
//!
//! The nonce is derived, not stored: `BASE64URL(SHA256(DOMAIN || verifier))`
//! over the journey's sealed PKCE verifier, which the start and the callback
//! both already hold. The domain prefix keeps it distinct from the S256
//! challenge (`SHA256(verifier)`), and a 256-bit random verifier cannot be
//! recovered from either hash.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{ProviderHttp, is_https_with_host};
use crate::key_server::oidc::{ConsentClaims, verify_consent_token};
use crate::personal_accounts::config::AccountDescriptor;
use crate::personal_accounts::scope::is_google;

const NONCE_DOMAIN: &[u8] = b"mcp-gateway/consent-nonce/v1\0";

/// The sign-in's OIDC nonce, derived from its PKCE verifier (43 characters).
pub(crate) fn nonce_for(verifier: &str) -> String {
    let digest = Sha256::new()
        .chain_update(NONCE_DOMAIN)
        .chain_update(verifier.as_bytes())
        .finalize();
    URL_SAFE_NO_PAD.encode(digest)
}

/// What the exchange proved about the account that consented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConsentIdentity {
    /// Not a Google descriptor: no identity was asked for.
    NotRequired,
    /// The ID token verified; what it says.
    Verified(ConsentClaims),
    /// Missing, invalid or not this sign-in's: nothing may be saved.
    Unverified,
}

#[derive(Deserialize)]
struct JwksField {
    jwks_uri: Option<String>,
}

#[derive(Deserialize)]
struct IdTokenField {
    id_token: Option<String>,
}

/// The `jwks_uri` of the discovery document bootstrap accepted, held to the
/// same https rule as every endpoint pinned with it.
pub(super) fn jwks_uri_of(body: &str) -> Option<String> {
    let uri = serde_json::from_str::<JwksField>(body).ok()?.jwks_uri?;
    is_https_with_host(&uri).then_some(uri)
}

/// Judge the exchange's ID token for `descriptor`. A Google descriptor with
/// no pinned `jwks_uri` refuses; it never skips the check.
///
/// ponytail: one key fetch per consent, no cache; consents are rare. Cache
/// the set per account if consent volume ever makes this a cost.
pub(super) async fn judge<H: ProviderHttp>(
    http: &H,
    descriptor: &AccountDescriptor,
    jwks_uri: Option<&str>,
    body: &str,
    code_verifier: &str,
) -> ConsentIdentity {
    if !is_google(descriptor) {
        return ConsentIdentity::NotRequired;
    }
    let token = serde_json::from_str::<IdTokenField>(body)
        .ok()
        .and_then(|field| field.id_token);
    let (Some(token), Some(jwks_uri), Some(issuer), Some(client_id)) = (
        token,
        jwks_uri,
        descriptor.issuer.as_deref(),
        descriptor.client_id.as_deref(),
    ) else {
        return ConsentIdentity::Unverified;
    };
    // The guarded transport: no redirect, SSRF-checked and DNS-pinned,
    // https only, body capped.
    let keys = match http.get_metadata(jwks_uri).await {
        Ok(response) if response.status == 200 => response.body,
        _ => {
            tracing::warn!("consent ID-token keys could not be fetched");
            return ConsentIdentity::Unverified;
        }
    };
    let nonce = nonce_for(code_verifier);
    match verify_consent_token(&token, &keys, issuer, client_id, &nonce) {
        Ok(claims) => ConsentIdentity::Verified(claims),
        Err(error) => {
            tracing::warn!(reason = error.reason_code(), "refused a consent ID token");
            ConsentIdentity::Unverified
        }
    }
}
