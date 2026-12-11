// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which Google account consented (OIDC Core §3.1): a Google authorize URL
//! asks for `openid` with a nonce, and the exchange's ID token is verified by
//! the shared OIDC verifier against keys named by the document bootstrap
//! pinned. Other providers are not asked for an identity.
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

use crate::config::{KeyServerOidcConfig, KeyServerProviderConfig};
use crate::key_server::TokenAgeCap;
use crate::key_server::oidc::{OidcVerifier, is_cleartext_url};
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
    /// The ID token verified; its `sub`.
    Verified(String),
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

/// The `jwks_uri` of the discovery document bootstrap accepted, when it is
/// one the OIDC verifier would fetch (https, or loopback http).
pub(super) fn jwks_uri_of(body: &str) -> Option<String> {
    let uri = serde_json::from_str::<JwksField>(body).ok()?.jwks_uri?;
    (url::Url::parse(&uri).is_ok() && !is_cleartext_url(&uri)).then_some(uri)
}

/// A one-provider verifier for a Google descriptor: its issuer, the pinned
/// keys, and its own client as the only audience. `None` for any other
/// descriptor, or one whose document named no usable keys.
pub(super) fn verifier_for(
    descriptor: &AccountDescriptor,
    jwks_uri: Option<String>,
) -> Option<OidcVerifier> {
    if !is_google(descriptor) {
        return None;
    }
    Some(OidcVerifier::new(vec![KeyServerProviderConfig {
        issuer: descriptor.issuer.clone()?,
        jwks_uri: Some(jwks_uri?),
        discovery_url: None,
        auto_discover: false,
        audiences: vec![descriptor.client_id.clone()?],
        allowed_domains: Vec::new(),
    }]))
}

/// Judge the exchange's ID token for `descriptor`. `verifier` is `None` when
/// a Google descriptor's keys could not be pinned: that refuses, it never
/// skips the check.
pub(super) async fn judge(
    descriptor: &AccountDescriptor,
    verifier: Option<&OidcVerifier>,
    body: &str,
    code_verifier: &str,
) -> ConsentIdentity {
    if !is_google(descriptor) {
        return ConsentIdentity::NotRequired;
    }
    let token = serde_json::from_str::<IdTokenField>(body)
        .ok()
        .and_then(|field| field.id_token);
    let (Some(verifier), Some(token)) = (verifier, token) else {
        return ConsentIdentity::Unverified;
    };
    // `exp` bounds the token; it was minted by the exchange just made.
    let config = KeyServerOidcConfig {
        token_age: TokenAgeCap::ExpOnly,
    };
    match verifier
        .verify_with_nonce(&token, &config, &nonce_for(code_verifier))
        .await
    {
        Ok(identity) => ConsentIdentity::Verified(identity.subject().to_owned()),
        Err(error) => {
            tracing::warn!(reason = error.reason_code(), "refused a consent ID token");
            ConsentIdentity::Unverified
        }
    }
}
