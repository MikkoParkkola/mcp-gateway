// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The URLs an OIDC verifier derives and trusts: the default discovery and
//! key-set locations, which URLs may be fetched at all, and the check of a
//! fetched discovery document (moved from `oidc.rs`, size ceiling).

use super::{OidcDiscoveryDocument, OidcError};

/// Derive the default JWKS URI from the issuer URL using OIDC discovery conventions.
pub(super) fn default_jwks_uri(issuer: &str) -> String {
    let base = issuer.trim_end_matches('/');
    format!("{base}/.well-known/jwks.json")
}

/// Derive the default OIDC discovery document URL from the issuer.
/// Per `OpenID Connect Discovery` §4, this is `{issuer}/.well-known/openid-configuration`.
pub(super) fn default_discovery_url(issuer: &str) -> String {
    let base = issuer.trim_end_matches('/');
    format!("{base}/.well-known/openid-configuration")
}

/// `http://` to a loopback host: never leaves the machine. Decided by the
/// classifier the cleartext backend guard uses, so the two cannot drift.
pub(super) fn is_loopback_http_url(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http" && crate::gateway::is_loopback_host(u.host_str().unwrap_or_default())
    })
}

/// A URL the gateway may fetch OIDC material from: `https://`, or `http://`
/// to a loopback host (the carve-out `allow_cleartext_credentials` makes).
fn is_secure_fetch_url(url: &str) -> bool {
    crate::gateway::auth::is_https_url(url) || is_loopback_http_url(url)
}

/// A value that is a URL but not a secure one. An issuer that is not a URL
/// at all (the gateway's own `mcp-gateway` assertions) is never fetched; only
/// its explicit `jwks_uri` is, and that is checked on its own. A malformed
/// fetch URL is left to `client_for`, which refuses it at fetch time.
pub(crate) fn is_cleartext_url(value: &str) -> bool {
    url::Url::parse(value).is_ok() && !is_secure_fetch_url(value)
}

/// Validate a fetched OIDC discovery document and extract a trusted `jwks_uri`.
///
/// Enforces the `OpenID Connect Discovery` §4.3 mix-up defense (the document's
/// `issuer` must equal the requested issuer) and rejects a non-HTTPS `jwks_uri`,
/// except a loopback one for a loopback issuer.
pub(super) fn validate_discovery_document(
    requested_issuer: &str,
    doc: OidcDiscoveryDocument,
) -> Result<String, OidcError> {
    if doc.issuer != requested_issuer {
        return Err(OidcError::IssuerMismatch {
            expected: requested_issuer.to_string(),
            actual: doc.issuer,
        });
    }
    // The document is remote input: it may keep a loopback issuer's keys on
    // loopback, but may not point an https issuer at a cleartext URL.
    let loopback_to_loopback =
        is_loopback_http_url(requested_issuer) && is_loopback_http_url(&doc.jwks_uri);
    if !crate::gateway::auth::is_https_url(&doc.jwks_uri) && !loopback_to_loopback {
        return Err(OidcError::InsecureJwksUri(doc.jwks_uri));
    }
    Ok(doc.jwks_uri)
}
