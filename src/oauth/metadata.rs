// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAuth Metadata Discovery
//!
//! Implements RFC 8414 (OAuth Authorization Server Metadata) and
//! RFC 9728 (OAuth Protected Resource Metadata). The related resource
//! indicator this metadata feeds (RFC 8707) is applied in the OAuth client.

use reqwest::Client;
use serde::{Deserialize, Deserializer, Serialize};
use tracing::info;
use url::Url;

use crate::security::safe_reqwest_message;
use crate::{Error, Result};

/// OAuth Authorization Server Metadata (RFC 8414)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    /// Authorization server issuer URL
    pub issuer: String,

    /// Authorization endpoint URL
    pub authorization_endpoint: String,

    /// Token endpoint URL
    pub token_endpoint: String,

    /// Token revocation endpoint (optional)
    #[serde(default)]
    pub revocation_endpoint: Option<String>,

    /// Userinfo endpoint (optional)
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,

    /// Dynamic client registration endpoint (optional)
    #[serde(default)]
    pub registration_endpoint: Option<String>,

    /// Supported grant types
    #[serde(default)]
    pub grant_types_supported: Vec<String>,

    /// Supported response types
    #[serde(default)]
    pub response_types_supported: Vec<String>,

    /// Supported scopes (may be string or array due to implementation bugs)
    #[serde(default, deserialize_with = "deserialize_scopes")]
    pub scopes_supported: Vec<String>,

    /// Supported token endpoint auth methods
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,

    /// Supported PKCE code challenge methods
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// OAuth 2.0 Protected Resource Metadata (RFC 9728)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    /// Protected resource identifier
    pub resource: String,

    /// Authorization servers that can issue tokens for this resource.
    /// Omitted from serialized metadata when empty (RFC 9728 §3.2: parameters
    /// with zero values are omitted rather than sent as `[]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,

    /// Supported bearer token methods. Omitted when empty (RFC 9728 §3.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bearer_methods_supported: Vec<String>,

    /// Supported scopes (may be string or array due to implementation bugs).
    /// Omitted when empty (RFC 9728 §3.2).
    #[serde(
        default,
        deserialize_with = "deserialize_scopes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub scopes_supported: Vec<String>,
}

/// Deserialize scopes that may be either a string or array
/// Some implementations (like Beeper) incorrectly return `"read write"` instead of `["read", "write"]`
fn deserialize_scopes<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        String(String),
        Vec(Vec<String>),
    }

    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::String(s) => Ok(s.split_whitespace().map(String::from).collect()),
        StringOrVec::Vec(v) => Ok(v),
    }
}

/// Where the issuer string handed to [`AuthorizationServerMetadata::discover`]
/// came from, which decides how exactly the response is held to it.
///
/// The distinction is the whole point: one of these strings is the server's
/// own spelling of its identity, the other is one this gateway made up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerSource {
    /// Published by the resource server in its protected-resource metadata.
    /// The server chose every character, so RFC 8414 s3.3's "identical" is
    /// compared literally, with one exception: two bare origins (scheme and
    /// authority only) that differ by a single trailing slash match, in either
    /// direction. A path-bearing issuer must match exactly.
    Advertised,
    /// Synthesised here by [`base_url`] from the resource URL: scheme, host
    /// and port, no path and never a trailing slash. Nothing in it reflects
    /// what the authorization server calls itself, so a trailing slash in the
    /// response is tolerated.
    Origin,
}

impl AuthorizationServerMetadata {
    /// Discover authorization server metadata from a base URL
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata endpoint is unreachable or returns invalid data.
    pub async fn discover(client: &Client, base_url: &str, source: IssuerSource) -> Result<Self> {
        let url = well_known_url(base_url, "oauth-authorization-server")?;
        info!(url = %url, "Discovering OAuth authorization server metadata");

        let response = client.get(&url).send().await.map_err(|e| {
            crate::security::http_diagnostics::oauth_request_error(
                "Failed to fetch OAuth metadata",
                &e,
            )
        })?;

        if !response.status().is_success() {
            return Err(Error::OAuth(format!(
                "OAuth metadata discovery failed: HTTP {}",
                response.status()
            )));
        }

        let metadata: Self = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message("Failed to parse OAuth metadata", &e))
        })?;

        // RFC 8414 s3.3: the issuer in the response must match the one the
        // well-known URI was built from. Without this the response body
        // chooses its own identity, and every credential this gateway files
        // under a discovered issuer could be claimed by whichever server
        // answers the request.
        //
        // How exactly depends on who wrote the string being matched against,
        // which is what `source` records. An advertised identifier is the
        // server's own spelling, so it is compared literally, with one
        // deliberate deviation from RFC 8414 s3.3's "identical": two
        // origin-only identifiers (see `same_origin_issuer`) that differ only
        // by one trailing slash match, in either direction. Google advertises
        // `https://accounts.google.com/` and publishes metadata saying
        // `https://accounts.google.com`. The deviation is safe because both
        // strings then have the identical scheme and authority, so the
        // well-known URL fetched is identical and no other server can answer.
        // Anything with a path stays literal. A synthesised origin is ours --
        // `scheme://host[:port]`, never slash-terminated -- and carries none of
        // the server's spelling, so a trailing slash in the response is
        // tolerated there rather than locking out every server that publishes
        // one, Auth0 among them.
        let issuer_matches = match source {
            IssuerSource::Advertised => {
                metadata.issuer == base_url || same_origin_issuer(&metadata.issuer, base_url)
            }
            // Only the response side is trimmed. `base_url()` never produces a
            // trailing slash, so trimming it too would be a normalisation with
            // nothing to normalise -- and would quietly restore the both-sides
            // comparison for any future caller that passed a slash-terminated
            // string as an origin.
            IssuerSource::Origin => metadata.issuer.trim_end_matches('/') == base_url,
        };
        if !issuer_matches {
            return Err(Error::OAuth(format!(
                "OAuth metadata issuer mismatch: discovered at {base_url}, metadata claims {}",
                metadata.issuer
            )));
        }

        let issuer = &metadata.issuer;
        info!(issuer = %issuer, "Discovered authorization server");
        Ok(metadata)
    }

    /// Check if PKCE is supported (S256 method)
    #[must_use]
    pub fn supports_pkce(&self) -> bool {
        self.code_challenge_methods_supported
            .contains(&"S256".to_string())
    }

    /// This document, or a refusal when it does not announce S256, as MCP
    /// 2025-11-25 (basic/authorization) requires of a client. `name` is the
    /// backend or account signing in. For a new sign-in only: a renewal
    /// carries no challenge and must not ask.
    pub(crate) fn require_s256(&self, name: &str) -> Result<&Self> {
        if self.supports_pkce() {
            return Ok(self);
        }
        Err(Error::OAuth(format!(
            "'{name}' cannot sign in: its sign-in server does not announce S256 (PKCE). \
             Ask that server's operator to support S256, then list it in \
             code_challenge_methods_supported in its OAuth metadata"
        )))
    }
}

impl ProtectedResourceMetadata {
    /// Discover protected resource metadata from a base URL
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata endpoint is unreachable or returns invalid data.
    pub async fn discover(client: &Client, base_url: &str) -> Result<Self> {
        let url = well_known_url(base_url, "oauth-protected-resource")?;
        info!(url = %url, "Discovering OAuth protected resource metadata");

        let response = client.get(&url).send().await.map_err(|e| {
            crate::security::http_diagnostics::oauth_request_error(
                "Failed to fetch protected resource metadata",
                &e,
            )
        })?;

        if !response.status().is_success() {
            return Err(Error::OAuth(format!(
                "Protected resource metadata discovery failed: HTTP {}",
                response.status()
            )));
        }

        let metadata: Self = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message(
                "Failed to parse protected resource metadata",
                &e,
            ))
        })?;

        info!(resource = %metadata.resource, "Discovered protected resource");
        Ok(metadata)
    }

    /// Get the first authorization server URL
    pub fn authorization_server(&self) -> Option<&str> {
        self.authorization_servers
            .first()
            .map(std::string::String::as_str)
    }
}

/// Whether two issuer strings are the same origin-only identifier, spelled with
/// and without one trailing slash.
///
/// Judged on the raw strings, never parsed: at most one trailing `/` comes off
/// each, what remains must be `scheme://authority` with nothing after the
/// authority (no `/`, `\`, `?`, `#`) and no userinfo (`@`), no whitespace or
/// control character anywhere, and a scheme in RFC 3986's grammar; the two must
/// then be byte-identical. No case folding, default-port folding or
/// percent-decoding: any other difference is a mismatch.
fn same_origin_issuer(a: &str, b: &str) -> bool {
    fn origin_only(s: &str) -> Option<&str> {
        let s = s.strip_suffix('/').unwrap_or(s);
        let (scheme, authority) = s.split_once("://")?;
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        let plain = scheme_ok
            && !authority.is_empty()
            && !authority.contains(['/', '\\', '?', '#', '@'])
            && !s.contains(|c: char| c.is_whitespace() || c.is_control());
        plain.then_some(s)
    }
    matches!((origin_only(a), origin_only(b)), (Some(x), Some(y)) if x == y)
}

/// Extract the base URL (scheme + host + port) from a full URL
pub fn base_url(url: &str) -> Result<String> {
    let parsed = Url::parse(url).map_err(|e| Error::OAuth(format!("Invalid URL: {e}")))?;

    let mut base = format!(
        "{}://{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or("localhost")
    );

    if let Some(port) = parsed.port() {
        use std::fmt::Write;
        let _ = write!(base, ":{port}");
    }

    Ok(base)
}

/// Build an RFC 8414 / RFC 9728 well-known metadata URL.
///
/// The `.well-known/<suffix>` segment is inserted **between the authority and
/// the issuer/resource path** (if any), not appended after the path. Per
/// RFC 8414 §3.1, for an issuer `https://host/auth/public` the authorization
/// server metadata lives at
/// `https://host/.well-known/oauth-authorization-server/auth/public`, NOT at
/// `https://host/auth/public/.well-known/oauth-authorization-server`.
///
/// When the input has no path component (or just `/`), this reduces to the
/// common `https://host/.well-known/<suffix>` form.
///
/// # Errors
///
/// Returns an error if `input` is not a valid absolute URL.
pub fn well_known_url(input: &str, suffix: &str) -> Result<String> {
    let parsed = Url::parse(input).map_err(|e| Error::OAuth(format!("Invalid URL: {e}")))?;
    let authority = base_url(input)?;
    let path = parsed.path().trim_end_matches('/');
    Ok(format!("{authority}/.well-known/{suffix}{path}"))
}

#[cfg(tp5)]
#[cfg(test)]
mod issuer_tests;

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // well_known_url — RFC 8414 §3.1 path-aware construction (issue #346)
    // =========================================================================

    /// Serve one canned authorization-server metadata document, and return
    /// the base URL it is reachable at.
    async fn serve_metadata(issuer_claimed: &str) -> String {
        use axum::{Router, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = serde_json::json!({
            "issuer": issuer_claimed,
            "authorization_endpoint": format!("{issuer_claimed}/authorize"),
            "token_endpoint": format!("{issuer_claimed}/token"),
        });
        let app = Router::new().route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn discovery_refuses_metadata_claiming_another_issuer() {
        // RFC 8414 s3.3. Without this the response body names its own issuer,
        // and anything keyed by the discovered issuer -- persisted tokens and
        // registered client ids -- can be claimed by whichever server answers.
        let base = serve_metadata("https://someone-elses-as.invalid-test").await;
        let err =
            AuthorizationServerMetadata::discover(&Client::new(), &base, IssuerSource::Origin)
                .await
                .expect_err("metadata naming a different issuer must be refused");
        assert!(
            err.to_string().contains("issuer mismatch"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn discovery_accepts_metadata_naming_the_issuer_it_was_found_at() {
        let (listener, base) = bound_base().await;
        let served = serve_metadata_at(listener, &base).await;
        let meta =
            AuthorizationServerMetadata::discover(&Client::new(), &served, IssuerSource::Origin)
                .await
                .expect("matching issuer is accepted");
        assert_eq!(meta.issuer, served);
    }

    /// Bind an ephemeral port and keep it, so the base URL is known before
    /// serving and no parallel test can take the port in between (MIK-7984).
    async fn bound_base() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        (listener, base)
    }

    /// A failed discovery fetch names its category, never reqwest's Display,
    /// which carries the request URL and any credential a redirect put in it.
    #[tokio::test]
    async fn a_failed_discovery_fetch_does_not_echo_the_url() {
        // Bound for the whole test but never listening: a connection is
        // refused, and no parallel test can bind the port in between (MIK-7984).
        // macOS drops the connection attempt instead, so there it times out.
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let base = format!("http://{}", closed.local_addr().unwrap());
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let server = AuthorizationServerMetadata::discover(&client, &base, IssuerSource::Origin)
            .await
            .expect_err("nothing listens");
        let resource = ProtectedResourceMetadata::discover(&client, &base)
            .await
            .expect_err("nothing listens");
        let authority = base.trim_start_matches("http://");
        for error in [server, resource] {
            let text = error.to_string();
            assert!(!text.contains(authority), "the URL is echoed: {text}");
            let category = if cfg!(target_os = "macos") {
                ": timeout"
            } else {
                ": connection failed"
            };
            assert!(text.ends_with(category), "{text}");
        }
    }

    /// A discovery document that is not JSON names the category too: reqwest
    /// attaches the request URL to a decode error as well as to a send error.
    #[tokio::test]
    async fn an_unparsable_discovery_document_does_not_echo_the_url() {
        use axum::{Router, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let app = Router::new().fallback(get(|| async { "not json" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = format!("http://{authority}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let server = AuthorizationServerMetadata::discover(&client, &base, IssuerSource::Origin)
            .await
            .expect_err("the body is not JSON");
        let resource = ProtectedResourceMetadata::discover(&client, &base)
            .await
            .expect_err("the body is not JSON");
        for error in [server, resource] {
            let text = error.to_string();
            assert!(!text.contains(&authority), "the URL is echoed: {text}");
            assert!(text.ends_with(": response parse failed"), "{text}");
        }
    }

    #[tokio::test]
    async fn the_origin_fallback_tolerates_a_trailing_slash() {
        // Same response, different question: here the gateway synthesised the
        // string from the resource URL and it never carries a slash, so a
        // server publishing one -- Auth0's shape -- stays reachable.
        let (listener, base) = bound_base().await;
        let served = serve_metadata_at(listener, &format!("{base}/")).await;
        let meta =
            AuthorizationServerMetadata::discover(&Client::new(), &served, IssuerSource::Origin)
                .await
                .expect("the origin fallback tolerates a trailing slash");
        assert_eq!(meta.issuer, format!("{served}/"));
    }

    /// Serve metadata on `listener`, claiming `issuer_claimed`. Serving
    /// address and claimed identity are separate parameters so a test can make
    /// them differ by exactly one character.
    async fn serve_metadata_at(listener: tokio::net::TcpListener, issuer_claimed: &str) -> String {
        use axum::{Router, routing::get};
        let base = format!("http://{}", listener.local_addr().unwrap());
        let issuer = issuer_claimed.to_string();
        let body = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
        });
        let app = Router::new().route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    #[test]
    fn well_known_url_inserts_between_authority_and_path() {
        // The #346 case: issuer with a path. The .well-known segment must go
        // between host and path, not after it.
        let got = well_known_url(
            "https://mcp.kapa.ai/auth/public",
            "oauth-authorization-server",
        )
        .unwrap();
        assert_eq!(
            got,
            "https://mcp.kapa.ai/.well-known/oauth-authorization-server/auth/public"
        );
    }

    #[test]
    fn well_known_url_no_path_is_plain_wellknown() {
        let got = well_known_url("https://auth.example.com", "oauth-authorization-server").unwrap();
        assert_eq!(
            got,
            "https://auth.example.com/.well-known/oauth-authorization-server"
        );
    }

    #[test]
    fn well_known_url_trailing_slash_and_port_and_resource() {
        assert_eq!(
            well_known_url("https://host/", "oauth-protected-resource").unwrap(),
            "https://host/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            well_known_url("https://host:8443/deep/path/", "oauth-protected-resource").unwrap(),
            "https://host:8443/.well-known/oauth-protected-resource/deep/path"
        );
    }

    #[test]
    fn well_known_url_rejects_invalid() {
        assert!(well_known_url("not a url", "oauth-authorization-server").is_err());
    }

    // =========================================================================
    // deserialize_scopes
    // =========================================================================

    #[test]
    fn test_deserialize_scopes_array() {
        let json = r#"{"resource": "http://localhost", "scopes_supported": ["read", "write"]}"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.scopes_supported, vec!["read", "write"]);
    }

    #[test]
    fn test_deserialize_scopes_string() {
        // Some implementations incorrectly return scopes as space-separated string
        let json = r#"{"resource": "http://localhost", "scopes_supported": "read write"}"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.scopes_supported, vec!["read", "write"]);
    }

    #[test]
    fn deserialize_scopes_empty_array() {
        let json = r#"{"resource": "http://localhost", "scopes_supported": []}"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert!(meta.scopes_supported.is_empty());
    }

    #[test]
    fn deserialize_scopes_missing_field() {
        let json = r#"{"resource": "http://localhost"}"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert!(meta.scopes_supported.is_empty());
    }

    #[test]
    fn deserialize_scopes_single_string() {
        let json = r#"{"resource": "http://localhost", "scopes_supported": "read"}"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.scopes_supported, vec!["read"]);
    }

    // =========================================================================
    // base_url extraction
    // =========================================================================

    #[test]
    fn test_base_url_extraction() {
        assert_eq!(
            base_url("http://localhost:8080/api/v1").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            base_url("https://example.com/path").unwrap(),
            "https://example.com"
        );
    }

    #[test]
    fn base_url_strips_path_and_query() {
        assert_eq!(
            base_url("https://api.example.com/v1/auth?foo=bar").unwrap(),
            "https://api.example.com"
        );
    }

    #[test]
    fn base_url_preserves_port() {
        assert_eq!(
            base_url("http://127.0.0.1:3000/endpoint").unwrap(),
            "http://127.0.0.1:3000"
        );
    }

    #[test]
    fn base_url_no_port() {
        assert_eq!(
            base_url("https://example.com/some/path").unwrap(),
            "https://example.com"
        );
    }

    #[test]
    fn base_url_invalid_url_returns_error() {
        assert!(base_url("not a valid url").is_err());
    }

    #[test]
    fn base_url_with_trailing_slash() {
        assert_eq!(
            base_url("http://localhost:9090/").unwrap(),
            "http://localhost:9090"
        );
    }

    // =========================================================================
    // AuthorizationServerMetadata - supports_pkce
    // =========================================================================

    #[test]
    fn supports_pkce_with_s256() {
        let meta = AuthorizationServerMetadata {
            issuer: "https://auth.example.com".to_string(),
            authorization_endpoint: "https://auth.example.com/authorize".to_string(),
            token_endpoint: "https://auth.example.com/token".to_string(),
            revocation_endpoint: None,
            userinfo_endpoint: None,
            registration_endpoint: None,
            grant_types_supported: vec![],
            response_types_supported: vec![],
            scopes_supported: vec![],
            token_endpoint_auth_methods_supported: vec![],
            code_challenge_methods_supported: vec!["S256".to_string()],
        };
        assert!(meta.supports_pkce());
    }

    #[test]
    fn supports_pkce_without_s256() {
        let meta = AuthorizationServerMetadata {
            issuer: "https://auth.example.com".to_string(),
            authorization_endpoint: "https://auth.example.com/authorize".to_string(),
            token_endpoint: "https://auth.example.com/token".to_string(),
            revocation_endpoint: None,
            userinfo_endpoint: None,
            registration_endpoint: None,
            grant_types_supported: vec![],
            response_types_supported: vec![],
            scopes_supported: vec![],
            token_endpoint_auth_methods_supported: vec![],
            code_challenge_methods_supported: vec!["plain".to_string()],
        };
        assert!(!meta.supports_pkce());
    }

    #[test]
    fn supports_pkce_empty_methods() {
        let meta = AuthorizationServerMetadata {
            issuer: "https://auth.example.com".to_string(),
            authorization_endpoint: "https://auth.example.com/authorize".to_string(),
            token_endpoint: "https://auth.example.com/token".to_string(),
            revocation_endpoint: None,
            userinfo_endpoint: None,
            registration_endpoint: None,
            grant_types_supported: vec![],
            response_types_supported: vec![],
            scopes_supported: vec![],
            token_endpoint_auth_methods_supported: vec![],
            code_challenge_methods_supported: vec![],
        };
        assert!(!meta.supports_pkce());
    }

    // =========================================================================
    // ProtectedResourceMetadata - authorization_server
    // =========================================================================

    #[test]
    fn authorization_server_returns_first() {
        let meta = ProtectedResourceMetadata {
            resource: "http://localhost".to_string(),
            authorization_servers: vec![
                "https://auth1.example.com".to_string(),
                "https://auth2.example.com".to_string(),
            ],
            bearer_methods_supported: vec![],
            scopes_supported: vec![],
        };
        assert_eq!(
            meta.authorization_server(),
            Some("https://auth1.example.com")
        );
    }

    #[test]
    fn authorization_server_returns_none_when_empty() {
        let meta = ProtectedResourceMetadata {
            resource: "http://localhost".to_string(),
            authorization_servers: vec![],
            bearer_methods_supported: vec![],
            scopes_supported: vec![],
        };
        assert_eq!(meta.authorization_server(), None);
    }

    // =========================================================================
    // AuthorizationServerMetadata deserialization
    // =========================================================================

    #[test]
    fn deserialize_auth_server_metadata_full() {
        let json = r#"{
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
            "registration_endpoint": "https://auth.example.com/register",
            "scopes_supported": ["read", "write"],
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code"],
            "response_types_supported": ["code"]
        }"#;
        let meta: AuthorizationServerMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.issuer, "https://auth.example.com");
        assert_eq!(
            meta.registration_endpoint,
            Some("https://auth.example.com/register".to_string())
        );
        assert!(meta.supports_pkce());
        assert_eq!(meta.scopes_supported, vec!["read", "write"]);
    }

    #[test]
    fn deserialize_auth_server_metadata_minimal() {
        let json = r#"{
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token"
        }"#;
        let meta: AuthorizationServerMetadata = serde_json::from_str(json).unwrap();
        assert!(meta.registration_endpoint.is_none());
        assert!(meta.scopes_supported.is_empty());
        assert!(!meta.supports_pkce());
    }

    #[test]
    fn auth_metadata_scopes_from_string() {
        let json = r#"{
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
            "scopes_supported": "read write admin"
        }"#;
        let meta: AuthorizationServerMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.scopes_supported, vec!["read", "write", "admin"]);
    }

    /// MIK-7324.COV.3: a metadata endpoint that answers with an error status
    /// is a refusal, not an empty document to take endpoints from.
    #[tokio::test]
    async fn discovery_refuses_a_non_success_metadata_response() {
        use axum::{Router, http::StatusCode, routing::get};

        let app = Router::new().route(
            "/.well-known/oauth-authorization-server",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let client = Client::builder().no_proxy().build().unwrap();
        let error = AuthorizationServerMetadata::discover(&client, &base, IssuerSource::Origin)
            .await
            .expect_err("an error status is not metadata");
        assert!(error.to_string().contains("HTTP 500"), "{error}");
    }

    /// What `issuer_with_login` hides in an address: neither may be printed.
    const LOGIN: &str = "pw-41c7e0";
    const QUERY_KEY: &str = "qk-9d25fa";

    /// `authority` spelled as an issuer that carries a login and a query.
    fn issuer_with_login(authority: &str) -> String {
        format!("http://op:{LOGIN}@{authority}/?key={QUERY_KEY}")
    }

    // Current-thread: the capture only sees this thread.
    #[tokio::test(flavor = "current_thread")]
    async fn a_discovered_issuer_is_logged_without_its_login_or_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let issuer = issuer_with_login(&authority);
        serve_metadata_at(listener, &issuer).await;
        let client = Client::builder().no_proxy().build().unwrap();

        let (guard, buffer) = crate::oauth::callback::tests::capture();
        let found =
            AuthorizationServerMetadata::discover(&client, &issuer, IssuerSource::Advertised).await;
        drop(guard);

        assert_eq!(found.expect("the issuer matches").issuer, issuer);
        let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        let line = log
            .lines()
            .find(|line| line.contains("Discovered authorization server"))
            .unwrap_or_else(|| panic!("premise: the discovery is logged:\n{log}"));
        assert!(line.contains(&authority), "the host stays: {line}");
        assert!(!log.contains(LOGIN), "the login is logged: {log}");
        assert!(!log.contains(QUERY_KEY), "the query is logged: {log}");
    }

    #[tokio::test]
    async fn an_issuer_mismatch_names_both_sides_without_login_or_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        serve_metadata_at(listener, &issuer_with_login("claimed.invalid")).await;
        let client = Client::builder().no_proxy().build().unwrap();

        let text = AuthorizationServerMetadata::discover(
            &client,
            &issuer_with_login(&authority),
            IssuerSource::Advertised,
        )
        .await
        .expect_err("another issuer is refused")
        .to_string();

        assert!(text.contains("issuer mismatch"), "premise: {text}");
        for host in [authority.as_str(), "claimed.invalid"] {
            assert!(text.contains(host), "{host} is not named: {text}");
        }
        assert!(!text.contains(LOGIN), "the login is shown: {text}");
        assert!(!text.contains(QUERY_KEY), "the query is shown: {text}");
    }
}
