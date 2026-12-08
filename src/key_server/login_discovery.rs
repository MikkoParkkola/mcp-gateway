// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Browser-login endpoint discovery, checked before the login secret moves.
//!
//! # Deviation from the design
//!
//! The design checks each provider's login discovery at startup. This module
//! checks it on first use instead, and caches the result per issuer. Nothing
//! is lost by that: the token endpoint, the only place the client secret is
//! ever sent, can be obtained only from [`LoginEndpoints`], and a
//! [`LoginEndpoints`] exists only after every check below has passed. So no
//! secret can leave before its provider's discovery has been validated.
//!
//! The checks: the discovery URL is HTTPS, the fetch follows no redirect, the
//! document's `issuer` equals the configured one exactly, and both
//! `authorization_endpoint` and `token_endpoint` parse as `https` URLs with a
//! host and no userinfo. A failure is a [`LoginDiscoveryError`] whose text
//! carries no URL and no secret. Failures are not cached, so a provider that
//! recovers is retried on the next login. A success is cached for the JWKS
//! cache's TTL ([`super::DISCOVERY_TTL`]); after that the document is fetched
//! and every check runs again before the endpoints are used.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Deserialize;
use url::Url;

use super::{DISCOVERY_TTL, default_discovery_url};
use crate::config::KeyServerProviderConfig;
use crate::security::safe_reqwest_message;

/// The validated endpoints of one provider's browser-login leg. Fields are
/// private: only [`LoginDiscovery::endpoints`] constructs one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEndpoints {
    authorization_endpoint: Url,
    token_endpoint: Url,
}

impl LoginEndpoints {
    /// Where the browser is sent to sign in. HTTPS.
    #[must_use]
    pub fn authorization_endpoint(&self) -> &str {
        self.authorization_endpoint.as_str()
    }

    /// Where the code is exchanged with the client secret. HTTPS.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        self.token_endpoint.as_str()
    }
}

/// Why a provider's login discovery was refused. No variant prints a URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoginDiscoveryError {
    /// The discovery URL is not HTTPS; nothing was fetched.
    #[error("login discovery URL is not HTTPS")]
    InsecureDiscoveryUrl,
    /// The fetch or the JSON decode failed (category only).
    #[error("{0}")]
    Transport(String),
    /// The server answered with a redirect, which login discovery refuses.
    #[error("login discovery answered with a redirect, which is refused")]
    Redirected,
    /// The server answered with a non-success status.
    #[error("login discovery answered HTTP {0}")]
    Status(u16),
    /// The document's `issuer` is not exactly the configured issuer.
    #[error("login discovery issuer does not match the configured issuer")]
    IssuerMismatch,
    /// A required endpoint is not HTTPS. Names the field, not its value.
    #[error("login discovery {0} is not HTTPS")]
    InsecureEndpoint(&'static str),
}

/// The fields login discovery reads from the OIDC discovery document.
#[derive(Deserialize)]
struct LoginDiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

/// Login discovery with a per-issuer cache of validated endpoints.
pub struct LoginDiscovery {
    http: reqwest::Client,
    cache: DashMap<String, (Instant, Arc<LoginEndpoints>)>,
}

/// The production client: HTTPS only, no redirects, bounded time.
fn login_http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
}

impl LoginDiscovery {
    /// Build with the production client.
    ///
    /// # Errors
    ///
    /// Returns [`LoginDiscoveryError::Transport`] if the TLS client cannot be
    /// built.
    pub fn new() -> Result<Self, LoginDiscoveryError> {
        Self::build(login_http_builder())
    }

    /// The production client with test additions applied on top (an extra
    /// root, a name override). `cfg(test)`, so production cannot reach it.
    #[cfg(test)]
    pub(crate) fn for_test(
        configure: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Result<Self, LoginDiscoveryError> {
        Self::build(configure(login_http_builder()))
    }

    fn build(builder: reqwest::ClientBuilder) -> Result<Self, LoginDiscoveryError> {
        let http = builder.build().map_err(|e| {
            LoginDiscoveryError::Transport(safe_reqwest_message("login discovery client", &e))
        })?;
        Ok(Self {
            http,
            cache: DashMap::new(),
        })
    }

    /// The provider's validated login endpoints, fetched on first use and
    /// again once the cached entry is [`super::DISCOVERY_TTL`] old.
    ///
    /// # Errors
    ///
    /// Returns the [`LoginDiscoveryError`] naming the first check that failed.
    pub async fn endpoints(
        &self,
        provider: &KeyServerProviderConfig,
    ) -> Result<Arc<LoginEndpoints>, LoginDiscoveryError> {
        self.endpoints_at(provider, Instant::now()).await
    }

    /// [`Self::endpoints`] as seen at `now`, so a test can step past expiry.
    async fn endpoints_at(
        &self,
        provider: &KeyServerProviderConfig,
        now: Instant,
    ) -> Result<Arc<LoginEndpoints>, LoginDiscoveryError> {
        let fresh = |fetched_at: Instant| now.saturating_duration_since(fetched_at) < DISCOVERY_TTL;
        if let Some(hit) = self.cache.get(&provider.issuer).filter(|hit| fresh(hit.0)) {
            return Ok(Arc::clone(&hit.1));
        }
        let url = provider
            .discovery_url
            .clone()
            .unwrap_or_else(|| default_discovery_url(&provider.issuer));
        if https_url(&url).is_none() {
            return Err(LoginDiscoveryError::InsecureDiscoveryUrl);
        }
        let doc = self.fetch(&url).await?;
        let endpoints = Arc::new(validate(&provider.issuer, &doc)?);
        self.cache
            .insert(provider.issuer.clone(), (now, Arc::clone(&endpoints)));
        Ok(endpoints)
    }

    /// GET the document with redirects off; a 3xx is a refusal, not a hop.
    async fn fetch(&self, url: &str) -> Result<LoginDiscoveryDocument, LoginDiscoveryError> {
        let transport = |e: reqwest::Error| {
            LoginDiscoveryError::Transport(safe_reqwest_message("login discovery fetch", &e))
        };
        let response = self.http.get(url).send().await.map_err(transport)?;
        let status = response.status();
        if status.is_redirection() {
            return Err(LoginDiscoveryError::Redirected);
        }
        if !status.is_success() {
            return Err(LoginDiscoveryError::Status(status.as_u16()));
        }
        response.json().await.map_err(transport)
    }
}

/// The exact-issuer rule and the HTTPS URL rule for both endpoints.
fn validate(
    issuer: &str,
    doc: &LoginDiscoveryDocument,
) -> Result<LoginEndpoints, LoginDiscoveryError> {
    if doc.issuer != issuer {
        return Err(LoginDiscoveryError::IssuerMismatch);
    }
    let endpoint = |field: &'static str, value: &str| {
        https_url(value).ok_or(LoginDiscoveryError::InsecureEndpoint(field))
    };
    Ok(LoginEndpoints {
        authorization_endpoint: endpoint("authorization_endpoint", &doc.authorization_endpoint)?,
        token_endpoint: endpoint("token_endpoint", &doc.token_endpoint)?,
    })
}

/// `value` parsed, if it is an `https` URL with a non-empty host and no
/// userinfo (a credential in the URL would travel to wherever it points).
fn https_url(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    let ok = url.scheme() == "https"
        && url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none();
    ok.then_some(url)
}

#[cfg(test)]
#[path = "login_discovery_tests.rs"]
mod tests;
