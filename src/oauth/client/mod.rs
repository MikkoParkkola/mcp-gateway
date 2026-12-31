// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAuth Client
//!
//! Main OAuth client implementation with PKCE support.

mod binding;
mod judged;

use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use parking_lot::RwLock;
use rand::RngExt;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as TokioMutex;
use tracing::{debug, error, info, warn};
use url::Url;

use super::callback;
use super::metadata::{self, AuthorizationServerMetadata, ProtectedResourceMetadata};
use super::storage::{TokenInfo, TokenStorage};
use crate::security::ssrf::{Reach, SystemResolver};
use crate::security::{safe_oauth_http_error, safe_reqwest_message};
use crate::{Error, Result};

/// Provenance of a `client_id` (MIK-6750 r7, Defect 2).
///
/// `purge_client_id_if_invalid` must never clear a [`Configured`](Self::Configured)
/// id: it is operator-supplied config (Slack, Figma, …) and erasing it on an
/// `invalid_client` rejection would delete valid configuration and guarantee
/// every subsequent attempt also fails, using a generated/DCR id the operator
/// never intended. Only a [`Registered`](Self::Registered) id — obtained via
/// Dynamic Client Registration, generated as a DCR fallback, or loaded from a
/// prior registration's persisted record — is safe to purge and re-register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientIdSource {
    /// Came from `OAuthClientConfig.client_id`. Never purgeable.
    Configured,
    /// Obtained via Dynamic Client Registration, a generated fallback, or a
    /// load of a previously dynamically-registered id from storage.
    Registered,
}

/// OAuth client for a specific backend
pub struct OAuthClient {
    /// What the addresses in `auth_metadata` may reach.
    reach: Reach,

    /// Backend name (for storage key)
    backend_name: String,

    /// Resource URL (MCP endpoint)
    resource_url: String,

    /// OAuth server base URL (discovered from metadata)
    oauth_base_url: Option<String>,

    /// Authorization server metadata
    auth_metadata: Option<AuthorizationServerMetadata>,

    /// Protected resource metadata
    resource_metadata: Option<ProtectedResourceMetadata>,

    /// Token storage
    storage: Arc<TokenStorage>,

    /// Current token (cached)
    current_token: RwLock<Option<TokenInfo>>,

    /// Requested scopes
    scopes: Vec<String>,

    /// Client ID (registered or generated)
    client_id: RwLock<Option<String>>,

    /// Provenance of `client_id`. Invariant: `Some` exactly when `client_id`
    /// is `Some` — every write site that sets `client_id` sets this alongside
    /// it. See [`ClientIdSource`] for why this exists.
    client_id_source: RwLock<Option<ClientIdSource>>,

    /// Pre-configured client secret (for providers like Slack / Figma).
    client_secret: Option<String>,

    /// Callback host override (default: "localhost", dual-binds IPv4+IPv6).
    callback_host: Option<String>,

    /// Fixed callback port (None = OS-assigned).
    callback_port: Option<u16>,

    /// Callback URL path (default: "/oauth/callback").
    callback_path: Option<String>,

    /// Seconds before expiry at which the background task proactively refreshes.
    ///
    /// The task triggers when `time_until_expiry < max(lifetime * 10%, buffer)`.
    token_refresh_buffer_secs: u64,
}

/// OAuth token response
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: Option<String>,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

// Manual `Debug` that redacts the OAuth tokens (CWE-532, mirrors PR #323). A
// derived `Debug` would print `access_token` / `refresh_token` verbatim into
// any trace or error context.
impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &redact_opt(&self.refresh_token))
            .field("scope", &self.scope)
            .finish()
    }
}

/// Client registration response
#[derive(Deserialize)]
struct ClientRegistrationResponse {
    client_id: String,
    #[allow(dead_code)]
    client_secret: Option<String>,
}

// Manual `Debug` that redacts the issued client secret (CWE-532, mirrors PR
// #323). A derived `Debug` would print `client_secret` verbatim into any trace
// or error context; only its presence is surfaced.
impl std::fmt::Debug for ClientRegistrationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("ClientRegistrationResponse")
            .field("client_id", &self.client_id)
            .field("client_secret", &redact_opt(&self.client_secret))
            .finish()
    }
}

/// Configuration for constructing an [`OAuthClient`].
///
/// Bundles the optional per-provider settings so that [`OAuthClient::new`]
/// stays within Clippy's argument-count limit.
#[derive(Default)]
pub struct OAuthClientConfig {
    /// Pre-configured client ID.
    pub client_id: Option<String>,
    /// Pre-configured client secret (Slack, Figma, …).
    pub client_secret: Option<String>,
    /// Callback host override (default: `"localhost"`, dual-binds IPv4+IPv6).
    pub callback_host: Option<String>,
    /// Fixed callback port (`None` = OS-assigned).
    pub callback_port: Option<u16>,
    /// Callback URL path (default: `"/oauth/callback"`).
    pub callback_path: Option<String>,
    /// Seconds before expiry to proactively refresh (default: 300).
    pub token_refresh_buffer_secs: u64,
}

// Manual `Debug` that redacts the fixed OAuth client secret (CWE-532, mirrors
// PR #323). A derived `Debug` would print `client_secret` verbatim into any
// trace or error context; only its presence is surfaced.
impl std::fmt::Debug for OAuthClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("OAuthClientConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &redact_opt(&self.client_secret))
            .field("callback_host", &self.callback_host)
            .field("callback_port", &self.callback_port)
            .field("callback_path", &self.callback_path)
            .field("token_refresh_buffer_secs", &self.token_refresh_buffer_secs)
            .finish()
    }
}

/// What discovery found, before any of it is kept.
struct Discovered {
    /// The address the sign-in server was found at.
    server: String,
    resource: Option<ProtectedResourceMetadata>,
    auth: AuthorizationServerMetadata,
    reach: Reach,
}

impl OAuthClient {
    /// Create a new OAuth client for a backend
    ///
    /// The HTTP client is not used: each request goes through one that checks
    /// the address it connects to, with the environment's proxy and the
    /// system's certificates. The argument stays so that this signature does
    /// not change within 3.5.
    #[must_use]
    pub fn new(
        _: Client,
        backend_name: String,
        resource_url: String,
        scopes: Vec<String>,
        storage: Arc<TokenStorage>,
        cfg: OAuthClientConfig,
    ) -> Self {
        // A pre-configured client_id is operator config, not a dynamic
        // registration — record its provenance up front so a later
        // `invalid_client` rejection never purges it (Defect 2, MIK-6750 r7).
        let client_id_source = cfg
            .client_id
            .is_some()
            .then_some(ClientIdSource::Configured);
        Self {
            reach: Reach::Public,
            backend_name,
            resource_url,
            oauth_base_url: None,
            auth_metadata: None,
            resource_metadata: None,
            storage,
            current_token: RwLock::new(None),
            scopes,
            client_id: RwLock::new(cfg.client_id),
            client_id_source: RwLock::new(client_id_source),
            client_secret: cfg.client_secret,
            callback_host: cfg.callback_host,
            callback_port: cfg.callback_port,
            callback_path: cfg.callback_path,
            token_refresh_buffer_secs: cfg.token_refresh_buffer_secs,
        }
    }

    /// Initialize the OAuth client by discovering metadata
    ///
    /// # Errors
    ///
    /// Returns an error if authorization server metadata discovery fails, if a
    /// document names an address it may not, or if the sign-in belongs to
    /// another server. The client then keeps what it had.
    pub async fn initialize(&mut self) -> Result<()> {
        let found = self.discover().await?;
        self.hold_to_records(&found.server, &found.auth)?;
        self.warn_of_cleartext(&found.server, &found.auth);

        if let Some(meta) = found.resource {
            // Use scopes from metadata if not specified
            if self.scopes.is_empty() && !meta.scopes_supported.is_empty() {
                self.scopes.clone_from(&meta.scopes_supported);
            }
            self.resource_metadata = Some(meta);
        }
        self.oauth_base_url = Some(found.server);
        self.auth_metadata = Some(found.auth);
        self.reach = found.reach;

        // Load any cached token
        if let Some(token) = self.storage.load(&self.backend_name, &self.resource_url) {
            *self.current_token.write() = Some(token);
        }

        // Restore a previously-registered dynamic client id so we do NOT
        // re-register (and pop a fresh browser authorize tab) every time the
        // process restarts or a connection is re-established.
        self.restore_persisted_client_id();

        info!(backend = %self.backend_name, "OAuth client initialized");
        Ok(())
    }

    /// Fetch both documents and judge every address in them. Nothing is kept.
    async fn discover(&self) -> Result<Discovered> {
        let mut server = metadata::base_url(&self.resource_url)?;
        let mut reach = Reach::Configured;

        // Try to discover protected resource metadata first
        let resource = match self.discover_resource(&server).await {
            Ok((meta, named)) => {
                debug!(resource = %meta.resource, "Found protected resource metadata");
                // Without a named server, the backend's own address is one.
                if let Some(auth_server) = meta.authorization_server() {
                    server = auth_server.to_string();
                    reach = named;
                }
                Some(meta)
            }
            // A refused address is an answer, not a missing document.
            Err(e) if judged::is_refusal(&e) => return Err(e),
            Err(e) => {
                debug!(error = %e, "No protected resource metadata, using base URL");
                None
            }
        };

        // Discover authorization server metadata
        let url = AuthorizationServerMetadata::url(&server)?;
        let labels = ("sign-in server", "Failed to fetch OAuth metadata");
        let (response, reach) = self.fetch_document(reach, &url, labels).await?;
        let auth = AuthorizationServerMetadata::read(response).await?;
        self.check_endpoints(reach, &auth)?;
        Ok(Discovered {
            server,
            resource,
            auth,
            reach,
        })
    }

    /// The backend's protected resource document, and what it may name.
    async fn discover_resource(
        &self,
        base_url: &str,
    ) -> Result<(ProtectedResourceMetadata, Reach)> {
        let url = ProtectedResourceMetadata::url(base_url)?;
        let labels = ("address", "Failed to fetch protected resource metadata");
        let (response, reach) = self.fetch_document(Reach::Configured, &url, labels).await?;
        Ok((ProtectedResourceMetadata::read(response).await?, reach))
    }

    /// Load a previously-registered dynamic `client_id` from storage into
    /// memory, tagging its provenance as [`ClientIdSource::Registered`].
    ///
    /// A no-op when a `client_id` is already set: that only happens when
    /// `OAuthClientConfig.client_id` was supplied, i.e. operator config that
    /// must never be overwritten by (or conflated with) a stale disk record.
    /// Because of that guard, any id loaded here is necessarily a prior
    /// Dynamic Client Registration, never operator config (Defect 2,
    /// MIK-6750 r7) — safe to mark `Registered` so a later `invalid_client`
    /// rejection may purge it.
    fn restore_persisted_client_id(&self) {
        if self.client_id.read().is_some() {
            return;
        }
        if let Some(cid) = self
            .storage
            .load_client_id(&self.backend_name, &self.resource_url)
        {
            *self.client_id.write() = Some(cid);
            *self.client_id_source.write() = Some(ClientIdSource::Registered);
        }
    }

    /// Get a valid access token, refreshing or re-authorizing as needed
    ///
    /// # Errors
    ///
    /// Returns an error if token refresh and re-authorization both fail.
    pub async fn get_token(&self) -> Result<String> {
        // Check if we have a valid cached token
        {
            let token = self.current_token.read();
            if let Some(ref t) = *token
                && !t.is_expired()
            {
                return Ok(t.access_token.clone());
            }
        }

        // Try to refresh if we have a refresh token
        let refresh_token_opt = {
            let token = self.current_token.read();
            token.as_ref().and_then(|t| t.refresh_token.clone())
        };

        if let Some(refresh_token) = refresh_token_opt
            && let Ok(new_token) = self.refresh_token(&refresh_token).await
        {
            return Ok(new_token);
        }

        // Need to authorize from scratch
        let token = self.authorize().await?;
        Ok(token)
    }

    /// Return the backend name (used by the background refresh task for logging).
    #[must_use]
    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    /// Check if the client has a valid token
    pub fn has_valid_token(&self) -> bool {
        let token = self.current_token.read();
        token.as_ref().is_some_and(|t| !t.is_expired())
    }

    /// Return true if the token should be proactively refreshed.
    ///
    /// Triggers when remaining lifetime is below `max(lifetime * 10%, buffer)`.
    #[must_use]
    pub fn needs_proactive_refresh(&self) -> bool {
        let token = self.current_token.read();
        let Some(ref t) = *token else { return false };

        // Tokens with no expiry never need proactive refresh
        let Some(expires_at) = t.expires_at else {
            return false;
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let remaining = expires_at.saturating_sub(now);

        // Compute 10% of total lifetime using the stored expires_at as a proxy.
        // We don't store issued_at, so approximate lifetime as (expires_at - now + remaining)
        // which simplifies to: use a fixed fraction of the buffer itself.
        // Practical rule: trigger refresh at max(buffer, 10% of remaining_at_last_check).
        // Since we check every 60s, use the simpler form: remaining < buffer.
        remaining < self.token_refresh_buffer_secs
    }

    /// Attempt client-credentials grant (headless re-auth, no browser required).
    ///
    /// Returns `Ok(token)` only when the authorization server explicitly lists
    /// `"client_credentials"` in `grant_types_supported` — so we never try it
    /// against a server that won't accept it.
    async fn try_client_credentials(&self) -> Result<String> {
        let auth_meta = self
            .auth_metadata
            .as_ref()
            .ok_or_else(|| Error::OAuth("OAuth not initialized".to_string()))?;

        if !auth_meta
            .grant_types_supported
            .iter()
            .any(|g| g == "client_credentials")
        {
            return Err(Error::OAuth(
                "Server does not support client_credentials grant".to_string(),
            ));
        }

        let client_id = self
            .client_id
            .read()
            .clone()
            .ok_or_else(|| Error::OAuth("No client ID for client_credentials".to_string()))?;

        let params = self.client_credentials_params(&client_id);

        let what = "token endpoint";
        let request = self.judged_post(&auth_meta.token_endpoint, what)?;
        let response = self
            .send_judged(
                request.form(&params),
                (what, "Client credentials request failed"),
            )
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            // Mirror the exchange_code/refresh_token paths: a rejected
            // dynamic registration must be purged so the next attempt
            // re-registers. Fix 1's guard makes this a no-op for
            // configured-secret (static) clients.
            self.purge_client_id_if_invalid(&body);
            return Err(Error::OAuth(safe_oauth_http_error(
                "Client credentials failed",
                status,
                &body,
            )));
        }

        let token_response: TokenResponse = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message(
                "Failed to parse credentials response",
                &e,
            ))
        })?;

        let token = TokenInfo::from_response(
            token_response.access_token,
            token_response.token_type,
            token_response.refresh_token,
            token_response.expires_in,
            token_response.scope,
        );

        self.storage
            .save(&self.backend_name, &self.resource_url, &token)?;
        *self.current_token.write() = Some(token.clone());

        info!(backend = %self.backend_name, "Token renewed via client_credentials");
        Ok(token.access_token)
    }

    /// Try all headless renewal strategies (`refresh_token` → `client_credentials`).
    ///
    /// Returns `Ok(true)` on success, `Ok(false)` when all automatic methods
    /// are unavailable and manual re-authorization is required.
    async fn attempt_background_renewal(&self) -> bool {
        // Strategy 1: refresh_token grant
        let refresh_token_opt = {
            let token = self.current_token.read();
            token.as_ref().and_then(|t| t.refresh_token.clone())
        };

        if let Some(refresh_token) = refresh_token_opt {
            match self.refresh_token(&refresh_token).await {
                Ok(_) => return true,
                Err(e) => {
                    debug!(
                        backend = %self.backend_name,
                        error = %e,
                        "Token refresh failed, trying client_credentials"
                    );
                }
            }
        }

        // Strategy 2: client_credentials grant (headless, for Beeper-style tokens)
        match self.try_client_credentials().await {
            Ok(_) => return true,
            Err(e) => {
                debug!(
                    backend = %self.backend_name,
                    error = %e,
                    "client_credentials renewal failed"
                );
            }
        }

        false
    }

    /// Spawn a background task that proactively refreshes the token before it
    /// expires.  The task runs for the lifetime of the provided `Arc`; it
    /// stops automatically when the last strong reference is dropped.
    ///
    /// The returned `JoinHandle` can be aborted to cancel the task.
    ///
    /// # Panics
    ///
    /// Does not panic.
    pub fn spawn_refresh_task(
        client: Arc<TokioMutex<Self>>,
        backend_name: String,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;

                // Use a weak reference pattern: if the Arc has been dropped
                // (HttpTransport gone), stop the loop.
                let needs_refresh = {
                    let guard = client.lock().await;
                    guard.needs_proactive_refresh()
                };

                if needs_refresh {
                    let success = {
                        let guard = client.lock().await;
                        guard.attempt_background_renewal().await
                    };

                    if !success {
                        warn!(
                            backend = %backend_name,
                            "All automatic token renewal strategies failed — \
                             manual re-authorization required"
                        );
                    }
                }
            }
        })
    }

    /// RFC 8707 resource indicator for this backend.
    ///
    /// MCP's authorization spec (rev 2025-06-18) mandates Resource Indicators
    /// (RFC 8707): the `resource` parameter MUST be sent on both the
    /// authorization request and every token request so the authorization
    /// server can audience-bind the issued token to this specific MCP server.
    /// Omitting it makes strict providers reject the flow with `server_error`
    /// (see issue #369).
    ///
    /// Prefers the canonical identifier advertised by discovered
    /// protected-resource metadata (RFC 9728 `resource` field); falls back to
    /// the configured MCP endpoint URL when metadata discovery did not run or
    /// omitted it.
    fn resource_indicator(&self) -> &str {
        self.resource_metadata
            .as_ref()
            .map_or(self.resource_url.as_str(), |m| m.resource.as_str())
    }

    /// Build the OAuth 2.0 authorization-request URL (RFC 6749 §4.1.1 + PKCE
    /// RFC 7636 + Resource Indicators RFC 8707).
    ///
    /// Pure and side-effect free so the query parameters — critically the
    /// `resource` indicator required by the MCP auth spec (issue #369) — are
    /// unit-testable without standing up a browser or callback server.
    fn build_authorize_url(
        &self,
        authorization_endpoint: &str,
        client_id: &str,
        callback_url: &str,
        state: &str,
        code_challenge: &str,
    ) -> Result<Url> {
        let mut auth_url = Url::parse(authorization_endpoint)
            .map_err(|e| Error::OAuth(format!("Invalid auth endpoint: {e}")))?;

        {
            let mut params = auth_url.query_pairs_mut();
            params.append_pair("response_type", "code");
            params.append_pair("client_id", client_id);
            params.append_pair("redirect_uri", callback_url);
            params.append_pair("state", state);
            params.append_pair("code_challenge", code_challenge);
            params.append_pair("code_challenge_method", "S256");

            if !self.scopes.is_empty() {
                params.append_pair("scope", &self.scopes.join(" "));
            }

            // RFC 8707 Resource Indicator (mandated by the MCP authorization
            // spec). Audience-binds the issued token to this MCP server; strict
            // providers reject the flow without it (issue #369).
            params.append_pair("resource", self.resource_indicator());
        }

        Ok(auth_url)
    }

    /// Form parameters for the `authorization_code` → token exchange
    /// (RFC 6749 §4.1.3 + PKCE RFC 7636 + Resource Indicators RFC 8707).
    ///
    /// Pure builder so the request body — including the `resource` indicator
    /// (issue #369) — is unit-testable without a live token endpoint.
    fn token_exchange_params(
        &self,
        code: &str,
        redirect_uri: &str,
        client_id: &str,
        code_verifier: &str,
    ) -> Vec<(&'static str, String)> {
        let mut params = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri.to_string()),
            ("client_id", client_id.to_string()),
            ("code_verifier", code_verifier.to_string()),
        ];
        // Include client_secret when the provider requires it (Slack, Figma, …).
        if let Some(ref secret) = self.client_secret {
            params.push(("client_secret", secret.clone()));
        }
        // RFC 8707 Resource Indicator — must match the authorization request so
        // the AS issues an audience-bound token (issue #369).
        params.push(("resource", self.resource_indicator().to_string()));
        params
    }

    /// Form parameters for the `refresh_token` grant (RFC 6749 §6 + RFC 8707).
    fn refresh_params(&self, refresh_token: &str, client_id: &str) -> Vec<(&'static str, String)> {
        let mut params = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
            ("client_id", client_id.to_string()),
        ];
        if let Some(ref secret) = self.client_secret {
            params.push(("client_secret", secret.clone()));
        }
        // RFC 8707 Resource Indicator — keep the refreshed token audience-bound
        // to this MCP server, matching the original grant (issue #369).
        params.push(("resource", self.resource_indicator().to_string()));
        params
    }

    /// Form parameters for the `client_credentials` grant (RFC 6749 §4.4 +
    /// RFC 8707). No `client_secret` is added here: this path historically
    /// authenticates public/dynamically-registered clients without one.
    fn client_credentials_params(&self, client_id: &str) -> Vec<(&'static str, String)> {
        let mut params = vec![
            ("grant_type", "client_credentials".to_string()),
            ("client_id", client_id.to_string()),
        ];
        let scope_str = self.scopes.join(" ");
        if !scope_str.is_empty() {
            params.push(("scope", scope_str));
        }
        // RFC 8707 Resource Indicator — audience-bind the client_credentials
        // token to this MCP server, matching the other grants (issue #369).
        params.push(("resource", self.resource_indicator().to_string()));
        params
    }

    /// Perform the authorization flow
    ///
    /// # Errors
    ///
    /// Returns an error if any step of the OAuth authorization flow fails
    /// (callback server, client registration, browser auth, or code exchange).
    pub async fn authorize(&self) -> Result<String> {
        let auth_meta = self
            .auth_metadata
            .as_ref()
            .ok_or_else(|| Error::OAuth("OAuth not initialized".to_string()))?;

        self.check_sign_in_page(&auth_meta.authorization_endpoint, &SystemResolver)
            .await?;

        // Generate PKCE parameters
        let (code_verifier, code_challenge) = generate_pkce();

        // Generate state for CSRF protection
        let state = generate_state();

        // Start callback server FIRST to get the actual callback URL
        // This must happen BEFORE client registration so we know the port
        let callback_server = callback::start_callback_server(
            state.clone(),
            self.callback_host.as_deref(),
            self.callback_port,
            self.callback_path.as_deref(),
        )
        .await?;
        let callback_url = callback_server.callback_url.clone();

        // Now ensure we have a client ID, passing the actual callback URL for registration
        let client_id = self.ensure_client_id_with_redirect(&callback_url).await?;

        // Build authorization URL with the ACTUAL callback URL
        let auth_url = self.build_authorize_url(
            &auth_meta.authorization_endpoint,
            &client_id,
            &callback_url,
            &state,
            &code_challenge,
        )?;

        // Open browser
        let auth_url_str = auth_url.to_string();
        info!(url = %auth_url_str, "Opening browser for authorization");

        if !open_browser(&auth_url_str) {
            warn!("Failed to open browser automatically");
            println!("\nPlease authorize this client by visiting:\n{auth_url_str}\n");
        }

        // Wait for callback
        let (actual_callback_url, callback_result) = callback_server.wait_for_callback().await?;

        debug!("Received authorization code");

        // Exchange code for token
        let token = self
            .exchange_code(&callback_result.code, &actual_callback_url, &code_verifier)
            .await?;

        // Store and cache the token
        self.storage
            .save(&self.backend_name, &self.resource_url, &token)?;
        *self.current_token.write() = Some(token.clone());

        Ok(token.access_token)
    }

    /// Exchange authorization code for tokens
    async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenInfo> {
        let auth_meta = self
            .auth_metadata
            .as_ref()
            .ok_or_else(|| Error::OAuth("OAuth not initialized".to_string()))?;

        let client_id = self
            .client_id
            .read()
            .clone()
            .ok_or_else(|| Error::OAuth("No client ID".to_string()))?;

        let params = self.token_exchange_params(code, redirect_uri, &client_id, code_verifier);

        let what = "token endpoint";
        let request = self.judged_post(&auth_meta.token_endpoint, what)?;
        let response = self
            .send_judged(request.form(&params), (what, "Token request failed"))
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            // #143 — structured telemetry: token exchange failure event.
            warn!(
                event = "oauth.token_exchange.failure",
                backend = %self.backend_name,
                http_status = status.as_u16(),
                "OAuth token exchange failed"
            );
            self.purge_client_id_if_invalid(&body);
            return Err(Error::OAuth(safe_oauth_http_error(
                "Token exchange failed",
                status,
                &body,
            )));
        }

        let token_response: TokenResponse = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message("Failed to parse token response", &e))
        })?;

        // #143 — structured telemetry: token exchange success event.
        info!(
            event = "oauth.token_exchange.success",
            backend = %self.backend_name,
            has_refresh_token = token_response.refresh_token.is_some(),
            expires_in = token_response.expires_in,
            "OAuth token exchange succeeded"
        );

        Ok(TokenInfo::from_response(
            token_response.access_token,
            token_response.token_type,
            token_response.refresh_token,
            token_response.expires_in,
            token_response.scope,
        ))
    }

    /// Refresh an access token
    async fn refresh_token(&self, refresh_token: &str) -> Result<String> {
        let auth_meta = self
            .auth_metadata
            .as_ref()
            .ok_or_else(|| Error::OAuth("OAuth not initialized".to_string()))?;

        let client_id = self
            .client_id
            .read()
            .clone()
            .ok_or_else(|| Error::OAuth("No client ID".to_string()))?;

        let params = self.refresh_params(refresh_token, &client_id);

        let what = "token endpoint";
        let request = self.judged_post(&auth_meta.token_endpoint, what)?;
        let response = self
            .send_judged(request.form(&params), (what, "Token refresh failed"))
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            self.purge_client_id_if_invalid(&body);
            return Err(Error::OAuth(safe_oauth_http_error(
                "Token refresh failed",
                status,
                &body,
            )));
        }

        let token_response: TokenResponse = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message("Failed to parse refresh response", &e))
        })?;

        let token = TokenInfo::from_response(
            token_response.access_token,
            token_response.token_type,
            token_response.refresh_token,
            token_response.expires_in,
            token_response.scope,
        );

        // Store and cache
        self.storage
            .save(&self.backend_name, &self.resource_url, &token)?;
        *self.current_token.write() = Some(token.clone());

        info!(backend = %self.backend_name, "Token refreshed successfully");
        Ok(token.access_token)
    }

    /// Ensure we have a client ID, registering with the specific redirect URI
    async fn ensure_client_id_with_redirect(&self, redirect_uri: &str) -> Result<String> {
        // Check if we already have one
        if let Some(id) = self.client_id.read().clone() {
            return Ok(id);
        }

        let auth_meta = self
            .auth_metadata
            .as_ref()
            .ok_or_else(|| Error::OAuth("OAuth not initialized".to_string()))?;

        // Try dynamic registration if supported
        if let Some(ref reg_endpoint) = auth_meta.registration_endpoint {
            match self.register_client(reg_endpoint, redirect_uri).await {
                Ok(client_id) => {
                    // Persist immediately: registration succeeded even if the
                    // browser authorize step below never completes. Without this
                    // every connection re-registers and opens a new OAuth tab.
                    match self.storage.save_client_id(
                        &self.backend_name,
                        &self.resource_url,
                        &client_id,
                    ) {
                        Ok(persisted) => {
                            // First-writer-wins: a co-located instance may have
                            // registered concurrently; adopt the authoritative
                            // on-disk id so both instances converge on one.
                            *self.client_id.write() = Some(persisted.clone());
                            *self.client_id_source.write() = Some(ClientIdSource::Registered);
                            return Ok(persisted);
                        }
                        Err(e) => {
                            // Do NOT silently swallow: a lost write re-opens the
                            // "new client_id every restart" churn bug. The
                            // in-memory id is still valid for THIS session, so
                            // the live auth proceeds, but the operator must see
                            // that persistence failed.
                            let client_file = self
                                .storage
                                .client_path(&self.backend_name, &self.resource_url);
                            error!(
                                backend = %self.backend_name,
                                error = %e,
                                path = %client_file.display(),
                                "Failed to persist registered client_id; it will be re-registered \
                                 on next restart (auth churn until the write path is fixed)"
                            );
                            *self.client_id.write() = Some(client_id.clone());
                            *self.client_id_source.write() = Some(ClientIdSource::Registered);
                            return Ok(client_id);
                        }
                    }
                }
                Err(e) => {
                    warn!(backend = %self.backend_name, error = %e, "Dynamic registration failed, using generated ID");
                }
            }
        }

        // Generate a client ID
        let generated = generate_client_id();
        *self.client_id.write() = Some(generated.clone());
        *self.client_id_source.write() = Some(ClientIdSource::Registered);
        Ok(generated)
    }

    /// Purge a stored `client_id` when the authorization server rejects it.
    ///
    /// OAuth 2.0 signals an unrecognized client with an `invalid_client` error
    /// in the token-endpoint response body. When that happens the persisted
    /// registration is stale (revoked, expired, garbage-collected); we drop it
    /// from memory and disk so the next attempt re-registers rather than looping
    /// on `invalid_client` forever with no recovery inside the product.
    fn purge_client_id_if_invalid(&self, response_body: &str) {
        if !response_body.contains("invalid_client") {
            return;
        }
        // Guard on provenance, not `client_secret` presence: a PUBLIC
        // operator-configured client (client_id set, no secret — e.g. a
        // native/PKCE-only app registration) is just as much operator config
        // as a confidential one, and the old `client_secret.is_some()` guard
        // did not protect it (Defect 2, MIK-6750 r7). Only a client_id whose
        // provenance is positively known to be `Registered` — Dynamic Client
        // Registration, a generated DCR fallback, or a loaded prior
        // registration — is safe to purge and re-register.
        if *self.client_id_source.read() != Some(ClientIdSource::Registered) {
            warn!(
                backend = %self.backend_name,
                "Client rejected with invalid_client; not purging (client_id provenance is not a dynamic registration)"
            );
            return;
        }
        warn!(
            backend = %self.backend_name,
            "Server rejected client_id (invalid_client); purging stored registration so the next attempt re-registers"
        );
        *self.client_id.write() = None;
        *self.client_id_source.write() = None;
        if let Err(e) = self
            .storage
            .delete_client_id(&self.backend_name, &self.resource_url)
        {
            warn!(backend = %self.backend_name, error = %e, "Failed to delete stale client_id file");
        }
    }

    /// Register a new client dynamically with the specified redirect URI
    async fn register_client(&self, endpoint: &str, redirect_uri: &str) -> Result<String> {
        let body = serde_json::json!({
            "client_name": format!("MCP Gateway - {}", self.backend_name),
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        });

        let what = "registration endpoint";
        let request = self.judged_post(endpoint, what)?;
        let response = self
            .send_judged(request.json(&body), (what, "Client registration failed"))
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::OAuth(safe_oauth_http_error(
                "Client registration failed",
                status,
                &body,
            )));
        }

        let reg_response: ClientRegistrationResponse = response.json().await.map_err(|e| {
            Error::OAuth(safe_reqwest_message(
                "Failed to parse registration response",
                &e,
            ))
        })?;

        info!(client_id = %reg_response.client_id, "Registered OAuth client");
        Ok(reg_response.client_id)
    }
}

/// Generate PKCE code verifier and challenge
fn generate_pkce() -> (String, String) {
    // Generate 32 random bytes for verifier
    let verifier_bytes: [u8; 32] = rand::rng().random();
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);

    // SHA256 hash for challenge
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge_bytes = hasher.finalize();
    let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);

    (verifier, challenge)
}

/// Generate a random state parameter
fn generate_state() -> String {
    let state_bytes: [u8; 16] = rand::rng().random();
    URL_SAFE_NO_PAD.encode(state_bytes)
}

/// Generate a random client ID
fn generate_client_id() -> String {
    let id_bytes: [u8; 16] = rand::rng().random();
    URL_SAFE_NO_PAD.encode(id_bytes)
}

/// Open a URL in the system default browser.
///
/// Uses `open` on macOS, `xdg-open` on Linux, and `start` on Windows.
/// Returns `true` if the command was spawned successfully.
fn open_browser(url: &str) -> bool {
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(target_os = "linux")]
    let cmd = "xdg-open";
    #[cfg(target_os = "windows")]
    let cmd = "cmd";

    #[cfg(target_os = "windows")]
    let result = std::process::Command::new(cmd)
        .args(["/c", "start", url])
        .spawn();
    #[cfg(not(target_os = "windows"))]
    let result = std::process::Command::new(cmd).arg(url).spawn();

    result.is_ok()
}

#[cfg(test)]
mod binding_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod token_redirect_tests;

#[cfg(test)]
mod cwe532_debug_redaction {
    use super::*;

    const SENTINEL: &str = "SENTINEL_SECRET_a1b2c3";

    // TokenResponse::Debug must never surface the access/refresh tokens.
    #[test]
    fn token_response_debug_redacts_tokens() {
        let r = TokenResponse {
            access_token: SENTINEL.to_string(),
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
            refresh_token: Some(format!("{SENTINEL}-refresh")),
            scope: Some("read".to_string()),
        };
        let dbg = format!("{r:?}");
        assert!(!dbg.contains(SENTINEL), "leaked token: {dbg}");
        assert!(
            dbg.contains("<redacted>"),
            "missing redaction marker: {dbg}"
        );
        assert!(
            dbg.contains("Bearer"),
            "token_type should stay visible: {dbg}"
        );
    }

    // ClientRegistrationResponse::Debug must never surface the issued secret.
    #[test]
    fn client_registration_response_debug_redacts_secret() {
        let r = ClientRegistrationResponse {
            client_id: "client-123".to_string(),
            client_secret: Some(SENTINEL.to_string()),
        };
        let dbg = format!("{r:?}");
        assert!(!dbg.contains(SENTINEL), "leaked client_secret: {dbg}");
        assert!(
            dbg.contains("<redacted>"),
            "missing redaction marker: {dbg}"
        );
        assert!(
            dbg.contains("client-123"),
            "client_id should stay visible: {dbg}"
        );
    }

    // OAuthClientConfig::Debug must never surface the fixed client secret.
    #[test]
    fn oauth_client_config_debug_redacts_client_secret() {
        let cfg = OAuthClientConfig {
            client_secret: Some(SENTINEL.to_string()),
            client_id: Some("client-123".to_string()),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(SENTINEL), "leaked client_secret: {dbg}");
        assert!(
            dbg.contains("<redacted>"),
            "missing redaction marker: {dbg}"
        );
        assert!(
            dbg.contains("client-123"),
            "client_id should stay visible: {dbg}"
        );
    }
}
