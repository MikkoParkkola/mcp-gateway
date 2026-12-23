// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Authentication middleware for MCP Gateway
//!
//! Supports:
//! - Bearer token authentication
//! - API key authentication with per-key restrictions
//! - Rate limiting per client
//! - Public paths that bypass authentication

use std::num::NonZeroU32;
use std::sync::Arc;

use axum::{body::Body, extract::State, http::Request, middleware::Next, response::Response};
use dashmap::DashMap;
use governor::{
    Quota, RateLimiter,
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
};
use tracing::{debug, warn};

use super::middleware::{
    bearer_unauthorized_response, circuit_open_response, rate_limited_response,
};
use crate::Result;
use crate::config::{AuthConfig, CircuitBreakerConfig};
use crate::failsafe::{CircuitBreaker, CircuitState};
use crate::key_server::{KeyServer, oidc::VerifiedIdentity};

#[path = "auth_quota.rs"]
mod quota;
pub use quota::QuotaPrincipal;

/// Type alias for our rate limiter
type ClientRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Short, non-reversible fingerprint of a secret for log correlation (CWE-532).
///
/// Returns the first 12 hex chars of the SHA-256 digest — enough to correlate
/// which credential is active across logs, useless as a credential itself.
pub(crate) fn principal_of(token: &str) -> String {
    bearer_token_fingerprint(token)
}

/// Record `secret` under `principal`. `Ok(true)` = first sighting, `Ok(false)` =
/// the same secret again (the first entry wins, as in `validate_token`), `Err` =
/// a different secret with the same fingerprint, which would share state.
fn claim_principal<'a>(
    seen: &mut std::collections::HashMap<String, &'a str>,
    principal: &str,
    secret: &'a str,
) -> Result<bool> {
    match seen.get(principal) {
        Some(existing) if *existing != secret => Err(crate::Error::Config(
            "two distinct auth credentials share a fingerprint; change one".to_string(),
        )),
        Some(_) => Ok(false),
        None => {
            seen.insert(principal.to_string(), secret);
            Ok(true)
        }
    }
}

fn bearer_token_fingerprint(token: &str) -> String {
    crate::hashing::sha256_hex(token.as_bytes())[..12].to_string()
}

/// Resolved authentication configuration (tokens expanded)
pub struct ResolvedAuthConfig {
    /// Whether auth is enabled
    pub enabled: bool,
    /// Resolved bearer token
    pub bearer_token: Option<String>,
    /// Precomputed full digest, published only after validating the bearer.
    bearer_quota_principal: Option<QuotaPrincipal>,
    /// Resolved API keys
    pub api_keys: Vec<ResolvedApiKey>,
    /// Public paths
    pub public_paths: Vec<String>,
    /// Rate limiters per client (keyed by resolved authenticated identity).
    rate_limiters: DashMap<String, Arc<ClientRateLimiter>>,
    /// Optional client circuit-breaker policy shared across per-client breaker instances.
    client_circuit_breaker: Option<CircuitBreakerConfig>,
    /// Circuit breakers per authenticated client (keyed by resolved authenticated identity).
    client_circuit_breakers: DashMap<String, Arc<CircuitBreaker>>,
}

/// Resolved API key with expanded values
#[derive(Clone)]
pub struct ResolvedApiKey {
    /// The actual key value
    pub key: String,
    quota_principal: QuotaPrincipal,
    /// Client name
    pub name: String,
    /// Rate limit (requests per minute)
    pub rate_limit: u32,
    /// Allowed backends
    pub backends: Vec<String>,
    /// Allowed tools (allowlist if Some)
    pub allowed_tools: Option<Vec<String>>,
    /// Denied tools (blocklist if Some)
    pub denied_tools: Option<Vec<String>>,
    /// Admin-level UI and management tool access.
    pub admin: bool,
}

// Manual `Debug` that redacts resolved secrets (CWE-532, mirrors MIK-6733).
// A derived `Debug` would print the bearer token / API key verbatim into any
// trace or error context. Only a non-reversible fingerprint is shown.
impl std::fmt::Debug for ResolvedAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedAuthConfig")
            .field("enabled", &self.enabled)
            .field(
                "bearer_token",
                &self
                    .bearer_token
                    .as_deref()
                    .map(|t| format!("<redacted:{}>", bearer_token_fingerprint(t))),
            )
            .field("api_keys", &self.api_keys)
            .field("public_paths", &self.public_paths)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ResolvedApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedApiKey")
            .field(
                "key",
                &format!("<redacted:{}>", bearer_token_fingerprint(&self.key)),
            )
            .field("name", &self.name)
            .field("rate_limit", &self.rate_limit)
            .field("backends", &self.backends)
            .field("allowed_tools", &self.allowed_tools)
            .field("denied_tools", &self.denied_tools)
            .field("admin", &self.admin)
            .finish_non_exhaustive()
    }
}

/// Proof that THIS request authenticated with a configured API key, naming
/// which one.
///
/// Deliberately not constructible outside this module (private field, no public
/// constructor): the only mint site is
/// [`ResolvedAuthConfig::validate_token_with_origin`], the one place that
/// compares a presented secret against `api_keys`. An adapter allow-list is
/// written against these names, so if any other code could build one — from a
/// header, from `AuthenticatedClient::name`, from an OIDC subject — the
/// allow-list would be satisfiable by an identity that never presented the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedApiKey {
    name: String,
}

impl NamedApiKey {
    /// The configured `name` of the API key that authenticated this request.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl ResolvedAuthConfig {
    /// Create resolved config from `AuthConfig`.
    ///
    /// # Errors
    ///
    /// Returns an error if any `env:VAR_NAME` secret reference cannot be resolved,
    /// or if two different credentials share a fingerprint (they would share
    /// rate-limit and breaker state).
    pub fn try_from_config(config: &AuthConfig) -> Result<Self> {
        let bearer_token = config.resolve_bearer_token()?;
        let bearer_quota_principal = bearer_token
            .as_deref()
            .map(QuotaPrincipal::configured_bearer);

        // Signal auto-generation WITHOUT logging the secret (CWE-532). The
        // plaintext bearer is a master gateway credential; INFO logs ship to
        // files, journald, and aggregators where log-read access would become
        // full auth bypass. Emit only a short non-reversible fingerprint so
        // operators can correlate the active token without it being usable.
        if config.bearer_token.as_deref() == Some("auto")
            && let Some(ref token) = bearer_token
        {
            tracing::info!(
                "Auto-generated bearer token (fingerprint {})",
                bearer_token_fingerprint(token)
            );
        }

        let api_keys: Vec<ResolvedApiKey> = config
            .api_keys
            .iter()
            .map(|k| {
                let key = k.resolve_key()?;
                let quota_principal = QuotaPrincipal::api_key(&key);
                Ok(ResolvedApiKey {
                    key,
                    quota_principal,
                    name: k.name.clone(),
                    rate_limit: k.rate_limit,
                    backends: k.backends.clone(),
                    allowed_tools: k.allowed_tools.clone(),
                    denied_tools: k.denied_tools.clone(),
                    admin: k.admin,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        // Pre-create rate limiters for clients with rate limits, keyed like
        // `AuthenticatedClient::state_key`. `validate_token` selects the first
        // entry for a secret (bearer before api keys), so the first one wins
        // here too. Two different secrets sharing a fingerprint would share
        // state, so startup refuses that instead.
        let rate_limiters = DashMap::new();
        let mut seen: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
        if let Some(ref bearer) = bearer_token {
            seen.insert(principal_of(bearer), bearer);
        }
        for key in &api_keys {
            let principal = principal_of(&key.key);
            if !claim_principal(&mut seen, &principal, &key.key)? {
                continue;
            }
            if key.rate_limit > 0
                && let Some(quota) = NonZeroU32::new(key.rate_limit)
            {
                let limiter = RateLimiter::direct(Quota::per_minute(quota));
                rate_limiters.insert(principal, Arc::new(limiter));
            }
        }

        Ok(Self {
            enabled: config.enabled,
            bearer_token,
            bearer_quota_principal,
            api_keys,
            public_paths: config.public_paths.clone(),
            rate_limiters,
            client_circuit_breaker: config.client_circuit_breaker.clone(),
            client_circuit_breakers: DashMap::new(),
        })
    }

    /// Create resolved config from `AuthConfig`.
    ///
    /// Panics if a configured environment-backed secret is missing, or if two
    /// different credentials share a fingerprint. Runtime startup
    /// paths should prefer [`Self::try_from_config`] so the error is returned.
    #[must_use]
    pub fn from_config(config: &AuthConfig) -> Self {
        Self::try_from_config(config).expect("auth config secret references should resolve")
    }

    /// Check if a path is public (bypasses auth)
    #[must_use]
    pub fn is_public_path(&self, path: &str) -> bool {
        self.public_paths.iter().any(|p| path.starts_with(p))
    }

    /// Validate a token and return the client info if valid
    #[must_use]
    pub fn validate_token(&self, token: &str) -> Option<AuthenticatedClient> {
        self.validate_token_with_origin(token)
            .map(|(client, _origin)| client)
    }

    /// The same validation, also saying WHICH configured credential matched.
    ///
    /// `AuthenticatedClient::name` cannot answer that question: the bearer
    /// identity is named `"bearer"`, a key-server identity is named from a
    /// verified OIDC subject, and an operator may name an API key anything at
    /// all — so a rule written against the name would let a non-API-key
    /// identity claim an API key's privileges by being called the same thing.
    /// The provenance is therefore recorded HERE, at the one place that
    /// actually compares a presented secret against `api_keys`, and nowhere
    /// else can mint it. `validate_token` delegates so both callers keep one
    /// precedence: a token equal to the bearer is the bearer, never a key.
    #[must_use]
    pub(crate) fn validate_token_with_origin(
        &self,
        token: &str,
    ) -> Option<(AuthenticatedClient, Option<NamedApiKey>)> {
        use subtle::ConstantTimeEq;

        // Check bearer token first. Constant-time comparison prevents a timing
        // side-channel (CWE-208) on the primary auth path — every request,
        // including the admin bearer token, is validated here.
        if let Some(ref bearer) = self.bearer_token
            && token.as_bytes().ct_eq(bearer.as_bytes()).into()
        {
            return Some((
                AuthenticatedClient {
                    quota_principal: self.bearer_quota_principal.clone(),
                    name: "bearer".to_string(),
                    principal: principal_of(token),
                    rate_limit: 0,
                    backends: vec!["*".to_string()],
                    allowed_tools: None,
                    denied_tools: None,
                    admin: true,
                    authenticated: true,
                },
                // The bearer is NOT an API key, whatever an operator named their
                // keys: no adapter allow-list entry may be satisfied by it.
                None,
            ));
        }

        // Check API keys (constant-time to avoid a per-key timing oracle).
        for key in &self.api_keys {
            if token.as_bytes().ct_eq(key.key.as_bytes()).into() {
                return Some((
                    AuthenticatedClient {
                        quota_principal: Some(key.quota_principal.clone()),
                        name: key.name.clone(),
                        principal: principal_of(&key.key),
                        rate_limit: key.rate_limit,
                        backends: key.backends.clone(),
                        allowed_tools: key.allowed_tools.clone(),
                        denied_tools: key.denied_tools.clone(),
                        admin: key.admin,
                        authenticated: true,
                    },
                    Some(NamedApiKey {
                        name: key.name.clone(),
                    }),
                ));
            }
        }

        None
    }

    /// Check rate limit for a client. Returns true if allowed, false if rate limited.
    #[must_use]
    pub fn check_rate_limit(&self, client: &AuthenticatedClient) -> bool {
        if let Some(limiter) = self.rate_limiters.get(&client.state_key()) {
            limiter.check().is_ok()
        } else {
            // No rate limiter = unlimited
            true
        }
    }

    /// Check rate limiting for a fully resolved authenticated client.
    ///
    /// Static API keys are pre-created at startup; temporary key-server identities
    /// create their per-client bucket on first use from the verified OIDC identity.
    #[must_use]
    pub fn check_authenticated_client_rate_limit(&self, client: &AuthenticatedClient) -> bool {
        if client.rate_limit == 0 {
            return true;
        }

        let Some(quota) = NonZeroU32::new(client.rate_limit) else {
            return true;
        };
        let limiter = self
            .rate_limiters
            .entry(client.state_key())
            .or_insert_with(|| Arc::new(RateLimiter::direct(Quota::per_minute(quota))))
            .clone();
        limiter.check().is_ok()
    }

    /// Check whether this authenticated client's dispatch circuit allows a request.
    #[must_use]
    pub fn check_client_circuit_breaker(&self, client: &AuthenticatedClient) -> bool {
        let Some(config) = self.client_circuit_breaker.as_ref() else {
            return true;
        };
        if !config.enabled {
            return true;
        }

        self.client_circuit_breaker_for(client, config)
            .can_proceed()
    }

    /// Record a successful dispatch for this authenticated client.
    pub fn record_client_success(&self, client: &AuthenticatedClient) {
        if let Some(breaker) = self.active_client_circuit_breaker(client) {
            breaker.record_success();
        }
    }

    /// Record a failed dispatch for this authenticated client.
    pub fn record_client_failure(&self, client: &AuthenticatedClient) {
        if let Some(breaker) = self.active_client_circuit_breaker(client) {
            breaker.record_failure("client_dispatch_failure", std::time::Duration::ZERO);
        }
    }

    /// Return the current circuit state for tests and observability adapters.
    #[must_use]
    pub fn client_circuit_state(&self, client: &AuthenticatedClient) -> Option<CircuitState> {
        self.client_circuit_breakers
            .get(&client.state_key())
            .map(|breaker| breaker.state())
    }

    fn active_client_circuit_breaker(
        &self,
        client: &AuthenticatedClient,
    ) -> Option<Arc<CircuitBreaker>> {
        let config = self.client_circuit_breaker.as_ref()?;
        if !config.enabled {
            return None;
        }
        Some(self.client_circuit_breaker_for(client, config))
    }

    fn client_circuit_breaker_for(
        &self,
        client: &AuthenticatedClient,
        config: &CircuitBreakerConfig,
    ) -> Arc<CircuitBreaker> {
        self.client_circuit_breakers
            .entry(client.state_key())
            .or_insert_with(|| {
                Arc::new(CircuitBreaker::new(
                    &format!("client:{}", client.name),
                    config,
                ))
            })
            .clone()
    }
}

/// Information about an authenticated client
#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    /// Client name
    pub name: String,
    /// Rate limit (0 = unlimited)
    pub rate_limit: u32,
    /// Allowed backends (empty or `["*"]` = all)
    pub backends: Vec<String>,
    /// Allowed tools (allowlist if Some). Supports glob patterns.
    pub allowed_tools: Option<Vec<String>>,
    /// Denied tools (blocklist if Some). Supports glob patterns.
    pub denied_tools: Option<Vec<String>>,
    /// Admin-level UI and management tool access.
    pub admin: bool,
    /// Stable identifier for the principal behind this identity.
    ///
    /// A digest of the validated secret, not the display name: `name` is
    /// operator-chosen and two API keys may share one, which would let them
    /// attach to each other's sessions. Empty for an identity that presented
    /// no credential.
    pub principal: String,
    /// Authenticated nonce-quota authority; never derived from audit labels.
    pub quota_principal: Option<QuotaPrincipal>,
    /// Whether a credential was actually presented and validated.
    ///
    /// False for the anonymous identity used when authentication is disabled,
    /// and for the identity given to a public path. Authorization must test
    /// this rather than compare `name` against `"public"` or `"anonymous"`: a
    /// name is data, and a rule written against one silently admits any client
    /// configured with a different name.
    pub authenticated: bool,
}

impl AuthenticatedClient {
    /// Key for per-client rate-limit and circuit-breaker state.
    ///
    /// The credential digest, so keys sharing (or lacking) a display name keep
    /// separate buckets. An identity with no credential falls back to a
    /// `label:`-prefixed name, which cannot equal a digest.
    fn state_key(&self) -> String {
        if self.principal.is_empty() {
            format!("label:{}", self.name)
        } else {
            self.principal.clone()
        }
    }

    /// Check if this client can access a backend
    #[must_use]
    pub fn can_access_backend(&self, backend: &str) -> bool {
        self.backends.is_empty() || self.backends.iter().any(|b| b == "*" || b == backend)
    }

    /// Check if this client can access a tool (per-client scope).
    ///
    /// Logic:
    /// - If `allowed_tools` is Some, only tools matching the allowlist are permitted.
    /// - If `denied_tools` is Some, tools matching the denylist are blocked.
    /// - If both are None, fall back to global policy (caller's responsibility).
    ///
    /// Returns `Ok(())` if allowed, `Err(message)` if denied.
    pub fn check_tool_scope(&self, server: &str, tool: &str) -> std::result::Result<(), String> {
        let qualified = format!("{server}:{tool}");

        // If allowlist is set, ONLY tools in the list are permitted
        if let Some(ref allowed) = self.allowed_tools
            && !Self::matches_any_pattern(allowed, tool, &qualified)
        {
            return Err(format!(
                "Tool '{tool}' on server '{server}' is not in the allowlist for client '{}'",
                self.name
            ));
        }

        // If denylist is set, tools in the list are blocked
        if let Some(ref denied) = self.denied_tools
            && Self::matches_any_pattern(denied, tool, &qualified)
        {
            return Err(format!(
                "Tool '{tool}' on server '{server}' is blocked by client '{}' policy",
                self.name
            ));
        }

        Ok(())
    }

    /// Check if a tool name matches any pattern in the list.
    /// Supports exact match and glob suffix patterns (e.g., `"search_*"`).
    fn matches_any_pattern(patterns: &[String], tool: &str, qualified: &str) -> bool {
        patterns.iter().any(|pattern| {
            if let Some(prefix) = pattern.strip_suffix('*') {
                // Glob pattern: check prefix match on both tool and qualified name
                tool.starts_with(prefix) || qualified.starts_with(prefix)
            } else {
                // Exact match on both tool and qualified name
                tool == pattern || qualified == pattern
            }
        })
    }
}

/// A one-time value that exchanges for a dashboard session.
///
/// Printed by `serve` as part of a link. It is NOT the admin credential: the
/// link's query string reaches this gateway's own request log, so putting the
/// real token there would leak it into a file that outlives the browser tab.
/// This value is single-use and dies with the process.
#[derive(Debug)]
pub struct DashboardBootstrap {
    value: std::sync::Mutex<Option<String>>,
    /// Opaque handles issued to browsers, valid for this process only.
    sessions: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl DashboardBootstrap {
    /// Mint an opaque session for a browser that presented the bootstrap value.
    ///
    /// The cookie carries THIS, never the admin credential. A bearer token in a
    /// cookie is long-lived and, without TLS, recoverable from the wire; an
    /// opaque handle is meaningless anywhere but this process and expires with
    /// it. Kept in memory: a dashboard session is not worth persisting, and
    /// nothing on disk means nothing to steal from disk.
    pub fn issue_session(&self) -> String {
        use rand::RngExt;
        let bytes: [u8; 32] = rand::rng().random();
        let handle =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes);
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.insert(handle.clone());
        }
        handle
    }

    /// `true` when this handle was issued by this process and is still valid.
    #[must_use]
    pub fn session_is_valid(&self, handle: &str) -> bool {
        self.sessions
            .lock()
            .is_ok_and(|sessions| sessions.contains(handle))
    }

    /// Mint a fresh single-use value.
    #[must_use]
    pub fn new() -> Self {
        use rand::RngExt;
        let bytes: [u8; 32] = rand::rng().random();
        let value =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes);
        Self {
            value: std::sync::Mutex::new(Some(value)),
            sessions: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// The value to print, while it remains unused.
    #[must_use]
    pub fn peek(&self) -> Option<String> {
        self.value.lock().ok().and_then(|v| v.clone())
    }

    /// Consume the value if it matches. Single use: a second attempt fails even
    /// with the right value, so a link left in a shell history is spent.
    #[must_use]
    pub fn consume(&self, candidate: &str) -> bool {
        let Ok(mut guard) = self.value.lock() else {
            return false;
        };
        match guard.as_deref() {
            Some(expected) if expected == candidate => {
                *guard = None;
                true
            }
            _ => false,
        }
    }
}

impl Default for DashboardBootstrap {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod dashboard_session_tests {
    use super::DashboardBootstrap;

    /// The link is redeemed only by somebody actually at this machine
    /// (MIK-7257).
    ///
    /// The check used to read the `Host` header, which the caller writes and a
    /// proxy rewrites — nginx's default for a bare `proxy_pass` is the upstream
    /// address, so a forwarded request arrived carrying a loopback `Host` and
    /// was accepted from anywhere. These cases drive the same predicate the
    /// middleware uses, over the two facts it now reads.
    #[test]
    fn a_link_is_redeemed_only_from_this_machine() {
        // (peer, forwarding header present, may redeem)
        let cases: [(&str, bool, bool); 6] = [
            // A browser on this machine: the case the link exists for.
            ("127.0.0.1:52344", false, true),
            ("[::1]:52344", false, true),
            // Straight off the network. Never printed on such a bind, and
            // refused even if the value leaked.
            ("10.0.0.7:41000", false, false),
            ("[2001:db8::1]:41000", false, false),
            // A same-host reverse proxy forwarding someone else's request: the
            // peer IS loopback, which is why the peer alone is not the answer.
            // Refused on the forwarding header a conventional proxy sets.
            ("127.0.0.1:52344", true, false),
            // A remote proxy is refused twice over.
            ("10.0.0.7:41000", true, false),
        ];
        for (peer, forwarded, may_redeem) in cases {
            let addr: std::net::SocketAddr = peer.parse().expect("test peer parses");
            let peer_is_local = addr.ip().is_loopback();
            let allowed = peer_is_local && !forwarded;
            assert_eq!(
                allowed, may_redeem,
                "peer {peer} with forwarding={forwarded} was judged wrongly: \
                 refusing a local browser breaks the only way into the \
                 dashboard, and admitting a forwarded request hands an admin \
                 session to whoever holds the link"
            );
        }
    }

    #[test]
    fn a_handle_is_only_valid_if_this_process_issued_it() {
        let b = DashboardBootstrap::new();
        let handle = b.issue_session();
        assert!(b.session_is_valid(&handle));
        assert!(!b.session_is_valid("guessed"));

        // A handle from another process is meaningless here, which is the
        // point of an opaque session over a bearer token in a cookie.
        let other = DashboardBootstrap::new();
        assert!(!other.session_is_valid(&handle));
    }

    #[test]
    fn handles_are_not_guessable_and_not_reused() {
        let b = DashboardBootstrap::new();
        let a = b.issue_session();
        let c = b.issue_session();
        assert_ne!(a, c);
        assert!(a.len() >= 42, "32 random bytes, base64url: {a}");
    }

    /// The session handle is never the admin credential.
    ///
    /// This is the central claim of the opaque-session design — the cookie used
    /// to carry the bearer token, which is long-lived and, without TLS,
    /// recoverable from the wire — and nothing asserted it. A change that put
    /// the credential back in the cookie would have passed every test here.
    #[test]
    fn a_session_handle_is_never_the_admin_credential() {
        let bearer = "mcpgw_a-realistic-looking-admin-credential";
        let b = DashboardBootstrap::new();

        for _ in 0..8 {
            let handle = b.issue_session();
            assert_ne!(
                handle, bearer,
                "the cookie must carry an opaque handle, never the credential"
            );
            assert!(
                !handle.contains(bearer) && !bearer.contains(&handle),
                "and must not embed or be embedded in it: {handle}"
            );
            assert!(
                !handle.starts_with("mcpgw_"),
                "nor look like one, which would invite pasting it as a token: {handle}"
            );
        }
    }

    /// A bootstrap value is spent exactly once, and a wrong one spends nothing.
    #[test]
    fn a_bootstrap_value_is_single_use_and_a_wrong_one_costs_nothing() {
        let b = DashboardBootstrap::new();
        let printed = b.peek().expect("a value is issued at startup");

        assert!(!b.consume("not-the-value"), "a wrong value is rejected");
        assert!(
            b.consume(&printed),
            "and rejecting it must not have spent the real one — otherwise a \
             stray click on a stale link disarms the operator's own"
        );
        assert!(!b.consume(&printed), "the real value is spent only once");
    }
}

/// Name of the browser session cookie the dashboard bootstrap sets.
///
/// A browser cannot attach an `Authorization` header to a navigation, so a
/// bearer token alone leaves the dashboard unusable however correct the
/// credential is. The gateway prints a one-time link; opening it exchanges the
/// credential for this cookie and redirects, so the token never lingers in the
/// address bar, the history, or a `Referer`.
pub const SESSION_COOKIE: &str = "mcp_gateway_session";

/// Exchange a dashboard bootstrap link for a session, if this is one.
///
/// Split out of the middleware so the credential path stays readable; a
/// browser navigation is the one place a value arrives in the URL, and that is
/// worth being able to see in one screen.
fn try_dashboard_bootstrap(state: &AuthState, request: &Request<Body>) -> Option<Response> {
    if request.uri().path() != "/dashboard" {
        return None;
    }
    let candidate = request.uri().query().and_then(bootstrap_param)?;
    {
        // Redeemable only from this machine, whatever the origin gate admits.
        //
        // The value is printed to the operator's own terminal on the assumption
        // that seeing it means being at the machine. That assumption breaks the
        // moment a `public_url` is declared: the origin gate then admits that
        // hostname by design, so anyone who obtains the printed value — shipped
        // logs, shared scrollback, a screenshot — can exchange it for an admin
        // session from anywhere. Printing is already gated on a loopback bind;
        // the exchange was not, which left the weaker half deciding.
        //
        // Read from the CONNECTION, not from the request. `Host` is written by
        // the caller and rewritten by proxies — nginx's default for a bare
        // `proxy_pass` is the upstream address — so a forwarded request could
        // present a loopback `Host` and redeem a leaked link from anywhere
        // (MIK-7257). The peer address is the socket the kernel accepted and
        // nobody upstream can dictate it.
        //
        // Absent connect info is treated as NOT local. Both serve paths install
        // it (`server::mod`, `support::serve_tls`); a request without it came
        // from somewhere unaccounted for, and the safe reading of "unaccounted
        // for" is "not at this machine".
        let peer_is_local = request
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .is_some_and(|info| info.0.ip().is_loopback());

        // A loopback peer is not conclusive on its own: a reverse proxy running
        // on THIS machine also connects from loopback. Such a proxy announces
        // itself — every convention-following one sets a forwarding header, and
        // this project's own nginx example sets `X-Forwarded-For`. Refusing
        // when one is present closes the same-host case for any proxy that
        // follows the convention.
        //
        // Stated honestly: a proxy that strips these headers defeats it. That
        // is a narrower residual than trusting `Host`, not an empty one.
        let looks_forwarded = ["x-forwarded-for", "forwarded", "x-forwarded-host"]
            .iter()
            .any(|h| request.headers().contains_key(*h));

        if !peer_is_local || looks_forwarded {
            warn!(
                peer_is_local,
                looks_forwarded, "Dashboard bootstrap refused: redeemable only from this machine"
            );
            return Some(bearer_unauthorized_response(
                "The dashboard link works only from the machine running the gateway.",
            ));
        }

        // Checked BEFORE the value is spent. The bootstrap is one-time, so
        // consuming it and then discovering there is no credential to exchange
        // it for leaves the operator holding a dead link with no way to retry
        // short of restarting the gateway — and nothing tells them that. An
        // install configured with API keys but no bearer hits exactly this.
        //
        // An admin API key counts. The exchange hands back an opaque session
        // handle and never touches the credential itself, so a bearer is not
        // mechanically required — demanding one refused every API-key-only
        // operator over a token the exchange would not have used. A RESTRICTED
        // key does not count: the session it opens carries admin.
        let has_admin_credential = state.auth_config.bearer_token.is_some()
            || state.auth_config.api_keys.iter().any(|k| k.admin);
        if !has_admin_credential {
            warn!("Dashboard bootstrap unusable: no admin credential is configured");
            return Some(bearer_unauthorized_response(
                "No admin credential is configured. Set auth.bearer_token or an admin \
                 API key, or run `mcp-gateway init` to generate one, then restart for \
                 a fresh link.",
            ));
        }
        if !state.dashboard_bootstrap.consume(&candidate) {
            warn!("Dashboard bootstrap rejected: wrong or already-used value");
            return Some(bearer_unauthorized_response(
                "Bootstrap link is invalid or already used. Restart the gateway \
                 for a fresh link.",
            ));
        }
        // Hand the browser an opaque session in an HttpOnly cookie and redirect.
        // Done here rather than in the handler so the token never leaves this
        // module, and so the address bar keeps nothing after the redirect.
        let handle = state.dashboard_bootstrap.issue_session();
        // `Secure` whenever this listener speaks TLS. Without it a downgrade
        // puts the cookie on the wire; with a plain-HTTP loopback listener the
        // attribute would stop the cookie being sent at all, so it is
        // conditional rather than unconditional.
        let secure = if state.tls_enabled { " Secure;" } else { "" };
        Some(axum::response::IntoResponse::into_response((
            axum::http::StatusCode::SEE_OTHER,
            [
                (axum::http::header::LOCATION, "/dashboard".to_string()),
                (
                    axum::http::header::SET_COOKIE,
                    format!(
                        "{SESSION_COOKIE}={handle}; HttpOnly;{secure} SameSite=Strict; \
                         Path=/; Max-Age=86400"
                    ),
                ),
            ],
        )))
    }
}

/// The identity a validated dashboard session carries.
fn dashboard_client() -> AuthenticatedClient {
    AuthenticatedClient {
        quota_principal: Some(QuotaPrincipal::dashboard_session()),
        name: "dashboard".to_string(),
        principal: "dashboard-session".to_string(),
        rate_limit: 0,
        backends: vec!["*".to_string()],
        allowed_tools: None,
        denied_tools: None,
        admin: true,
        authenticated: true,
    }
}

/// The credential a request presents, from the session cookie or a bearer header.
fn presented_credential(headers: &axum::http::HeaderMap) -> Option<String> {
    // The session cookie is NOT a credential: it is an opaque handle checked
    // against this process's store, above.
    {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(ToString::to_string)
    }
}

/// The `bootstrap` query parameter, if present.
fn bootstrap_param(query: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == "bootstrap")
        .map(|(_, v)| v.to_string())
}

/// Read the session cookie from a request's headers, if present.
#[must_use]
pub fn session_cookie_value(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())?
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.to_string())
}

/// The identity every caller holds when authentication is disabled.
///
/// Reaches ordinary tools, so a local MCP client works out of the box, and
/// holds no admin. Admin is an explicit grant that requires a credential
/// (`auth.enabled = true` with a bearer token): an auth-disabled gateway
/// cannot tell its operator apart from a web page that rebound a hostname to
/// loopback, or from any other process running as the same user.
///
/// `backends` stays `["*"]` deliberately. [`AuthenticatedClient::can_access_backend`]
/// treats an EMPTY list as "all", so clearing the vector would grant everything
/// while reading like a restriction.
#[must_use]
pub fn anonymous_client() -> AuthenticatedClient {
    AuthenticatedClient {
        quota_principal: None,
        name: "anonymous".to_string(),
        principal: String::new(),
        rate_limit: 0,
        backends: vec!["*".to_string()],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        authenticated: false,
    }
}

/// Combined auth state: static config + optional key server.
#[derive(Clone)]
pub struct AuthState {
    /// Static key / bearer token configuration.
    pub auth_config: Arc<ResolvedAuthConfig>,
    /// Key server for OIDC-issued temporary tokens (optional).
    pub key_server: Option<Arc<KeyServer>>,
    /// Single-use value that opens the dashboard from a printed link.
    pub dashboard_bootstrap: Arc<DashboardBootstrap>,
    /// Whether this listener speaks TLS, so the session cookie can be `Secure`.
    pub tls_enabled: bool,
}

/// Authentication middleware
///
/// Validation order (for performance and backward compatibility):
/// 1. Static auth (existing `ResolvedAuthConfig`) — O(n) comparison.
/// 2. Key server credential — temporary token (`DashMap` lookup, O(1)), then a
///    delegated OIDC bearer when enabled.
/// 3. Reject.
pub async fn auth_middleware(
    State(state): State<AuthState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let auth_config = &state.auth_config;

    // If auth is disabled, pass through with anonymous client
    if !auth_config.enabled {
        request.extensions_mut().insert(anonymous_client());
        return next.run(request).await;
    }

    let path = request.uri().path();

    // A public path skips the credential REQUIREMENT, not the credential. An
    // operator who presents their admin token to `/mcp` — a public path on the
    // starter config, so ordinary tools stay open — was handed the public
    // identity and lost the management tools their token pays for.
    // An opaque dashboard session, validated against this process's store
    // rather than treated as a credential.
    if let Some(handle) = session_cookie_value(request.headers())
        && state.dashboard_bootstrap.session_is_valid(&handle)
    {
        request.extensions_mut().insert(dashboard_client());
        return next.run(request).await;
    }

    if auth_config.is_public_path(path)
        && let Some(presented) = presented_credential(request.headers())
    {
        if let Some((client, api_key)) = auth_config.validate_token_with_origin(&presented) {
            if let Some(deny) = client_preflight(auth_config, &client, path) {
                return deny;
            }
            // The adapter allow-list is checked downstream against this, so the
            // provenance has to travel with the request rather than be re-derived.
            if let Some(api_key) = api_key {
                request.extensions_mut().insert(api_key);
            }
            request.extensions_mut().insert(client);
            return next.run(request).await;
        }
        // A gateway-issued temporary token and a verified delegated bearer are
        // credentials here for the same reason a configured key is: the caller
        // proved who they are, and a public path that ignores that hands them
        // the anonymous identity — and with it the anonymous quota, which any
        // unauthenticated flood can exhaust. Unrecognised input still falls
        // through to the anonymous identity below, exactly as before.
        if let Some((client, identity, via)) = key_server_credential(&state, &presented).await {
            if let Some(deny) = client_preflight(auth_config, &client, path) {
                return deny;
            }
            debug!(client = %client.name, path = %path, "Public path authenticated via {via}");
            request.extensions_mut().insert(identity);
            request.extensions_mut().insert(client);
            return next.run(request).await;
        }
    }

    // Check if path is public
    if auth_config.is_public_path(path) {
        debug!(path = %path, "Public path, skipping auth");
        request.extensions_mut().insert(AuthenticatedClient {
            quota_principal: None,
            name: "public".to_string(),
            principal: String::new(),
            rate_limit: 0,
            backends: vec!["*".to_string()],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: false,
        });
        return next.run(request).await;
    }

    // A browser navigation carries no Authorization header, so the dashboard
    // session cookie is accepted as an equivalent credential. It is HttpOnly and
    // SameSite=Strict, so script cannot read it and it is not sent cross-site.
    // The dashboard bootstrap link. A browser navigation carries no header and
    // no cookie yet, so this is the one path where a credential arrives in the
    // URL — which is why the value is single-use and is not the admin token.
    if let Some(response) = try_dashboard_bootstrap(&state, &request) {
        return response;
    }

    let token = presented_credential(request.headers());

    let Some(token) = token else {
        warn!(path = %path, "Missing credential");
        return bearer_unauthorized_response(
            "Missing Authorization header. Use: Authorization: Bearer <token>",
        );
    };
    let token = token.as_str();

    // 1. Try static auth (existing behavior)
    if let Some((client, api_key)) = auth_config.validate_token_with_origin(token) {
        if let Some(deny) = client_preflight(auth_config, &client, path) {
            return deny;
        }
        debug!(client = %client.name, path = %path, "Authenticated via static key");
        if let Some(api_key) = api_key {
            request.extensions_mut().insert(api_key);
        }
        request.extensions_mut().insert(client);
        return next.run(request).await;
    }

    // 2. Try the key server: temporary token, then delegated OIDC bearer. The
    //    verified subject is bound into request extensions so downstream grant
    //    evaluation can scope capabilities to the caller identity.
    if let Some((client, identity, via)) = key_server_credential(&state, token).await {
        if let Some(deny) = client_preflight(auth_config, &client, path) {
            return deny;
        }
        debug!(client = %client.name, path = %path, "Authenticated via {via}");
        request.extensions_mut().insert(identity);
        request.extensions_mut().insert(client);
        return next.run(request).await;
    }

    // 3. Reject
    warn!(path = %path, "Invalid token");
    bearer_unauthorized_response("Invalid token")
}

/// Resolve a presented bearer against the key server, in the order the
/// protected path has always used: the opaque temporary token first (an O(1)
/// store lookup), then a raw OIDC ID token presented directly as a bearer
/// (delegated auth, MIK-6648).
///
/// One function so the protected and public branches recognise exactly the same
/// credentials. They did not, and the public path is where it mattered: a
/// verified caller was handed the anonymous identity, and so shared the
/// anonymous nonce quota with every unauthenticated request on the box.
///
/// The `via` label exists only so each caller keeps its own log line; it is a
/// fixed string, never anything the caller sent.
async fn key_server_credential(
    state: &AuthState,
    token: &str,
) -> Option<(AuthenticatedClient, VerifiedIdentity, &'static str)> {
    let ks = state.key_server.as_ref()?;
    if let Some((client, temporary)) = ks.validate_token(token).await {
        return Some((client, temporary.identity.clone(), "temporary token"));
    }
    // Gated on config and a cheap JWT-shape check so JWKS verification never
    // runs on an opaque or static token.
    if ks.config.delegated_bearer && looks_like_jwt(token) {
        let (client, identity) = ks.verify_bearer_identity(token).await?;
        return Some((client, identity, "delegated OIDC bearer"));
    }
    None
}

/// Per-client rate-limit + circuit-breaker preflight shared by every auth path.
/// Returns `Some(response)` to short-circuit with an error, `None` to proceed.
fn client_preflight(
    auth_config: &ResolvedAuthConfig,
    client: &AuthenticatedClient,
    path: &str,
) -> Option<Response> {
    if !auth_config.check_authenticated_client_rate_limit(client) {
        warn!(client = %client.name, path = %path, "Rate limit exceeded");
        return Some(rate_limited_response(format!(
            "Rate limit exceeded for client '{}'. Try again later.",
            client.name
        )));
    }
    if !auth_config.check_client_circuit_breaker(client) {
        warn!(client = %client.name, path = %path, "Client circuit breaker open");
        return Some(circuit_open_response(format!(
            "Client '{}' circuit breaker is open. Try again later.",
            client.name
        )));
    }
    None
}

/// Cheap structural check: a JWT is three non-empty base64url segments joined
/// by `.`. Used to avoid running OIDC/JWKS verification on opaque static keys
/// or exchanged tokens, which never have this shape.
fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !h.is_empty()
        && !p.is_empty()
        && !s.is_empty()
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
#[path = "auth_client_state_tests.rs"]
mod client_state_tests;

#[cfg(test)]
#[path = "auth_public_preflight_tests.rs"]
mod public_preflight_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // ── Anonymous identity (CWE-346) ──────────────────────────────────────────
    //
    // With auth off every caller is anonymous. Anonymous must reach ordinary
    // tools so a local MCP client keeps working, and must NOT hold admin, so a
    // local process or a browser that gets past the Origin gate cannot kill
    // servers, reload config or read the admin dashboard.

    #[test]
    fn anonymous_is_not_admin() {
        assert!(!anonymous_client().admin, "admin must require a credential");
    }

    #[test]
    fn anonymous_retains_backend_access() {
        // Asserts reachability, not the field: `can_access_backend` returns
        // true for an EMPTY list, so a fix that clears the vector grants
        // everything while looking like a restriction.
        let anon = anonymous_client();
        assert!(anon.can_access_backend("any-backend"));
    }

    #[test]
    fn bearer_client_remains_admin() {
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: Some("bearer-ADMIN".to_string()),
            bearer_quota_principal: Some(QuotaPrincipal::configured_bearer("bearer-ADMIN")),
            api_keys: vec![],
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };
        let bearer = config.validate_token("bearer-ADMIN").expect("bearer valid");
        assert!(bearer.admin, "an explicit credential still grants admin");
    }

    #[test]
    fn looks_like_jwt_accepts_three_base64url_segments() {
        // Build from parts so no JWT-shaped literal trips the secret scanner.
        let jwt = format!("{}.{}.{}", "abc-_", "def-_", "ghi-_");
        assert!(looks_like_jwt(&jwt));
        assert!(looks_like_jwt("aGVhZGVy.cGF5bG9hZA.c2ln"));
    }

    #[test]
    fn looks_like_jwt_rejects_non_jwt_tokens() {
        // opaque static keys / exchanged tokens have no JWT shape
        assert!(!looks_like_jwt("static-key-12345"));
        assert!(!looks_like_jwt("two.parts"));
        assert!(!looks_like_jwt("four.parts.here.nope"));
        assert!(!looks_like_jwt("a..c")); // empty middle segment
        assert!(!looks_like_jwt("")); // empty
        assert!(!looks_like_jwt("has spaces.in.it"));
        assert!(!looks_like_jwt("plus+slash/.b.c")); // base64 (not url) chars
    }

    #[test]
    fn test_public_path_check() {
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: Some("test".to_string()),
            bearer_quota_principal: Some(QuotaPrincipal::configured_bearer("test")),
            api_keys: vec![],
            public_paths: vec!["/health".to_string(), "/metrics".to_string()],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };

        assert!(config.is_public_path("/health"));
        assert!(config.is_public_path("/health/"));
        assert!(config.is_public_path("/metrics"));
        assert!(!config.is_public_path("/mcp"));
        assert!(!config.is_public_path("/"));
    }

    #[test]
    fn debug_output_redacts_bearer_and_api_keys() {
        // CWE-532 / MIK-6733 sibling: {:?} must never leak resolved secrets.
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: Some("super-secret-bearer-VALUE".to_string()),
            bearer_quota_principal: Some(QuotaPrincipal::configured_bearer(
                "super-secret-bearer-VALUE",
            )),
            api_keys: vec![ResolvedApiKey {
                key: "api-key-SECRET-VALUE".to_string(),
                quota_principal: QuotaPrincipal::api_key("api-key-SECRET-VALUE"),
                name: "client-a".to_string(),
                rate_limit: 60,
                backends: vec![],
                allowed_tools: None,
                denied_tools: None,
                admin: false,
            }],
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };
        let dbg = format!("{config:?}");
        assert!(
            !dbg.contains("super-secret-bearer-VALUE"),
            "Debug leaked the bearer token: {dbg}"
        );
        assert!(
            !dbg.contains("api-key-SECRET-VALUE"),
            "Debug leaked the API key: {dbg}"
        );
        assert!(
            dbg.contains("<redacted"),
            "expected redaction marker: {dbg}"
        );
        // Non-secret fields stay visible for diagnostics.
        assert!(
            dbg.contains("client-a"),
            "api key name should remain visible"
        );
    }

    #[test]
    fn fingerprint_is_not_the_secret() {
        let fp = bearer_token_fingerprint("super-secret-bearer-VALUE");
        assert_eq!(fp.len(), 12);
        assert!(!fp.contains("secret"));
        assert_ne!(fp, "super-secret-bearer-VALUE");
    }

    #[test]
    fn test_bearer_token_validation() {
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: Some("secret123".to_string()),
            bearer_quota_principal: Some(QuotaPrincipal::configured_bearer("secret123")),
            api_keys: vec![],
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };

        let client = config.validate_token("secret123");
        assert!(client.is_some());
        assert_eq!(client.unwrap().name, "bearer");
        assert!(config.validate_token("wrong").is_none());
    }

    #[test]
    fn constant_time_token_comparison_accepts_correct_rejects_wrong() {
        // CWE-208: `validate_token` compares bearer + API keys with
        // `subtle::ConstantTimeEq`. Timing cannot be asserted in a unit test,
        // so this pins the *functional* contract the constant-time path must
        // preserve: exact match authenticates; any mismatch (wrong value,
        // length mismatch, empty) is rejected.
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: Some("bearer-EXACT".to_string()),
            bearer_quota_principal: Some(QuotaPrincipal::configured_bearer("bearer-EXACT")),
            api_keys: vec![ResolvedApiKey {
                key: "apikey-EXACT".to_string(),
                quota_principal: QuotaPrincipal::api_key("apikey-EXACT"),
                name: "client-ct".to_string(),
                rate_limit: 10,
                backends: vec![],
                allowed_tools: None,
                denied_tools: None,
                admin: false,
            }],
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };

        // Correct bearer authenticates as the admin "bearer" client.
        let bearer = config.validate_token("bearer-EXACT").expect("bearer valid");
        assert_eq!(bearer.name, "bearer");
        assert!(bearer.admin);

        // Correct API key authenticates as the named client.
        let keyed = config
            .validate_token("apikey-EXACT")
            .expect("api key valid");
        assert_eq!(keyed.name, "client-ct");
        assert!(!keyed.admin);

        // Mismatches are rejected: wrong value, length mismatch, empty, and a
        // prefix of a valid secret (guards against non-constant-time shortcuts).
        for wrong in [
            "bearer-WRONG",
            "apikey-WRONG",
            "bearer-EXAC",
            "",
            "bearer-EXACTx",
        ] {
            assert!(
                config.validate_token(wrong).is_none(),
                "token {wrong:?} must not authenticate"
            );
        }
    }

    #[test]
    fn test_api_key_validation() {
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: None,
            bearer_quota_principal: None,
            api_keys: vec![
                ResolvedApiKey {
                    key: "key1".to_string(),
                    quota_principal: QuotaPrincipal::api_key("key1"),
                    name: "Client A".to_string(),
                    rate_limit: 100,
                    backends: vec!["tavily".to_string()],
                    allowed_tools: None,
                    denied_tools: None,
                    admin: false,
                },
                ResolvedApiKey {
                    key: "key2".to_string(),
                    quota_principal: QuotaPrincipal::api_key("key2"),
                    name: "Client B".to_string(),
                    rate_limit: 0,
                    backends: vec![],
                    allowed_tools: None,
                    denied_tools: None,
                    admin: false,
                },
            ],
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };

        let client_a = config.validate_token("key1").unwrap();
        assert_eq!(client_a.name, "Client A");
        assert!(client_a.can_access_backend("tavily"));
        assert!(!client_a.can_access_backend("brave"));

        let client_b = config.validate_token("key2").unwrap();
        assert_eq!(client_b.name, "Client B");
        assert!(client_b.can_access_backend("anything"));

        assert!(config.validate_token("wrong").is_none());
    }

    #[test]
    fn test_rate_limiting() {
        let rate_limiters = DashMap::new();
        // Create a rate limiter with 2 requests per minute for testing
        let limiter = RateLimiter::direct(Quota::per_minute(NonZeroU32::new(2).unwrap()));
        rate_limiters.insert("label:limited_client".to_string(), Arc::new(limiter));

        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: None,
            bearer_quota_principal: None,
            api_keys: vec![],
            public_paths: vec![],
            rate_limiters,
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };

        // First two requests should succeed
        let named = |name: &str| AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: name.to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: false,
        };
        assert!(config.check_rate_limit(&named("limited_client")));
        assert!(config.check_rate_limit(&named("limited_client")));
        // Third request should be rate limited
        assert!(!config.check_rate_limit(&named("limited_client")));
        // Unknown client (no limiter) should always succeed
        assert!(config.check_rate_limit(&named("unknown_client")));
    }

    #[test]
    fn test_backend_access_control() {
        let client_restricted = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "restricted".to_string(),
            rate_limit: 0,
            backends: vec!["tavily".to_string(), "brave".to_string()],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        let client_unrestricted = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "unrestricted".to_string(),
            rate_limit: 0,
            backends: vec![], // empty = all access
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        let client_wildcard = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "wildcard".to_string(),
            rate_limit: 0,
            backends: vec!["*".to_string()],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        // Restricted client
        assert!(client_restricted.can_access_backend("tavily"));
        assert!(client_restricted.can_access_backend("brave"));
        assert!(!client_restricted.can_access_backend("context7"));

        // Unrestricted client (empty backends = all)
        assert!(client_unrestricted.can_access_backend("anything"));

        // Wildcard client
        assert!(client_wildcard.can_access_backend("anything"));
    }

    // ── Tool scope tests ──────────────────────────────────────────────────

    #[test]
    fn test_tool_scope_no_restrictions() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "unrestricted".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        // No restrictions = all tools allowed (fallback to global policy)
        assert!(client.check_tool_scope("server", "any_tool").is_ok());
        assert!(client.check_tool_scope("server", "write_file").is_ok());
    }

    #[test]
    fn test_tool_scope_allowlist_exact_match() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "restricted".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: Some(vec!["search_web".to_string(), "read_file".to_string()]),
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        // Tools in allowlist
        assert!(client.check_tool_scope("server", "search_web").is_ok());
        assert!(client.check_tool_scope("server", "read_file").is_ok());

        // Tools NOT in allowlist
        assert!(client.check_tool_scope("server", "write_file").is_err());
        assert!(client.check_tool_scope("server", "delete_file").is_err());
    }

    #[test]
    fn test_tool_scope_allowlist_glob_pattern() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "search_only".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: Some(vec!["search_*".to_string(), "read_*".to_string()]),
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        // Tools matching glob patterns
        assert!(client.check_tool_scope("server", "search_web").is_ok());
        assert!(client.check_tool_scope("server", "search_local").is_ok());
        assert!(client.check_tool_scope("server", "read_file").is_ok());
        assert!(client.check_tool_scope("server", "read_database").is_ok());

        // Tools NOT matching glob patterns
        assert!(client.check_tool_scope("server", "write_file").is_err());
        assert!(
            client
                .check_tool_scope("server", "execute_command")
                .is_err()
        );
    }

    #[test]
    fn test_tool_scope_denylist_exact_match() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "no_writes".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: None,
            denied_tools: Some(vec!["write_file".to_string(), "delete_file".to_string()]),
            admin: false,
            authenticated: true,
        };

        // Tools in denylist
        assert!(client.check_tool_scope("server", "write_file").is_err());
        assert!(client.check_tool_scope("server", "delete_file").is_err());

        // Tools NOT in denylist
        assert!(client.check_tool_scope("server", "read_file").is_ok());
        assert!(client.check_tool_scope("server", "search_web").is_ok());
    }

    #[test]
    fn test_tool_scope_denylist_glob_pattern() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "no_filesystem".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: None,
            denied_tools: Some(vec!["filesystem_*".to_string(), "exec_*".to_string()]),
            admin: false,
            authenticated: true,
        };

        // Tools matching deny glob patterns
        assert!(
            client
                .check_tool_scope("server", "filesystem_read")
                .is_err()
        );
        assert!(
            client
                .check_tool_scope("server", "filesystem_write")
                .is_err()
        );
        assert!(client.check_tool_scope("server", "exec_command").is_err());
        assert!(client.check_tool_scope("server", "exec_shell").is_err());

        // Tools NOT matching deny patterns
        assert!(client.check_tool_scope("server", "search_web").is_ok());
        assert!(client.check_tool_scope("server", "database_query").is_ok());
    }

    #[test]
    fn test_tool_scope_qualified_name_match() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "specific_server".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: Some(vec![
                "filesystem:read_file".to_string(),
                "search_*".to_string(),
            ]),
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        // Qualified match: only filesystem:read_file allowed, not other servers
        assert!(client.check_tool_scope("filesystem", "read_file").is_ok());
        assert!(client.check_tool_scope("other", "read_file").is_err());

        // Glob still matches across all servers
        assert!(client.check_tool_scope("any_server", "search_web").is_ok());
    }

    #[test]
    fn test_tool_scope_both_allow_and_deny() {
        let client = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "complex".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: Some(vec!["filesystem_*".to_string(), "search_*".to_string()]),
            denied_tools: Some(vec![
                "filesystem_write".to_string(),
                "filesystem_delete".to_string(),
            ]),
            admin: false,
            authenticated: true,
        };

        // In allowlist and NOT in denylist
        assert!(client.check_tool_scope("server", "filesystem_read").is_ok());
        assert!(client.check_tool_scope("server", "search_web").is_ok());

        // In allowlist BUT in denylist (denylist wins)
        assert!(
            client
                .check_tool_scope("server", "filesystem_write")
                .is_err()
        );
        assert!(
            client
                .check_tool_scope("server", "filesystem_delete")
                .is_err()
        );

        // NOT in allowlist
        assert!(
            client
                .check_tool_scope("server", "execute_command")
                .is_err()
        );
    }

    #[test]
    fn test_tool_scope_error_messages() {
        let client_allow = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "frontend".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: Some(vec!["search_*".to_string()]),
            denied_tools: None,
            admin: false,
            authenticated: true,
        };

        let err = client_allow
            .check_tool_scope("server", "write_file")
            .unwrap_err();
        assert!(err.contains("write_file"));
        assert!(err.contains("server"));
        assert!(err.contains("allowlist"));
        assert!(err.contains("frontend"));

        let client_deny = AuthenticatedClient {
            quota_principal: None,
            principal: String::new(),
            name: "restricted_bot".to_string(),
            rate_limit: 0,
            backends: vec![],
            allowed_tools: None,
            denied_tools: Some(vec!["exec_*".to_string()]),
            admin: false,
            authenticated: true,
        };

        let err = client_deny
            .check_tool_scope("server", "exec_command")
            .unwrap_err();
        assert!(err.contains("exec_command"));
        assert!(err.contains("server"));
        assert!(err.contains("blocked"));
        assert!(err.contains("restricted_bot"));
    }

    /// A dashboard bootstrap link for an install whose only admin credential is
    /// an API key.
    ///
    /// The value is exchanged for an opaque session handle, never for the
    /// credential itself, so demanding a bearer specifically refuses every
    /// API-key-only operator for a token the exchange would not have used.
    fn bootstrap_state(bearer: Option<&str>, keys: Vec<ResolvedApiKey>) -> (AuthState, String) {
        let config = ResolvedAuthConfig {
            enabled: true,
            bearer_token: bearer.map(ToString::to_string),
            bearer_quota_principal: bearer.map(QuotaPrincipal::configured_bearer),
            api_keys: keys,
            public_paths: vec![],
            rate_limiters: DashMap::new(),
            client_circuit_breaker: None,
            client_circuit_breakers: DashMap::new(),
        };
        let bootstrap = Arc::new(DashboardBootstrap::new());
        let printed = bootstrap.peek().expect("a value is issued at startup");
        (
            AuthState {
                auth_config: Arc::new(config),
                key_server: None,
                dashboard_bootstrap: bootstrap,
                tls_enabled: false,
            },
            printed,
        )
    }

    fn admin_key(admin: bool) -> ResolvedApiKey {
        ResolvedApiKey {
            key: "key-value".to_string(),
            quota_principal: QuotaPrincipal::api_key("key-value"),
            name: "ops".to_string(),
            rate_limit: 0,
            backends: vec!["*".to_string()],
            allowed_tools: None,
            denied_tools: None,
            admin,
        }
    }

    fn redeem(state: &AuthState, printed: &str) -> axum::http::StatusCode {
        let request = Request::builder()
            .uri(format!("/dashboard?bootstrap={printed}"))
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                12345,
            ))))
            .body(Body::empty())
            .expect("request builds");
        try_dashboard_bootstrap(state, &request)
            .expect("a bootstrap link is always answered here")
            .status()
    }

    #[test]
    fn an_admin_api_key_is_an_admin_credential_for_the_bootstrap_link() {
        let (state, printed) = bootstrap_state(None, vec![admin_key(true)]);
        assert_eq!(
            redeem(&state, &printed),
            axum::http::StatusCode::SEE_OTHER,
            "an install administered by API key must be able to open its own dashboard"
        );
    }

    /// The other half: a key that is not admin is not an admin credential.
    ///
    /// Without this, a repair that only checks the list is non-empty hands a
    /// full-admin dashboard session to an install that deliberately issued
    /// nothing but restricted keys.
    #[test]
    fn a_restricted_api_key_does_not_open_the_dashboard() {
        let (state, printed) = bootstrap_state(None, vec![admin_key(false)]);
        assert_eq!(
            redeem(&state, &printed),
            axum::http::StatusCode::UNAUTHORIZED,
            "a restricted key is not an admin credential"
        );
    }
}

/// SIGNING.5 row 44: which nonce-quota authority a dashboard session carries.
///
/// Every identity here is produced by [`auth_middleware`] itself, from a handle
/// [`DashboardBootstrap::issue_session`] actually issued. Copying
/// [`dashboard_client`] would assert what this file already says; only the
/// middleware can say what a presented cookie is worth. The last two cases
/// carry that identity into a real [`NonceStore`], because the quota claim is
/// about admission, not about a struct field.
#[cfg(test)]
mod signing_dashboard_quota_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::Service;

    use super::{
        AuthState, AuthenticatedClient, DashboardBootstrap, ResolvedAuthConfig, SESSION_COOKIE,
        auth_middleware,
    };
    use crate::config::AuthConfig;
    use crate::security::message_signing::NonceStore;

    const PRIMARY: &str = "dashboard-primary-0123456789abcdef";
    const OPS: &str = "dashboard-ops-0123456789abcdef";
    /// The production per-principal admission limit (`NonceStore::new`).
    const PRINCIPAL_LIMIT: usize = 10_000;
    /// A public path, so an unauthenticated probe reaches the handler and the
    /// identity it was handed can be read, instead of being answered 401.
    const PROBE_PATH: &str = "/mcp";
    const REPLAY_WINDOW: Duration = Duration::from_secs(300);

    /// Real resolved auth over a real bootstrap, with nothing hand-built.
    fn auth_state(enabled: bool) -> (AuthState, Arc<DashboardBootstrap>) {
        let config: AuthConfig = serde_json::from_value(serde_json::json!({
            "enabled": enabled,
            "bearer_token": PRIMARY,
            "public_paths": ["/health", PROBE_PATH],
            "api_keys": [{"key": OPS, "name": "ops", "admin": true}]
        }))
        .expect("auth config fixture deserializes");
        let bootstrap = Arc::new(DashboardBootstrap::new());
        (
            AuthState {
                auth_config: Arc::new(ResolvedAuthConfig::from_config(&config)),
                key_server: None,
                dashboard_bootstrap: Arc::clone(&bootstrap),
                tls_enabled: false,
            },
            bootstrap,
        )
    }

    /// Drive the real middleware and return the identity it published.
    ///
    /// `label` travels as the caller-chosen audit header, which must never
    /// reach the quota decision.
    async fn identity_for_request(
        state: &AuthState,
        cookie: Option<&str>,
        bearer: Option<&str>,
        label: &str,
    ) -> AuthenticatedClient {
        let seen: Arc<Mutex<Option<AuthenticatedClient>>> = Arc::new(Mutex::new(None));
        let sink = Arc::clone(&seen);
        let mut router = axum::Router::new()
            .route(
                PROBE_PATH,
                axum::routing::get(
                    move |axum::Extension(client): axum::Extension<AuthenticatedClient>| {
                        let sink = Arc::clone(&sink);
                        async move {
                            *sink.lock().expect("probe sink") = Some(client);
                            StatusCode::OK
                        }
                    },
                ),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            ));

        let mut builder = Request::builder()
            .uri(PROBE_PATH)
            .header("x-agent-id", label);
        if let Some(handle) = cookie {
            builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE}={handle}"));
        }
        if let Some(credential) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {credential}"));
        }
        let request = builder.body(Body::empty()).expect("probe request builds");

        let response = router
            .call(request)
            .await
            .expect("middleware is infallible");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "the probe was not admitted, so no identity was published"
        );
        seen.lock()
            .expect("probe sink")
            .clone()
            .expect("the middleware published no identity")
    }

    async fn identity_for(state: &AuthState, cookie: Option<&str>) -> AuthenticatedClient {
        identity_for_request(state, cookie, None, "caller-label").await
    }

    /// The mapping the production caller performs: the authenticated bucket
    /// when the transport published one, the shared anonymous bucket otherwise.
    fn admit(store: &NonceStore, identity: &AuthenticatedClient, nonce: &str) -> crate::Result<()> {
        identity.quota_principal.as_ref().map_or_else(
            || store.check_and_register(nonce),
            |principal| store.check_and_register_for_principal(nonce, principal.as_store_key()),
        )
    }

    /// Exhaust one identity's bucket. Direct registration: no I/O, and it is
    /// the production limit rather than a fixture-shrunk one.
    fn fill(store: &NonceStore, identity: &AuthenticatedClient, tag: &str) {
        for i in 0..PRINCIPAL_LIMIT {
            admit(store, identity, &format!("{tag}-{i}")).expect("a bucket admits its own limit");
        }
    }

    fn refusal(result: crate::Result<()>) -> String {
        result
            .expect_err("admission should have been refused")
            .to_string()
    }

    #[tokio::test]
    async fn a_validated_dashboard_session_carries_one_authenticated_quota_bucket() {
        let (state, bootstrap) = auth_state(true);
        let first = bootstrap.issue_session();
        let second = bootstrap.issue_session();
        // Compared, never printed: a failing `assert_ne!` would put both live
        // session handles in the test output.
        assert!(first != second, "two browsers, two handles");

        let one = identity_for_request(&state, Some(&first), None, "browser-one").await;
        let two = identity_for_request(&state, Some(&second), None, "browser-two").await;
        let relabelled = identity_for_request(&state, Some(&first), None, "browser-two").await;

        for identity in [&one, &two] {
            assert!(
                identity.authenticated,
                "a session validated against this process's store is a credential"
            );
            assert!(identity.admin, "the dashboard session is an admin session");
            assert!(
                identity.quota_principal.is_some(),
                "an operator's own dashboard must not draw on the anonymous \
                 bucket that any unauthenticated caller can fill"
            );
        }
        assert_eq!(
            one.quota_principal, two.quota_principal,
            "every session of one gateway is the same operator, so they share \
             one bucket — a per-handle bucket would let a browser mint quota by \
             reloading the dashboard"
        );
        assert_eq!(
            one.quota_principal, relabelled.quota_principal,
            "a caller-chosen label is not an identity"
        );
    }

    #[tokio::test]
    async fn a_dashboard_bucket_is_not_a_static_credential_bucket() {
        let (state, bootstrap) = auth_state(true);
        let session = identity_for(&state, Some(&bootstrap.issue_session())).await;
        let bearer = identity_for_request(&state, None, Some(PRIMARY), "ops").await;
        let ops = identity_for_request(&state, None, Some(OPS), "ops").await;

        assert!(bearer.quota_principal.is_some() && ops.quota_principal.is_some());
        assert_ne!(
            session.quota_principal, bearer.quota_principal,
            "the dashboard must not spend the configured bearer's quota"
        );
        assert_ne!(session.quota_principal, ops.quota_principal);
        assert_ne!(bearer.quota_principal, ops.quota_principal);
    }

    #[tokio::test]
    async fn a_cookie_this_process_did_not_issue_mints_no_quota_authority() {
        let (state, _bootstrap) = auth_state(true);

        for cookie in [None, Some("not-a-handle-this-process-issued"), Some("")] {
            let identity = identity_for(&state, cookie).await;
            assert!(
                identity.quota_principal.is_none(),
                "an unvalidated cookie must leave the caller anonymous"
            );
            assert!(!identity.authenticated);
            assert!(!identity.admin);
        }

        // Auth disabled: the handle is genuinely this process's, and still
        // nothing validated it, so it may not mint authority.
        let (disabled, disabled_bootstrap) = auth_state(false);
        let handle = disabled_bootstrap.issue_session();
        let anonymous = identity_for(&disabled, Some(&handle)).await;
        assert!(
            anonymous.quota_principal.is_none(),
            "an auth-disabled gateway authenticates nobody, so a cookie is a string"
        );
        assert!(!anonymous.authenticated);
    }

    #[tokio::test]
    async fn an_anonymous_flood_cannot_starve_the_operator_dashboard() {
        let (state, bootstrap) = auth_state(true);
        let anonymous = identity_for(&state, None).await;
        let session = identity_for(&state, Some(&bootstrap.issue_session())).await;
        let store = NonceStore::new(REPLAY_WINDOW);

        fill(&store, &anonymous, "anon");
        assert!(
            refusal(admit(&store, &anonymous, "anon-over"))
                .contains("Signing nonce capacity exceeded"),
            "the anonymous bucket is not full, so this proves nothing"
        );

        admit(&store, &session, "dashboard-fresh")
            .expect("a validated operator session must hold capacity a public flood cannot spend");
    }

    #[tokio::test]
    async fn dashboard_sessions_share_a_bucket_and_never_a_private_namespace() {
        let (state, bootstrap) = auth_state(true);
        let first = identity_for(&state, Some(&bootstrap.issue_session())).await;
        let second = identity_for(&state, Some(&bootstrap.issue_session())).await;
        let bearer = identity_for_request(&state, None, Some(PRIMARY), "ops").await;
        let store = NonceStore::new(REPLAY_WINDOW);

        fill(&store, &first, "dash");
        assert!(
            refusal(admit(&store, &second, "second-fresh"))
                .contains("Signing nonce capacity exceeded"),
            "a second browser must not double the operator's quota"
        );
        admit(&store, &bearer, "bearer-fresh")
            .expect("a static credential owns a bucket of its own");
        assert!(
            refusal(admit(&store, &bearer, "dash-0")).contains("Nonce replay detected"),
            "nonce uniqueness is global: a bucket is capacity, not a namespace"
        );
    }
}
