// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! OIDC token verification — JWT signature validation and JWKS caching.
//!
//! # Verification flow
//!
//! 1. Decode the JWT header (no verification) to extract `kid` and `alg`.
//! 2. Find the matching OIDC provider config by `iss` claim.
//! 3. Fetch the provider's JWKS (cached for 1 hour; refreshed on unknown `kid`).
//! 4. Verify the JWT signature and standard claims (`exp`, `iat`, `aud`, `iss`).
//! 5. Apply domain/audience restrictions from the provider config.
//! 6. Return a [`VerifiedIdentity`] with the extracted claims.
//!
//! # Security properties
//!
//! - JWKS fetched only over HTTPS (enforced by the `reqwest` TLS requirement).
//! - Unknown `kid` triggers a single cache refresh before failing; prevents
//!   indefinite re-fetching if the key truly does not exist.
//! - Clock leeway of 60 seconds tolerates minor clock skew between the `IdP` and
//!   the gateway host.
//! - `iat` is checked: tokens issued more than `max_token_age` ago are rejected
//!   to prevent OIDC token replay (default 5 minutes).
//!
//! # PQC Migration Note (issue #116)
//!
//! RS256 / RS384 / RS512 algorithms are accepted here because external OIDC
//! providers (Google, GitHub, Azure AD) issue RSA-signed ID tokens and we cannot
//! control their signing algorithm.  RSA is broken by Shor's algorithm on a CRQC.
//!
//! This module will migrate to ECDSA (ES256/ES384) and EDDSA (Ed25519) when those
//! algorithms are widely supported by `IdP` JWKS endpoints.  ES256 is already
//! supported in this codebase — operators running their own `IdP` (Keycloak, Dex,
//! Authentik) should configure it to issue ES256 tokens as the PQC-transition
//! interim step.  ES256 is not broken by Grover's algorithm at 256-bit key sizes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use jsonwebtoken::{
    Algorithm, DecodingKey, Header, TokenData, Validation,
    jwk::{AlgorithmParameters, JwkSet},
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::config::{KeyServerOidcConfig, KeyServerProviderConfig};

/// Error variants for OIDC verification failures.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// JWT decode / signature verification failed.
    #[error("JWT verification failed: {0}")]
    JwtError(#[from] jsonwebtoken::errors::Error),

    /// The token's issuer does not match any configured provider.
    #[error("Unknown issuer: {0}")]
    UnknownIssuer(String),

    /// The JWT header contains no `kid` field.
    #[error("JWT missing 'kid' field in header")]
    MissingKeyId,

    /// The `kid` in the JWT header is not in the provider's JWKS.
    #[error("Unknown key ID: {0}")]
    UnknownKeyId(String),

    /// The token's `email` domain is not in the configured allow-list.
    #[error("Email domain not allowed: {0}")]
    DomainNotAllowed(String),

    /// No policy rule matches this identity.
    #[error("No policy matched for identity: {0}")]
    NoPolicyMatch(String),

    /// Network or HTTP error while fetching JWKS or the discovery document.
    /// Shown as its category only: the client's own text holds the URL.
    #[error("{}", crate::security::safe_reqwest_message("JWKS fetch error", .0))]
    HttpError(#[from] reqwest::Error),

    /// The OIDC token is older than `max_token_age` (replay protection).
    #[error("OIDC token too old (issued {iat_ago}s ago, max {max}s)")]
    TokenTooOld {
        /// Seconds since the token was issued.
        iat_ago: u64,
        /// Maximum allowed age in seconds.
        max: u64,
    },

    /// The token's issuer in the `iss` claim did not match the config issuer URL.
    #[error("Issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch {
        /// Expected issuer URL.
        expected: String,
        /// Actual issuer URL found in the token.
        actual: String,
    },

    /// The OIDC discovery document returned a non-HTTPS `jwks_uri`.
    #[error("OIDC discovery returned insecure (non-HTTPS) jwks_uri: {0}")]
    InsecureJwksUri(String),

    /// The assertion was relayed by a gateway that keys people without their
    /// login provider (its `tenant` chain ends in the bare `mcp-gateway`).
    #[error(
        "this gateway assertion was relayed by a gateway that does not yet keep login \
         providers apart; upgrade that gateway before this one"
    )]
    MergedAssertionSource,

    /// The issuer built from the assertion's `tenant` is longer than a grant
    /// subject keeps, so two people could compare equal.
    #[error("gateway assertion tenant is too long to key a person")]
    AssertionTenantTooLong,
}

/// Verified identity extracted from a valid OIDC ID token.
#[derive(Clone, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    /// OIDC `sub` claim (opaque user ID).
    pub subject: String,
    /// Email address from the token claims, as the token states it. For
    /// display and audit only: authorization reads [`Self::trusted_email`].
    pub email: String,
    /// Display name (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Group memberships (from custom claims).
    #[serde(default)]
    pub groups: Vec<String>,
    /// Issuer URL.
    pub issuer: String,
    /// The address the verifier's email-trust rule accepted, normalised. Set
    /// only by the verifier; never read from or written to a serialized
    /// record, so a stored or forged record is untrusted.
    #[serde(skip)]
    trusted_email: Option<String>,
}

/// Names the trusted email by presence only.
impl std::fmt::Debug for VerifiedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedIdentity")
            .field("subject", &self.subject)
            .field("email", &self.email)
            .field("name", &self.name)
            .field("groups", &self.groups)
            .field("issuer", &self.issuer)
            .field("trusted_email", &self.trusted_email.is_some())
            .finish()
    }
}

impl VerifiedIdentity {
    /// An identity with no trusted email: email and domain rules never
    /// select it. Only the verifier can produce a trusted one.
    #[must_use]
    pub fn new(
        subject: String,
        email: String,
        name: Option<String>,
        groups: Vec<String>,
        issuer: String,
    ) -> Self {
        Self {
            subject,
            email,
            name,
            groups,
            issuer,
            trusted_email: None,
        }
    }

    /// The email address authorization may use: present only when the
    /// verifier's email-trust rule accepted it. Normalised: the domain is
    /// lowercase without a trailing dot; the local part is as signed.
    #[must_use]
    pub fn trusted_email(&self) -> Option<&str> {
        self.trusted_email.as_deref()
    }

    /// The domain of [`Self::trusted_email`].
    #[must_use]
    pub fn trusted_domain(&self) -> Option<&str> {
        Some(self.trusted_email()?.split_once('@')?.1)
    }

    /// Test fixtures: trust this identity's `email` as if the verifier had.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_trusted_email(mut self) -> Self {
        self.trusted_email = normalize_email(&self.email);
        self
    }

    /// Stable, collision-safe actor identifier derived from `issuer` + `subject`.
    ///
    /// A naive `format!("oidc:{issuer}:{subject}")` collides when an issuer
    /// contains `:` — e.g. issuer `https://idp/a` + subject `b:c` vs issuer
    /// `https://idp/a:b` + subject `c` both render `oidc:https://idp/a:b:c`
    /// (MIK-6702 CP.ID.1). Length-prefixing each component makes the boundary
    /// unambiguous, so distinct (issuer, subject) pairs always map to distinct
    /// ids. Not a role-escalation path (roles come from the verified identity,
    /// not the id), but it prevents audit / user-identity row collisions.
    #[must_use]
    pub fn stable_actor_id(&self) -> String {
        format!(
            "oidc:{}:{}:{}:{}",
            self.issuer.len(),
            self.issuer,
            self.subject.len(),
            self.subject
        )
    }
}

/// Raw claims extracted from an OIDC ID token.
#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    /// Issuer
    iss: String,
    /// Subject
    sub: String,
    /// Audience (may be a single string or an array)
    #[serde(default)]
    aud: serde_json::Value,
    /// Expiry (Unix timestamp) — validated by jsonwebtoken internally
    #[allow(dead_code)]
    exp: u64,
    /// Issued-at (Unix timestamp)
    iat: u64,
    /// Email
    #[serde(default)]
    email: Option<String>,
    /// Whether the provider verified `email` (`true` or `"true"` only).
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    /// Google's hosted (Workspace) domain.
    #[serde(default)]
    hd: Option<serde_json::Value>,
    /// The gateway's own assertion marks an email its sender trusted.
    #[serde(default)]
    email_trusted: Option<serde_json::Value>,
    /// Name
    #[serde(default)]
    name: Option<String>,
    /// Groups (custom claim)
    #[serde(default)]
    groups: Option<Vec<String>>,
    /// The gateway assertion's source login provider, raw: read only under
    /// the `mcp-gateway` provider entry, so any other token's claim of this
    /// name, of any type, is ignored.
    #[serde(default)]
    tenant: Option<serde_json::Value>,
}

/// Turn the claims of a token whose signature, expiry and audience already
/// passed into the identity the gateway authorizes with: the provider's
/// `allowed_domains` membership check, then the identity itself. Every claim
/// that can decide authorization is read here, once, so tests can drive it
/// with plain claims instead of signed tokens.
fn identity_from_claims(
    provider: &KeyServerProviderConfig,
    claims: IdTokenClaims,
) -> Result<VerifiedIdentity, OidcError> {
    // Manual audience check. For an enabled key server, `audiences` is
    // guaranteed to hold a non-blank entry by `KeyServerConfig::validate`;
    // the emptiness guard remains only for directly-constructed providers in
    // unit tests.
    if !provider.audiences.is_empty() {
        check_audience(&claims.aud, &provider.audiences)?;
    }
    // A list without a non-blank entry proves nothing about whom the token
    // was for, so it never yields a trusted email.
    let audience_checked = provider.audiences.iter().any(|a| !a.trim().is_empty());
    let trusted_email = audience_checked
        .then(|| trusted_email(provider, &claims))
        .flatten();

    // Domain allowlist check: membership reads only the trusted address.
    if !provider.allowed_domains.is_empty() {
        let domain = trusted_email.as_deref().and_then(|e| e.split_once('@'));
        let member = domain.is_some_and(|(_, d)| {
            provider
                .allowed_domains
                .iter()
                .any(|a| normalize_domain(a).as_deref() == Some(d))
        });
        if !member {
            let email = claims.email.as_deref().unwrap_or("");
            let shown = email.split('@').next_back().unwrap_or("");
            return Err(OidcError::DomainNotAllowed(shown.to_string()));
        }
    }

    Ok(VerifiedIdentity {
        subject: claims.sub,
        email: claims.email.unwrap_or_default(),
        name: claims.name,
        groups: claims.groups.unwrap_or_default(),
        issuer: identity_issuer(provider, claims.iss, claims.tenant.as_ref())?,
        trusted_email,
    })
}

/// The issuer a verified identity is keyed under. A token under the
/// `mcp-gateway` entry is another gateway's assertion, whose `sub` names a
/// user of the provider in its signed `tenant`: that provider becomes part
/// of the issuer, so one `sub` at two providers gives two identities (grants,
/// client key, exchange cache, control-plane id). No usable tenant: refused,
/// naming the claim only.
fn identity_issuer(
    provider: &KeyServerProviderConfig,
    iss: String,
    tenant: Option<&serde_json::Value>,
) -> Result<String, OidcError> {
    if provider.issuer != crate::identity_propagation::SignedAssertionStrategy::ISSUER {
        return Ok(iss);
    }
    match tenant.and_then(serde_json::Value::as_str) {
        Some(t) if t.trim().is_empty() => Err(missing_tenant()),
        // An older relay already merged its people under the bare issuer.
        Some(t)
            if chain_start(t) == crate::identity_propagation::SignedAssertionStrategy::ISSUER =>
        {
            Err(OidcError::MergedAssertionSource)
        }
        Some(t) => {
            let issuer = gateway_issuer(t);
            // The grant lookup keeps 512 characters of an authority.
            if issuer.chars().count() > GRANT_AUTHORITY_MAX_CHARS {
                return Err(OidcError::AssertionTenantTooLong);
            }
            Ok(issuer)
        }
        None => Err(missing_tenant()),
    }
}

/// How many characters of an authority a grant subject keeps
/// (`HEADER_IDENTITY_MAX_LEN` in the router).
const GRANT_AUTHORITY_MAX_CHARS: usize = 512;

fn missing_tenant() -> OidcError {
    OidcError::JwtError(jsonwebtoken::errors::Error::from(
        jsonwebtoken::errors::ErrorKind::MissingRequiredClaim("tenant".to_owned()),
    ))
}

/// The provider a chain of relays began at: peel nested gateway issuers.
pub(crate) fn chain_start(issuer: &str) -> &str {
    let mut at = issuer;
    while let Some(inner) = gateway_tenant(at) {
        at = inner;
    }
    at
}

/// `mcp-gateway:<byte length>:<tenant>`, the issuer of a received assertion.
pub(crate) fn gateway_issuer(tenant: &str) -> String {
    let base = crate::identity_propagation::SignedAssertionStrategy::ISSUER;
    format!("{base}:{}:{tenant}", tenant.len())
}

/// Inverse of [`gateway_issuer`]: `Some(tenant)` only for a string it could
/// have built (exact decimal length, tenant not blank).
pub(crate) fn gateway_tenant(issuer: &str) -> Option<&str> {
    let base = crate::identity_propagation::SignedAssertionStrategy::ISSUER;
    let (len, tenant) = issuer
        .strip_prefix(base)?
        .strip_prefix(':')?
        .split_once(':')?;
    let exact = len == tenant.len().to_string();
    (exact && !tenant.trim().is_empty()).then_some(tenant)
}

/// The provider entry an identity's issuer belongs to, for rule matching:
/// every received assertion belongs to the `mcp-gateway` entry.
pub(crate) fn entry_issuer(issuer: &str) -> &str {
    if gateway_tenant(issuer).is_none() {
        return issuer;
    }
    crate::identity_propagation::SignedAssertionStrategy::ISSUER
}

/// Google's ID-token issuer, in both spellings its documentation allows.
const GOOGLE_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// Whether `issuer` is Google, whose email trust is built in (the `hd` rule)
/// rather than opted in.
pub(crate) fn is_google_issuer(issuer: &str) -> bool {
    GOOGLE_ISSUERS.contains(&issuer)
}

/// Google's own consumer domains: Google is the authority for these, so a
/// verified address there needs no `hd`.
const GOOGLE_CONSUMER_DOMAINS: [&str; 2] = ["gmail.com", "googlemail.com"];

/// The one email-trust rule. The address counts, normalised, only when:
/// - Google issued it: verified, and `hd` names its domain (or the domain is
///   Google's own consumer domain). Built in; the opt-in neither grants nor
///   waives this.
/// - the gateway's own signed assertion carries it: the provider opts in and
///   the sender marked the address trusted.
/// - any other provider issued it: the provider opts in (`email_trusted`) and
///   marked it verified.
///
/// Callers apply it only after a passed audience check.
fn trusted_email(provider: &KeyServerProviderConfig, claims: &IdTokenClaims) -> Option<String> {
    let email = normalize_email(claims.email.as_deref()?)?;
    let (_, domain) = email.split_once('@')?;
    let verified = is_true(claims.email_verified.as_ref());
    let issuer = provider.issuer.as_str();
    let trusted = if is_google_issuer(issuer) {
        let hd = claims.hd.as_ref().and_then(serde_json::Value::as_str);
        let hosted = hd.and_then(normalize_domain);
        verified && (GOOGLE_CONSUMER_DOMAINS.contains(&domain) || hosted.as_deref() == Some(domain))
    } else if issuer == crate::identity_propagation::SignedAssertionStrategy::ISSUER {
        provider.email_trusted && claims.email_trusted == Some(serde_json::Value::Bool(true))
    } else {
        provider.email_trusted && verified
    };
    trusted.then_some(email)
}

/// `email_verified` counts only as JSON `true` or the string `"true"`.
fn is_true(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => s == "true",
        _ => false,
    }
}

/// The one domain normaliser, for addresses, `hd` and rule criteria: one
/// trailing dot dropped, then non-empty DNS labels (ASCII letters, digits,
/// inner hyphens, at most 63 bytes each, 253 in all), lowercased. `None` for
/// anything else, which then never matches.
pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let domain = raw.strip_suffix('.').unwrap_or(raw);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let ok = domain.len() <= 253 && domain.split('.').all(label_ok);
    ok.then(|| domain.to_ascii_lowercase())
}

/// The one address normaliser: exactly one `@`, a non-empty local part of
/// printable ASCII kept verbatim (no whitespace or control characters), and
/// a domain [`normalize_domain`] accepts. `None` for anything else.
pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let (local, domain) = raw.split_once('@')?;
    let local_ok = !local.is_empty() && local.bytes().all(|b| b.is_ascii_graphic() && b != b'@');
    let domain = normalize_domain(domain)?;
    local_ok.then(|| format!("{local}@{domain}"))
}

/// [`identity_from_claims`] over a JSON claims object, for tests elsewhere in
/// the crate (`IdTokenClaims` stays private).
///
/// # Panics
///
/// When `claims` is not a valid claims object (a broken test fixture).
#[cfg(test)]
pub(crate) fn identity_from_claims_json(
    provider: &KeyServerProviderConfig,
    claims: serde_json::Value,
) -> Result<VerifiedIdentity, OidcError> {
    let claims: IdTokenClaims = serde_json::from_value(claims).expect("fixture claims");
    identity_from_claims(provider, claims)
}

/// Cached JWKS entry.
struct CachedJwks {
    keys: JwkSet,
    fetched_at: Instant,
    ttl: Duration,
}

impl CachedJwks {
    fn is_stale(&self) -> bool {
        self.fetched_at.elapsed() >= self.ttl
    }
}

/// Minimal OIDC discovery document (`.well-known/openid-configuration`).
/// Only the fields needed to locate and trust the signing keys are parsed.
#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    issuer: String,
    jwks_uri: String,
}

/// Cached `jwks_uri` resolved from an issuer's discovery document.
struct CachedDiscovery {
    jwks_uri: String,
    fetched_at: Instant,
    ttl: Duration,
}

impl CachedDiscovery {
    fn is_stale(&self) -> bool {
        self.fetched_at.elapsed() >= self.ttl
    }
}

/// JWKS cache — one entry per OIDC issuer.
pub struct JwksCache {
    inner: DashMap<String, CachedJwks>,
    /// Resolved `jwks_uri` per issuer, from the OIDC discovery document.
    discovery: DashMap<String, CachedDiscovery>,
    http: reqwest::Client,
    /// How long to cache a fetched JWKS (default 1 hour).
    ttl: Duration,
}

impl JwksCache {
    /// Create with default 1-hour TTL.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: DashMap::new(),
            discovery: DashMap::new(),
            http: reqwest::Client::builder()
                .referer(false)
                .https_only(true)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
            ttl: Duration::from_secs(3600),
        }
    }

    /// Test-only constructor injecting a custom HTTP client.
    ///
    /// Lets an in-process integration test point the JWKS fetch at a
    /// self-signed-certificate test server (e.g. the gateway's own
    /// `/auth/token` handler under test, MIK-6729) without weakening the
    /// production `https_only(true)` default client built by [`Self::new`].
    /// Compiled out of non-test builds entirely — there is no way to reach
    /// this constructor from production code.
    #[cfg(test)]
    pub(crate) fn with_http_client(http: reqwest::Client) -> Self {
        Self {
            inner: DashMap::new(),
            discovery: DashMap::new(),
            http,
            ttl: Duration::from_secs(3600),
        }
    }

    /// Resolve the `jwks_uri` for `issuer` from its OIDC discovery document
    /// (`discovery_url`, conventionally `{issuer}/.well-known/openid-configuration`).
    ///
    /// The discovered `issuer` field MUST equal the requested issuer (mix-up
    /// defense, `OpenID Connect Discovery` §4.3), and the returned `jwks_uri` must
    /// be HTTPS. Results are cached for the same TTL as JWKS.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError`] on fetch/parse failure, issuer mismatch, or a
    /// non-HTTPS `jwks_uri`.
    pub async fn resolve_jwks_uri(
        &self,
        issuer: &str,
        discovery_url: &str,
    ) -> Result<String, OidcError> {
        if let Some(cached) = self.discovery.get(issuer)
            && !cached.is_stale()
        {
            return Ok(cached.jwks_uri.clone());
        }

        debug!(issuer = %issuer, "Fetching OIDC discovery from {discovery_url}");
        let doc: OidcDiscoveryDocument = self.http.get(discovery_url).send().await?.json().await?;
        let jwks_uri = validate_discovery_document(issuer, doc)?;

        self.discovery.insert(
            issuer.to_string(),
            CachedDiscovery {
                jwks_uri: jwks_uri.clone(),
                fetched_at: Instant::now(),
                ttl: self.ttl,
            },
        );
        Ok(jwks_uri)
    }

    /// Return the cached JWKS for `issuer`, or fetch from `jwks_uri` if stale.
    ///
    /// If `force_refresh` is `true`, the cache is bypassed regardless of TTL.
    pub async fn get_or_fetch(
        &self,
        issuer: &str,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<JwkSet, OidcError> {
        if !force_refresh
            && let Some(cached) = self.inner.get(issuer)
            && !cached.is_stale()
        {
            return Ok(cached.keys.clone());
        }

        debug!(issuer = %issuer, "Fetching JWKS from {jwks_uri}");
        let jwks: JwkSet = self.http.get(jwks_uri).send().await?.json().await?;

        self.inner.insert(
            issuer.to_string(),
            CachedJwks {
                keys: jwks.clone(),
                fetched_at: Instant::now(),
                ttl: self.ttl,
            },
        );

        Ok(jwks)
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

/// OIDC token verifier — holds provider configs and the JWKS cache.
pub struct OidcVerifier {
    providers: Vec<KeyServerProviderConfig>,
    jwks_cache: Arc<JwksCache>,
}

impl OidcVerifier {
    /// Create from a list of provider configurations.
    #[must_use]
    pub fn new(providers: Vec<KeyServerProviderConfig>) -> Self {
        Self {
            providers,
            jwks_cache: Arc::new(JwksCache::new()),
        }
    }

    /// Test-only constructor injecting a custom HTTP client into the JWKS
    /// cache. See [`JwksCache::with_http_client`] — same MIK-6729 rationale.
    #[cfg(test)]
    pub(crate) fn with_http_client(
        providers: Vec<KeyServerProviderConfig>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            providers,
            jwks_cache: Arc::new(JwksCache::with_http_client(http)),
        }
    }

    /// Verify an OIDC ID token and return the extracted identity.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError`] if the token is invalid, expired, from an unknown
    /// issuer, signed with an unknown key, or violates domain restrictions.
    pub async fn verify(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
    ) -> Result<VerifiedIdentity, OidcError> {
        // Decode header without verification to extract issuer claim for provider lookup
        let header = jsonwebtoken::decode_header(token)?;

        // Decode unverified to extract the issuer claim for provider lookup
        let unverified_claims = extract_unverified_claims(token)?;
        let issuer = &unverified_claims.iss;

        // Find matching provider config
        let provider = self
            .providers
            .iter()
            .find(|p| &p.issuer == issuer)
            .ok_or_else(|| OidcError::UnknownIssuer(issuer.clone()))?;

        // Validate issuer URL
        if !provider.issuer.starts_with("https://") {
            warn!(issuer = %provider.issuer, "OIDC issuer is not HTTPS");
        }

        // Replay protection: check token age against max_token_age
        let max_age_secs = config.max_token_age_secs;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let iat_ago = now_secs.saturating_sub(unverified_claims.iat);
        if iat_ago > max_age_secs {
            return Err(OidcError::TokenTooOld {
                iat_ago,
                max: max_age_secs,
            });
        }

        // Get kid from header (clone so `header` stays intact for build_validation)
        let kid = header.kid.clone().ok_or(OidcError::MissingKeyId)?;

        // Fetch JWKS (cached; refresh once on unknown kid)
        let jwks_uri = if let Some(uri) = provider.jwks_uri.clone() {
            uri
        } else if provider.auto_discover {
            let discovery_url = provider
                .discovery_url
                .clone()
                .unwrap_or_else(|| default_discovery_url(&provider.issuer));
            self.jwks_cache
                .resolve_jwks_uri(&provider.issuer, &discovery_url)
                .await?
        } else {
            default_jwks_uri(&provider.issuer)
        };

        let decoding_key = self
            .find_decoding_key(&kid, &provider.issuer, &jwks_uri)
            .await?;

        // Build validation config
        let mut validation = build_validation(&header);

        // Disable standard audience validation — we handle it manually below
        // to support both single-string and array forms, and to give a clear error.
        validation.validate_aud = false;

        // Verify signature + exp/iat claims
        let token_data: TokenData<IdTokenClaims> =
            jsonwebtoken::decode(token, &decoding_key, &validation)?;
        let claims = token_data.claims;

        identity_from_claims(provider, claims)
    }

    /// Find a decoding key by `kid`, refreshing the JWKS cache if not found.
    async fn find_decoding_key(
        &self,
        kid: &str,
        issuer: &str,
        jwks_uri: &str,
    ) -> Result<DecodingKey, OidcError> {
        // Try cached JWKS first
        let jwks = self
            .jwks_cache
            .get_or_fetch(issuer, jwks_uri, false)
            .await?;
        if let Some(key) = find_key_in_jwks(&jwks, kid) {
            return Ok(key);
        }

        // Unknown kid: refresh once and retry
        debug!(kid = %kid, "Key not found in cached JWKS, refreshing");
        let jwks = self.jwks_cache.get_or_fetch(issuer, jwks_uri, true).await?;
        find_key_in_jwks(&jwks, kid).ok_or_else(|| OidcError::UnknownKeyId(kid.to_string()))
    }
}

/// Extract claims from a JWT without signature verification.
///
/// Used only to read `iss` and `iat` before we know which provider to use.
fn extract_unverified_claims(token: &str) -> Result<IdTokenClaims, OidcError> {
    // Split the JWT into parts; base64-decode the payload
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() < 2 {
        return Err(OidcError::JwtError(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidToken,
        )));
    }

    let payload =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[1])
            .map_err(|_| {
                OidcError::JwtError(jsonwebtoken::errors::Error::from(
                    jsonwebtoken::errors::ErrorKind::InvalidToken,
                ))
            })?;

    serde_json::from_slice::<IdTokenClaims>(&payload).map_err(|_| {
        OidcError::JwtError(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidToken,
        ))
    })
}

/// Find a JWK by `kid` in a `JwkSet` and convert it to a `DecodingKey`.
fn find_key_in_jwks(jwks: &JwkSet, kid: &str) -> Option<DecodingKey> {
    for jwk in &jwks.keys {
        let jwk_kid = jwk.common.key_id.as_deref().unwrap_or("");
        if jwk_kid != kid {
            continue;
        }

        return match &jwk.algorithm {
            AlgorithmParameters::RSA(rsa) => DecodingKey::from_rsa_components(&rsa.n, &rsa.e).ok(),
            AlgorithmParameters::EllipticCurve(ec) => {
                DecodingKey::from_ec_components(&ec.x, &ec.y).ok()
            }
            // jsonwebtoken marks this enum non-exhaustive. Unknown future key
            // types, along with known unsupported key families, must remain
            // fail-closed until support is implemented.
            _ => None,
        };
    }
    None
}

/// Build a [`Validation`] from the JWT header algorithm.
fn build_validation(header: &Header) -> Validation {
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

/// Validate that the token's `aud` claim contains one of the expected audiences.
fn check_audience(aud_claim: &serde_json::Value, expected: &[String]) -> Result<(), OidcError> {
    // A blank configured entry names no client, so it never matches: config
    // validation requires one non-blank entry, not that every entry is.
    let expected = || expected.iter().filter(|e| !e.trim().is_empty());
    let matches = match aud_claim {
        serde_json::Value::String(s) => expected().any(|e| e == s),
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| expected().any(|e| e == s))),
        _ => false,
    };

    if matches {
        Ok(())
    } else {
        Err(OidcError::JwtError(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidAudience,
        )))
    }
}

/// Derive the default JWKS URI from the issuer URL using OIDC discovery conventions.
fn default_jwks_uri(issuer: &str) -> String {
    let base = issuer.trim_end_matches('/');
    format!("{base}/.well-known/jwks.json")
}

/// Derive the default OIDC discovery document URL from the issuer.
/// Per `OpenID Connect Discovery` §4, this is `{issuer}/.well-known/openid-configuration`.
fn default_discovery_url(issuer: &str) -> String {
    let base = issuer.trim_end_matches('/');
    format!("{base}/.well-known/openid-configuration")
}

/// Validate a fetched OIDC discovery document and extract a trusted `jwks_uri`.
///
/// Enforces the `OpenID Connect Discovery` §4.3 mix-up defense (the document's
/// `issuer` must equal the requested issuer) and rejects a non-HTTPS `jwks_uri`.
fn validate_discovery_document(
    requested_issuer: &str,
    doc: OidcDiscoveryDocument,
) -> Result<String, OidcError> {
    if doc.issuer != requested_issuer {
        return Err(OidcError::IssuerMismatch {
            expected: requested_issuer.to_string(),
            actual: doc.issuer,
        });
    }
    if !doc.jwks_uri.starts_with("https://") {
        return Err(OidcError::InsecureJwksUri(doc.jwks_uri));
    }
    Ok(doc.jwks_uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_jwks_uri_appends_well_known() {
        // GIVEN/WHEN: an issuer URL
        let uri = default_jwks_uri("https://accounts.google.com");

        // THEN: the standard JWKS discovery path is appended
        assert_eq!(uri, "https://accounts.google.com/.well-known/jwks.json");
    }

    #[test]
    fn default_jwks_uri_handles_trailing_slash() {
        // GIVEN: issuer with trailing slash
        let uri = default_jwks_uri("https://accounts.google.com/");

        // THEN: no double slash
        assert_eq!(uri, "https://accounts.google.com/.well-known/jwks.json");
    }

    #[test]
    fn default_discovery_url_appends_openid_configuration() {
        assert_eq!(
            default_discovery_url("https://accounts.google.com/"),
            "https://accounts.google.com/.well-known/openid-configuration"
        );
    }

    #[test]
    fn validate_discovery_accepts_matching_issuer_and_https() {
        let doc = OidcDiscoveryDocument {
            issuer: "https://accounts.google.com".to_string(),
            jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".to_string(),
        };
        let uri = validate_discovery_document("https://accounts.google.com", doc)
            .expect("matching issuer + https jwks_uri must be accepted");
        assert_eq!(uri, "https://www.googleapis.com/oauth2/v3/certs");
    }

    #[test]
    fn validate_discovery_rejects_issuer_mismatch() {
        // Mix-up defense: a document whose issuer differs from the requested one
        // must be rejected even if it is otherwise well-formed.
        let doc = OidcDiscoveryDocument {
            issuer: "https://attacker.invalid".to_string(),
            jwks_uri: "https://attacker.invalid/jwks".to_string(),
        };
        let err = validate_discovery_document("https://accounts.google.com", doc)
            .expect_err("issuer mismatch must be rejected");
        assert!(
            matches!(err, OidcError::IssuerMismatch { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn validate_discovery_rejects_non_https_jwks_uri() {
        let doc = OidcDiscoveryDocument {
            issuer: "https://accounts.google.com".to_string(),
            jwks_uri: "http://accounts.google.com/jwks".to_string(),
        };
        let err = validate_discovery_document("https://accounts.google.com", doc)
            .expect_err("non-https jwks_uri must be rejected");
        assert!(matches!(err, OidcError::InsecureJwksUri(_)), "got {err:?}");
    }

    /// The error of a failed fetch goes to the log and the audit event. Mutant:
    /// it carries the address, where an operator may have put a key.
    #[tokio::test]
    async fn a_failed_fetch_never_names_the_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let answering = format!("http://{}/keys", listener.local_addr().expect("addr"));
        let app = axum::Router::new().route("/keys", axum::routing::get(|| async { "no json" }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let cache = JwksCache::with_http_client(reqwest::Client::new());
        let issuer = "https://idp.invalid";

        // Port 0 is refused by the OS at once.
        for (address, says) in [
            (answering.as_str(), "response parse failed"),
            ("http://127.0.0.1:0/keys", "connection failed"),
        ] {
            let address = format!("{address}?key=planted");
            let discovery = cache.resolve_jwks_uri(issuer, &address).await;
            let keys = cache.get_or_fetch(issuer, &address, false).await;
            for err in [
                discovery.expect_err("no document").to_string(),
                keys.expect_err("no keys").to_string(),
            ] {
                assert!(err.contains(says), "{err}");
                for part in ["planted", "127.0.0.1", "/keys"] {
                    assert!(!err.contains(part), "{part}: {err}");
                }
            }
        }
        server.abort();
    }

    #[test]
    fn check_audience_accepts_string_match() {
        // GIVEN: string aud claim matching expected
        let aud = serde_json::json!("my-client-id");
        let expected = vec!["my-client-id".to_string()];

        // THEN: no error
        assert!(check_audience(&aud, &expected).is_ok());
    }

    #[test]
    fn check_audience_accepts_array_member_match() {
        // GIVEN: array aud claim where one element matches
        let aud = serde_json::json!(["other-client", "my-client-id"]);
        let expected = vec!["my-client-id".to_string()];

        // THEN: no error
        assert!(check_audience(&aud, &expected).is_ok());
    }

    #[test]
    fn check_audience_rejects_no_match() {
        // GIVEN: aud claim with no matching value
        let aud = serde_json::json!("wrong-client");
        let expected = vec!["my-client-id".to_string()];

        // THEN: error
        assert!(check_audience(&aud, &expected).is_err());
    }

    #[test]
    fn check_audience_rejects_empty_array() {
        // GIVEN: empty aud array
        let aud = serde_json::json!([]);
        let expected = vec!["my-client-id".to_string()];

        // THEN: error
        assert!(check_audience(&aud, &expected).is_err());
    }

    #[test]
    fn find_key_rejects_unknown_jwk_types() {
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [{"kid": "future-key", "kty": "FUTURE", "x-vendor": "opaque"}]
        }))
        .expect("unknown JWK types should remain deserializable");

        assert!(find_key_in_jwks(&jwks, "future-key").is_none());
    }

    #[test]
    fn extract_unverified_claims_rejects_malformed_token() {
        // GIVEN: a malformed token (not valid base64url parts)
        let result = extract_unverified_claims("not-a-jwt");

        // THEN: error
        assert!(result.is_err());
    }

    #[test]
    fn verified_identity_serializes_to_json() {
        // GIVEN: a verified identity
        let identity = VerifiedIdentity {
            subject: "12345".to_string(),
            email: "alice@company.com".to_string(),
            name: Some("Alice".to_string()),
            groups: vec!["ml-engineers".to_string()],
            issuer: "https://accounts.google.com".to_string(),
            trusted_email: None,
        };

        // WHEN: serialized to JSON
        let json = serde_json::to_string(&identity).unwrap();

        // THEN: contains expected fields
        assert!(json.contains("alice@company.com"));
        assert!(json.contains("ml-engineers"));
    }

    // MIK-6702.CP.ID.1 — stable_actor_id is collision-safe when an issuer
    // contains ':' (the naive "oidc:{issuer}:{subject}" form would collide).
    #[test]
    fn stable_actor_id_is_collision_safe() {
        let a = VerifiedIdentity {
            subject: "b:c".to_string(),
            email: "x@y".to_string(),
            name: None,
            groups: vec![],
            issuer: "https://idp/a".to_string(),
            trusted_email: None,
        };
        let b = VerifiedIdentity {
            subject: "c".to_string(),
            email: "x@y".to_string(),
            name: None,
            groups: vec![],
            issuer: "https://idp/a:b".to_string(),
            trusted_email: None,
        };
        // Naive format collides: "oidc:https://idp/a:b:c" for both.
        assert_eq!(
            format!("oidc:{}:{}", a.issuer, a.subject),
            format!("oidc:{}:{}", b.issuer, b.subject),
            "precondition: the naive format collides for these inputs"
        );
        // Length-prefixed form keeps them distinct.
        assert_ne!(a.stable_actor_id(), b.stable_actor_id());
    }
}
