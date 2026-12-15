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
//! - Discovery and JWKS are fetched only over HTTPS, or plain HTTP to a
//!   loopback host without any proxy. A remote redirect may not leave the
//!   origin (scheme, host, port) of the URL fetched; a loopback fetch follows
//!   none. A cleartext issuer off this machine is refused at load and at verify.
//! - Unknown `kid` triggers a single cache refresh before failing; prevents
//!   indefinite re-fetching if the key truly does not exist.
//! - Clock leeway of 60 seconds tolerates minor clock skew between the `IdP` and
//!   the gateway host.
//! - `iat` is checked: tokens issued more than `max_token_age` ago are rejected
//!   to prevent OIDC token replay (default 5 minutes).
//!
//! # Signing algorithms
//!
//! RS256, RS384, RS512, ES256 and ES384 are accepted, because each provider
//! picks its own algorithm. Shor's algorithm breaks RSA and elliptic curves
//! alike, so a longer key buys only classical margin. An operator running
//! their own `IdP` should sign with ES384, or with RS256 on a key of at least
//! 3072 bits, and not with ES256. ES256 tokens are still accepted, with one
//! deprecation warning per issuer per verifier.

use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use jsonwebtoken::{
    Algorithm, DecodingKey, Header, Validation,
    jwk::{AlgorithmParameters, JwkSet},
};
use serde::Deserialize;
use tracing::{debug, warn};

use crate::config::{KeyServerOidcConfig, KeyServerProviderConfig};
use crate::key_server::TokenAgeCap;
use crate::personal_accounts::reserved_clients::ReservedClients;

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

    /// Network or HTTP error while fetching JWKS.
    #[error("JWKS fetch error: {0}")]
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

    /// The provider's issuer is a cleartext URL off this machine, so its
    /// discovery document and keys cannot be trusted (MIK-7704).
    /// The issuer is not echoed: it may carry userinfo, a path or a query.
    #[error("OIDC issuer is non-HTTPS and off this machine")]
    InsecureIssuer,

    /// A discovery or JWKS fetch named a cleartext URL off this machine. The
    /// URL is not echoed: an operator-written one may carry a query.
    #[error("OIDC refuses to fetch a non-HTTPS URL off this machine")]
    InsecureFetch,

    /// The HTTP client could not be built at startup, so nothing is fetched.
    #[error("OIDC discovery answered HTTP {0}")]
    DiscoveryStatus(u16),

    #[error("OIDC HTTP client is unavailable; see the startup log")]
    ClientUnavailable,

    /// The token's `nonce` is absent or is not the one this sign-in sent.
    #[error("OIDC token nonce does not match this sign-in")]
    NonceMismatch,
}

impl OidcError {
    /// A fixed code for the refusal, for audit reasons and logs. The error's
    /// text can carry token-supplied strings (an issuer, a key id, a domain),
    /// so a refusal record names the kind only.
    #[must_use]
    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::JwtError(_) => "jwt_invalid",
            Self::UnknownIssuer(_) => "unknown_issuer",
            Self::MissingKeyId => "missing_key_id",
            Self::UnknownKeyId(_) => "unknown_key_id",
            Self::DomainNotAllowed(_) => "domain_not_allowed",
            Self::NoPolicyMatch(_) => "no_policy_match",
            Self::HttpError(_) => "jwks_fetch_failed",
            Self::TokenTooOld { .. } => "token_too_old",
            Self::IssuerMismatch { .. } => "issuer_mismatch",
            Self::InsecureJwksUri(_) => "insecure_jwks_uri",
            Self::InsecureIssuer => "insecure_issuer",
            Self::InsecureFetch => "insecure_fetch",
            Self::DiscoveryStatus(_) => "discovery_status",
            Self::ClientUnavailable => "client_unavailable",
            Self::NonceMismatch => "nonce_mismatch",
        }
    }
}

/// Keep a built client, or log once and keep none: a fallback client would
/// drop the redirect and proxy policy the builder carries.
fn built(client: reqwest::Result<reqwest::Client>) -> Option<reqwest::Client> {
    client
        .inspect_err(|e| warn!(error = %e, "OIDC HTTP client could not be built"))
        .ok()
}

// The verified identity and everything that touches its fields: `checked`,
// `stable_actor_id` and the accessors, in one leaf module.
mod verified;
pub(crate) use verified::Provenance;
pub(crate) use verified::TrustedAddress;
pub use verified::VerifiedIdentity;

/// Proof that this module checked an OIDC id token: the issuer's signature,
/// expiry, audience, verified email and allowed domain. Its field is private,
/// so only this module and its children can make one.
pub(crate) struct OidcTokenChecked {
    _sealed: (),
}

// `VerifiedAssertion` lives in `oidc_identity.rs` (size ceiling).
#[path = "oidc_identity.rs"]
mod identity;
pub(crate) use identity::VerifiedAssertion;

/// The domain of `email` when it has exactly one `@` with a non-empty local
/// part and domain; `None` otherwise. Compare domains only through
/// [`super::email_trust::normalize_domain`], which accepts only ASCII DNS
/// names.
pub(crate) fn email_domain(email: &str) -> Option<&str> {
    let (local, domain) = email.split_once('@')?;
    (!local.is_empty() && !domain.is_empty() && !domain.contains('@')).then_some(domain)
}

/// How a redacting `Debug` names a personal field: by presence only.
fn shown(present: bool) -> &'static str {
    if present { "<present>" } else { "<absent>" }
}

impl std::fmt::Debug for IdTokenClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdTokenClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("exp", &self.exp)
            .field("iat", &self.iat)
            .field("email", &shown(self.email.is_some()))
            .field("email_verified", &self.email_verified)
            .field("name", &shown(self.name.is_some()))
            .field("groups", &shown(self.groups.is_some()))
            .field("hd", &shown(self.hd.is_some()))
            .field(
                "email_trusted",
                &(self.email_trusted == Some(serde_json::Value::Bool(true))),
            )
            .field("nonce", &shown(self.nonce.is_some()))
            .field("azp", &shown(self.azp.is_some()))
            .finish()
    }
}

/// Raw claims extracted from an OIDC ID token. Its `Debug` names the email,
/// name, groups, nonce and azp only by presence: a stray `?claims` cannot log
/// them.
#[derive(Deserialize)]
struct IdTokenClaims {
    /// Issuer
    iss: String,
    /// Subject
    sub: String,
    /// Audience (may be a single string or an array)
    #[serde(default)]
    aud: serde_json::Value,
    /// Expiry (Unix timestamp): required by the decoder, judged by
    /// `clock::jwt_window` after it (MIK-8202).
    exp: u64,
    /// Issued-at (Unix timestamp)
    iat: u64,
    /// Email
    #[serde(default)]
    email: Option<String>,
    /// Whether the identity provider verified `email`. JSON `true` or the
    /// string `"true"` (sent by some providers) count as verified; anything
    /// else does not.
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    /// Name
    #[serde(default)]
    name: Option<String>,
    /// Groups (custom claim)
    #[serde(default)]
    groups: Option<Vec<String>>,
    /// Google's hosted (Workspace) domain.
    #[serde(default)]
    hd: Option<serde_json::Value>,
    /// The gateway's own assertion marks an email its sender trusted.
    #[serde(default)]
    email_trusted: Option<serde_json::Value>,
    /// The sign-in's `nonce` (OIDC Core §3.1.2.1), raw: any JSON type parses,
    /// and only the consent path ([`verify_consent_token`]) judges it.
    #[serde(default, deserialize_with = "nonce::present")]
    nonce: Option<serde_json::Value>,
    /// Authorized party (OIDC Core §2), raw as `nonce`; a JSON `null` is
    /// present, not absent.
    #[serde(default, deserialize_with = "nonce::present")]
    azp: Option<serde_json::Value>,
}

/// The step after a token's signature and expiry passed: the audience, the
/// email the identity may carry, the provider's domain allowlist, and the
/// identity itself. Every claim that can decide authorization is judged
/// here, once, so rows can drive it with plain claims.
fn identity_from_claims(
    provider: &KeyServerProviderConfig,
    claims: IdTokenClaims,
) -> Result<VerifiedIdentity, OidcError> {
    // Load-time validation guarantees an enabled key server lists a
    // non-blank audience; only providers built directly in unit tests reach
    // here without any.
    if !provider.audiences.is_empty() {
        check_audience(&claims.aud, &provider.audiences)?;
    }
    // Without a non-blank audience nothing proves whom the token was for, so
    // no address is trusted.
    let audience_checked = provider.audiences.iter().any(|a| !a.trim().is_empty());

    // A token naming nobody (empty `sub`) is refused before any other check,
    // so it is always reported as nameless (MIK-8287).
    if !crate::identity_grants::names_someone(&claims.iss, &claims.sub) {
        return Err(identity::missing_subject());
    }
    let verified = matches!(&claims.email_verified, Some(serde_json::Value::Bool(true)))
        || matches!(&claims.email_verified, Some(serde_json::Value::String(v)) if v == "true");
    let evidence = super::email_trust::EmailClaims {
        email: claims.email.as_deref(),
        verified,
        hosted_domain: claims.hd.as_ref().and_then(serde_json::Value::as_str),
        marked: claims.email_trusted == Some(serde_json::Value::Bool(true)),
    };
    let trusted = audience_checked
        .then(|| evidence.trusted(provider))
        .flatten();
    // `email()` shows a verified (or trusted) address or "": display only;
    // authorization reads the trusted address.
    let email = match claims.email {
        Some(address) if verified || trusted.is_some() => address,
        Some(_) => {
            debug!(
                reason = "email_unverified",
                "Dropping unverified OIDC email"
            );
            String::new()
        }
        None => String::new(),
    };

    // Membership reads only the trusted address.
    if !provider.allowed_domains.is_empty() {
        use super::email_trust::{domain_of, normalize_domain};
        let domain = trusted.as_deref().and_then(domain_of);
        let listed = domain.is_some_and(|got| {
            provider
                .allowed_domains
                .iter()
                .any(|want| normalize_domain(want).as_deref() == Some(got))
        });
        if !listed {
            let shown = email_domain(&email).unwrap_or_default().to_string();
            return Err(OidcError::DomainNotAllowed(shown));
        }
    }

    VerifiedIdentity::checked(
        Provenance::OidcToken(OidcTokenChecked { _sealed: () }),
        claims.iss,
        claims.sub,
        email,
        claims.name,
        claims.groups.unwrap_or_default(),
    )
    .map(|identity| identity.with_trusted_email(trusted))
    .ok_or_else(identity::missing_subject)
}

// Test entry points into the claims step live in `oidc_claims_support_tests.rs`
// (size ceiling); only the email-trust rows (part 5) use them.
#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_claims_support_tests.rs"]
pub(crate) mod claims_support_tests;

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    issuer: String,
    jwks_uri: String,
}

#[path = "oidc_jwks_cache.rs"]
mod jwks_cache;
pub use jwks_cache::JwksCache;

/// OIDC token verifier — holds provider configs and the JWKS cache.
pub struct OidcVerifier {
    providers: Vec<KeyServerProviderConfig>,
    jwks_cache: Arc<JwksCache>,
    /// Consent clients: a token naming one is not a caller's identity.
    reserved: ReservedClients,
    /// Issuers already warned about for signing with ES256.
    es256_warned: dashmap::DashSet<String>,
}

impl OidcVerifier {
    /// Create from provider configurations and the reserved consent clients
    /// (required, so a production verifier cannot be built without them).
    #[must_use]
    pub(crate) fn new(providers: Vec<KeyServerProviderConfig>, reserved: ReservedClients) -> Self {
        Self {
            providers,
            jwks_cache: Arc::new(JwksCache::new()),
            reserved,
            es256_warned: dashmap::DashSet::new(),
        }
    }

    /// A verifier for Cloudflare Access assertions: one provider whose issuer
    /// is `https://<team_domain>` and whose keys are the team's certs.
    #[must_use]
    pub(crate) fn cloudflare_access(
        config: &crate::security::caller_identity::CloudflareAccessConfig,
        reserved: ReservedClients,
    ) -> Self {
        Self::new(vec![cloudflare_access_provider(config)], reserved)
    }

    /// Test-only: refuse tokens naming `reserved`.
    #[cfg(test)]
    pub(crate) fn with_reserved(mut self, reserved: ReservedClients) -> Self {
        self.reserved = reserved;
        self
    }

    /// The consent clients this verifier refuses, for wiring rows.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> &ReservedClients {
        &self.reserved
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
            reserved: ReservedClients::none(),
            es256_warned: dashmap::DashSet::new(),
        }
    }

    /// Drop every cached JWKS and discovery document, so the next verify
    /// fetches the provider's current keys (a key rotation seen at once).
    #[cfg(test)]
    pub(crate) fn expire_jwks_for_test(&self) {
        self.jwks_cache.clear_for_test();
    }

    /// As [`Self::with_http_client`], with the cache and fallback lifetimes
    /// set, so a test can let one expire while the other stands.
    #[cfg(test)]
    pub(crate) fn with_ttls(
        providers: Vec<KeyServerProviderConfig>,
        http: reqwest::Client,
        ttl: Duration,
        fallback_ttl: Duration,
    ) -> Self {
        let mut cache = JwksCache::with_http_client(http);
        cache.ttl = ttl;
        cache.fallback_ttl = fallback_ttl;
        Self {
            providers,
            jwks_cache: Arc::new(cache),
            reserved: ReservedClients::none(),
            es256_warned: dashmap::DashSet::new(),
        }
    }

    /// The lifetime of the issuer's recorded discovery entry, if any.
    #[cfg(test)]
    pub(crate) fn discovery_ttl(&self, issuer: &str) -> Option<Duration> {
        self.jwks_cache.discovery.get(issuer).map(|d| d.ttl)
    }

    /// The lifetime of cached `JWKS`.
    #[must_use]
    pub(crate) fn jwks_ttl(&self) -> std::time::Duration {
        self.jwks_cache.ttl
    }

    /// Lapse the issuer's recorded discovery entry now, as if its lifetime
    /// had passed; tests use it instead of sleeping out a real window.
    #[cfg(test)]
    pub(crate) fn expire_discovery(&self, issuer: &str) {
        if let Some(mut entry) = self.jwks_cache.discovery.get_mut(issuer) {
            entry.ttl = Duration::ZERO;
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
        self.verify_inner(token, config)
            .await
            .map(|(identity, _exp, _leeway)| identity)
    }

    /// As [`Self::verify`], and on success also the receipt binding the
    /// caller's owned string — the exact bytes just verified — to the
    /// window that verification judged.
    ///
    /// # Errors
    ///
    /// The same [`OidcError`] as [`Self::verify`].
    pub(crate) async fn verify_checked(
        &self,
        token: String,
        config: &KeyServerOidcConfig,
    ) -> Result<(VerifiedIdentity, VerifiedAssertion), OidcError> {
        let (identity, exp, leeway) = self.verify_inner(&token, config).await?;
        Ok((identity, VerifiedAssertion::verified(token, exp, leeway)))
    }

    async fn verify_inner(
        &self,
        token: &str,
        config: &KeyServerOidcConfig,
    ) -> Result<(VerifiedIdentity, u64, u64), OidcError> {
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

        // Refused here as well as at load: a verifier built without config
        // validation must not trust keys fetched over cleartext.
        if is_cleartext_url(&provider.issuer) {
            return Err(OidcError::InsecureIssuer);
        }

        // Replay protection: check token age against the caller's cap. The
        // `ExpOnly` arm leaves `exp` (judged after `decode` below) as the bound.
        if let TokenAgeCap::MaxIat(max_age_secs) = config.token_age {
            // A clock that reads before 1970 refuses, as an expired token
            // would (MIK-8202): the token's age cannot be known.
            let now_secs = crate::clock::unix_secs().map_err(|_| expired_signature())?;
            let iat_ago = now_secs.saturating_sub(unverified_claims.iat);
            if iat_ago > max_age_secs {
                return Err(OidcError::TokenTooOld {
                    iat_ago,
                    max: max_age_secs,
                });
            }
        }

        // Get kid from header (clone so `header` stays intact for build_validation)
        let kid = header.kid.clone().ok_or(OidcError::MissingKeyId)?;

        // Fetch JWKS (cached; refresh once on unknown kid)
        let jwks_uri = if let Some(uri) = provider.jwks_uri.clone() {
            uri
        } else if provider.auto_discover {
            // An explicit discovery URL is the operator's choice: its failure
            // stands. Only the URL derived from the issuer falls back.
            match provider.discovery_url.as_deref() {
                Some(discovery_url) => {
                    self.jwks_cache
                        .resolve_jwks_uri(&provider.issuer, discovery_url)
                        .await?
                }
                None => {
                    self.jwks_cache
                        .resolve_derived_jwks_uri(&provider.issuer)
                        .await?
                }
            }
        } else {
            default_jwks_uri(&provider.issuer)
        };

        let decoding_key = self
            .find_decoding_key(&kid, &provider.issuer, &jwks_uri)
            .await?;

        let (claims, verified_leeway) = signed_unexpired_claims(token, &header, &decoding_key)?;
        // Only a verified token spends the warning: a forgery names any issuer.
        if header.alg == Algorithm::ES256 && self.es256_warned.insert(claims.iss.clone()) {
            warn!(issuer = %claims.iss, "issuer signs ID tokens with ES256 (P-256), which is deprecated; an operator running that IdP should sign with ES384, or RS256 with a key of at least 3072 bits");
        }
        identity::refuse_reserved(&self.reserved, &claims.aud, claims.azp.as_ref())?;
        let verified_exp = claims.exp;
        identity_from_claims(provider, claims)
            .map(|identity| (identity, verified_exp, verified_leeway))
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
        // The kid comes from a header no signature has vouched for yet: not logged.
        debug!("Key not found in cached JWKS, refreshing");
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

/// The single provider an Access assertion is verified against. The certs
/// path and issuer shape are Cloudflare's published ones; `team_domain` is a
/// bare host by config validation.
pub(crate) fn cloudflare_access_provider(
    config: &crate::security::caller_identity::CloudflareAccessConfig,
) -> KeyServerProviderConfig {
    let issuer = format!("https://{}", config.team_domain);
    KeyServerProviderConfig {
        jwks_uri: Some(format!("{issuer}/cdn-cgi/access/certs")),
        issuer,
        discovery_url: None,
        auto_discover: false,
        audiences: config.audiences.clone(),
        allowed_domains: Vec::new(),
        // An Access identity is a grant subject only: it never reaches an
        // email rule, so its address is never trusted.
        email_trusted: false,
    }
}

/// An id token's claims once its signature verifies under `key` and it has
/// not expired, with the clock leeway that expiry judgement allowed.
///
/// The audience is left to the caller, which accepts a string or a list and
/// names the mismatch. jsonwebtoken judges no time claim: it would read the
/// clock and panic before 1970, so `exp` is judged here on one
/// clock sample instead; `nbf` is not checked.
fn signed_unexpired_claims(
    token: &str,
    header: &Header,
    key: &DecodingKey,
) -> Result<(IdTokenClaims, u64), OidcError> {
    let mut rules = build_validation(header);
    rules.validate_aud = false;
    rules.validate_exp = false;
    rules.validate_nbf = false;
    let claims = jsonwebtoken::decode::<IdTokenClaims>(token, key, &rules)?.claims;
    let window = crate::clock::jwt_window(
        crate::clock::JwtClaimTime::At(claims.exp),
        crate::clock::JwtClaimTime::Absent,
        rules.leeway,
    );
    if window == crate::clock::Validity::Expired {
        return Err(expired_signature());
    }
    Ok((claims, rules.leeway))
}

/// The refusal jsonwebtoken gave an expired token, also given when the clock
/// reads before 1970 and a token's age cannot be judged (MIK-8202).
fn expired_signature() -> OidcError {
    OidcError::JwtError(jsonwebtoken::errors::ErrorKind::ExpiredSignature.into())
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
    // A blank configured entry names no client and never matches.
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

/// `http://` to a loopback host: never leaves the machine. Decided by the
/// classifier the cleartext backend guard uses, so the two cannot drift.
fn is_loopback_http_url(url: &str) -> bool {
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
    // The document is remote input: it may keep a loopback issuer's keys on
    // loopback, but may not point an https issuer at a cleartext URL.
    let loopback_to_loopback =
        is_loopback_http_url(requested_issuer) && is_loopback_http_url(&doc.jwks_uri);
    if !crate::gateway::auth::is_https_url(&doc.jwks_uri) && !loopback_to_loopback {
        return Err(OidcError::InsecureJwksUri(doc.jwks_uri));
    }
    Ok(doc.jwks_uri)
}

#[path = "oidc_nonce.rs"]
mod nonce;
pub(crate) use nonce::verify_consent_token;
#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_reserved_tests.rs"]
mod reserved_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_nonce_tests.rs"]
mod nonce_tests;
#[path = "oidc_redirect.rs"]
mod redirect;
#[cfg(test)]
use redirect::remote_hop_allowed;
use redirect::remote_redirect_policy;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_es256_tests.rs"]
mod es256_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_claims_debug_tests.rs"]
mod claims_debug_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_fallback_tests.rs"]
mod fallback_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "oidc_jwks_cooldown_tests.rs"]
mod cooldown_tests;
