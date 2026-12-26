// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! LLM Key Server — OIDC identity to temporary scoped API keys.
//!
//! This module implements the key server pattern described in RFC-0043:
//!
//! 1. **Token Exchange**: Accept an OIDC identity token (`POST /auth/token`),
//!    verify it against a configured OIDC issuer, map the identity to scopes
//!    via the policy engine, and return a short-lived opaque bearer token.
//!
//! 2. **Validation**: The auth middleware calls [`KeyServer::validate_token`] as
//!    a secondary validation path after the static key check.
//!
//! 3. **Revocation**: `DELETE /auth/token/{jti}` revokes a specific token instantly.
//!    Admin endpoints are guarded by a separate `admin.bearer_token`.
//!
//! 4. **Audit**: Every token lifecycle event is emitted via `tracing::info!` with
//!    structured fields queryable by any log aggregator.
//!
//! # Architecture
//!
//! ```text
//! Request arrives
//!   -> Extract bearer token
//!   -> Try static auth (existing ResolvedAuthConfig)  -- O(n) key comparison
//!   -> Try temporary token (KeyServer.validate_token) -- O(1) DashMap lookup
//!   -> Reject
//! ```
//!
//! The key server is **opt-in**: set `key_server.enabled: true` in the gateway
//! configuration. When disabled, no overhead is incurred.

mod admin_auth;
/// Received assertions at the edges: older middle gateways, exact issuer
/// shapes, eviction, the public-provider safeguard, a real mint and verify.
#[cfg(tp5)]
#[cfg(test)]
mod assertion_chain_tests;
/// Equal `sub` at two providers behind a gateway assertion stays two people.
#[cfg(tp5)]
#[cfg(test)]
mod assertion_tenant_tests;
pub mod audit;
/// The per-identity token cap holds under concurrent mints.
#[cfg(tp5)]
#[cfg(test)]
mod cap_race_tests;
/// The installation key behind `email_hash`.
pub(crate) mod email_hash;
/// Where the `email_hash` installation key lives.
pub(crate) mod email_hmac_store;
/// One WARN per provider whose subjects are email addresses.
#[cfg(tp5)]
#[cfg(test)]
mod email_subject_tests;
/// The one email-trust rule and the address normalisers.
pub(crate) mod email_trust;
#[cfg(tp5)]
#[cfg(test)]
pub(crate) mod email_trust_tests;
pub mod handler;
#[cfg(tp5)]
#[cfg(test)]
mod identity_rules_tests;
mod issuance;
#[cfg(tp5)]
#[cfg(test)]
mod issuance_expiry_tests;
/// The row after an abrupt death, a rotation and a mark fault.
#[cfg(tp5)]
#[cfg(test)]
mod issuance_restart_tests;
/// The mint's issuance row under the failure policy.
#[cfg(test)]
pub(crate) mod issuance_row_tests;
pub mod oidc;
#[cfg(test)]
#[path = "oidc_harness_tests.rs"]
pub(crate) mod oidc_test_harness;
/// The output-only doc tests fail for the reason they name.
#[cfg(tp5)]
#[cfg(test)]
mod output_only_doc_tests;
/// No raw email in key-server output, checked in a child process.
#[cfg(tp5)]
#[cfg(test)]
mod piilog_capture_tests;
/// The hashed audit email's docs rows.
#[cfg(tp5)]
#[cfg(test)]
mod piilog_docs_tests;
pub mod policy;
/// Scope resolution never grants beyond the policy or the request.
#[cfg(tp5)]
#[cfg(test)]
mod scope_invariant_tests;
pub mod store;

use std::sync::Arc;

use tracing::debug;

use crate::config::{KeyServerConfig, KeyServerOidcConfig};
use crate::gateway::auth::{AuthenticatedClient, QuotaPrincipal};
use crate::personal_accounts::reserved_clients::ReservedClients;
use oidc::VerifiedIdentity;
use policy::RequestedScopes;

pub use audit::AuditEvent;
pub use oidc::{JwksCache, OidcVerifier};

/// The age bound a verifier applies on top of `exp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAgeCap {
    /// Refuse a token whose `iat` is more than this many seconds ago
    /// (replay bound for key-server and delegated-bearer tokens).
    MaxIat(u64),
    /// `exp` (with the verifier's leeway) is the only bound. A Cloudflare
    /// Access assertion's `iat` is the session start, so an `iat` cap would
    /// lock every Access user out minutes after login.
    ExpOnly,
}
pub use policy::PolicyEngine;

/// Whether `subject` looks like an email address: one `@`, a non-empty local
/// part and a dotted domain. A plain string test, no regex.
fn is_email_shaped(subject: &str) -> bool {
    oidc::email_domain(subject).is_some_and(|domain| {
        domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
    })
}
pub use store::{InMemoryTokenStore, TemporaryToken, TokenStore};

/// The key server — central coordinator for OIDC token exchange.
///
/// Holds all subsystems and exposes the two methods called from the
/// auth middleware: [`validate_token`](KeyServer::validate_token) and
/// the HTTP handlers in [`handler`].
pub struct KeyServer {
    /// Token store (in-memory `DashMap`)
    pub store: Arc<dyn TokenStore>,
    /// OIDC verifier (JWKS cache + signature verification)
    pub oidc: Arc<OidcVerifier>,
    /// Access policy engine
    pub policy: Arc<PolicyEngine>,
    /// Key server configuration
    pub config: KeyServerConfig,
    /// The installation key behind every audit record's `email_hash`.
    pub(crate) email_key: Arc<email_hash::EmailHashKey>,
    /// The audit log a mint writes its `token.issued` row to, under that
    /// log's failure policy. `None` only where no audit log exists (tests):
    /// the mint then emits tracing only.
    pub(crate) issuance_log: Option<Arc<crate::security::TransparencyLogger>>,
    /// How many credential-revocation signals this key server has sent.
    pub(crate) revocation_signals: std::sync::atomic::AtomicU64,
}

impl KeyServer {
    /// As [`Self::with_reserved_clients`] with no reserved client.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new(config: KeyServerConfig, email_key: Arc<email_hash::EmailHashKey>) -> Self {
        Self::with_reserved_clients(config, email_key, ReservedClients::none())
    }

    /// Create a new key server from configuration, the installation key its
    /// audit records hash emails with, and the consent clients its verifier
    /// refuses (required: an unwired production key server does not compile).
    #[must_use]
    pub(crate) fn with_reserved_clients(
        config: KeyServerConfig,
        email_key: Arc<email_hash::EmailHashKey>,
        reserved: ReservedClients,
    ) -> Self {
        let store = Arc::new(InMemoryTokenStore::for_config(&config));
        let oidc = Arc::new(OidcVerifier::new(config.oidc.clone(), reserved));
        let policy = Arc::new(PolicyEngine::new(config.policies.clone()));

        Self {
            store,
            oidc,
            policy,
            config,
            email_key,
            issuance_log: None,
            revocation_signals: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Write every mint's `token.issued` row to `log`.
    #[must_use]
    pub(crate) fn with_issuance_log(
        mut self,
        log: Arc<crate::security::TransparencyLogger>,
    ) -> Self {
        self.issuance_log = Some(log);
        self
    }

    /// A credential this key server issued may have been revoked: wake every
    /// listener re-check (process-wide), and count it here, so a row can
    /// read exactly this server's signals.
    pub(crate) fn credentials_changed(&self) {
        self.revocation_signals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        crate::events::credentials_changed();
    }

    /// Log one WARN per identity provider whose subjects are email
    /// addresses. The subject is the identifier tokens and revocation key on,
    /// so it reaches audit records as it is; the warning names the provider
    /// and carries only the subject's `email_hash`. Returns whether this call
    /// warned.
    pub(crate) fn note_email_subject(&self, identity: &VerifiedIdentity) -> bool {
        static WARNED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
            std::sync::LazyLock::new(Default::default);
        if !is_email_shaped(identity.subject()) {
            return false;
        }
        let first = WARNED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(identity.issuer().to_owned());
        if first {
            tracing::warn!(
                issuer = %identity.issuer(),
                subject_hash = %self.email_key.hash_subject(identity.subject()),
                "this identity provider's subjects are email addresses: the audit log keeps \
                 them as they are, since tokens and revocation key on the subject"
            );
        }
        first
    }

    /// Validate a bearer token from an incoming request.
    ///
    /// Returns the [`AuthenticatedClient`] and the associated [`TemporaryToken`]
    /// if the token is valid and not expired/revoked. Returns `None` otherwise.
    pub async fn validate_token(
        &self,
        token: &str,
    ) -> Option<(AuthenticatedClient, TemporaryToken)> {
        self.lookup(token).await.valid()
    }

    /// [`validate_token`](Self::validate_token) with the reason a presented
    /// token is not a credential kept (MIK-8286): `Nameless` when the store
    /// holds it but its identity names no one, so the auth middleware refuses
    /// it on every path instead of falling through to the anonymous client.
    /// A stored identity is checked here, when it is read back, never trusted
    /// because it was valid when written: `TokenStore` is a public trait, so a
    /// store may hand back anything.
    pub(crate) async fn lookup(
        &self,
        token: &str,
    ) -> KeyServerLookup<(AuthenticatedClient, TemporaryToken)> {
        let Some(temp) = self.store.get(token).await else {
            return KeyServerLookup::Absent;
        };
        if !crate::identity_grants::names_someone(temp.identity.issuer(), temp.identity.subject()) {
            return KeyServerLookup::Nameless;
        }

        let actor = oidc_client_identity_key(&temp.identity);
        let client = AuthenticatedClient {
            previous_secret: false,
            // The quota follows the verified identity, not this token: a second
            // exchange for the same issuer/subject must not mint a second cap.
            quota_principal: Some(QuotaPrincipal::oidc_identity(&actor)),
            name: actor,
            // A temporary token identifies one principal; its own key is the
            // stable identifier.
            // MIK-6704.IDENT.1a: a tagged digest of the token (MIK-8006).
            principal: crate::gateway::record_principal::InternalPrincipal::new(runtime_principal(
                RuntimeIssuer::KeyServerToken,
                &temp.token,
            )),
            rate_limit: temp.scopes.rate_limit,
            backends: temp.scopes.backends.clone(),
            allowed_tools: if temp.scopes.tools.is_empty() {
                None
            } else {
                Some(temp.scopes.tools.clone())
            },
            denied_tools: None,
            admin: false,
            authenticated: true,
            credential_kind: crate::security::audit::CredentialKind::KeyServerToken,
        };

        let ev = AuditEvent::used(&temp, &self.email_key, None);
        audit::emit(&ev);

        KeyServerLookup::Valid((client, temp))
    }

    /// Verify a raw OIDC ID token (JWT) presented directly as a bearer
    /// ("delegated auth", MIK-6648) and resolve it to a client + identity.
    ///
    /// Unlike [`validate_token`](Self::validate_token) (which looks up a
    /// previously-exchanged opaque token in the store), this verifies the JWT
    /// signature/claims against the configured OIDC providers and resolves the
    /// identity through the same policy engine used by the `/auth/token`
    /// exchange. Returns `None` when verification fails or no policy matches —
    /// i.e. it is fail-closed and never grants access without a policy rule.
    ///
    /// The caller is responsible for gating this on `config.delegated_bearer`.
    pub async fn verify_bearer_identity(
        &self,
        token: &str,
    ) -> Option<(AuthenticatedClient, VerifiedIdentity)> {
        self.verify_bearer(token).await.valid()
    }

    /// [`verify_bearer_identity`](Self::verify_bearer_identity) with the
    /// reason kept (MIK-8286): `Nameless` only when a configured issuer's key
    /// verified the signature and the token's identity names no one (the
    /// verifier's `MissingRequiredClaim("sub")`, raised after the signature
    /// check). A bad signature, an issuer or key this gateway does not trust,
    /// or no matching policy is `Absent`. `Stale` is a token whose signature
    /// verified and whose time is past.
    pub(crate) async fn verify_bearer(
        &self,
        token: &str,
    ) -> KeyServerLookup<(AuthenticatedClient, VerifiedIdentity)> {
        let oidc_config = KeyServerOidcConfig {
            token_age: crate::key_server::TokenAgeCap::MaxIat(self.config.max_oidc_token_age_secs),
        };
        let identity = match self.oidc.verify(token, &oidc_config).await {
            Ok(id) => id,
            Err(oidc::OidcError::JwtError(e))
                if matches!(
                    e.kind(),
                    jsonwebtoken::errors::ErrorKind::MissingRequiredClaim(claim) if claim == "sub"
                ) =>
            {
                debug!("Delegated OIDC bearer names no subject; refused");
                return KeyServerLookup::Nameless;
            }
            Err(e) => {
                debug!(
                    reason = e.reason_code(),
                    "Delegated OIDC bearer verification failed"
                );
                // Both are judged after the signature.
                let stale = match &e {
                    oidc::OidcError::TokenTooOld { .. } => true,
                    oidc::OidcError::JwtError(cause) => matches!(
                        cause.kind(),
                        jsonwebtoken::errors::ErrorKind::ExpiredSignature
                    ),
                    _ => false,
                };
                return if stale {
                    KeyServerLookup::Stale
                } else {
                    KeyServerLookup::Absent
                };
            }
        };
        self.note_email_subject(&identity);

        // Resolve scopes via the same first-match-wins policy engine. No
        // requested-scope narrowing: a delegated bearer takes the policy's
        // full grant for the identity.
        let Ok(scopes) = self
            .policy
            .resolve_scopes(&identity, &RequestedScopes::default())
        else {
            return KeyServerLookup::Absent;
        };

        let actor = oidc_client_identity_key(&identity);
        let client = AuthenticatedClient {
            previous_secret: false,
            // Same identity, same material, same kind as the exchanged token
            // above: one person's two credential mechanisms are one bucket.
            quota_principal: Some(QuotaPrincipal::oidc_identity(&actor)),
            // The verified subject identifies this principal.
            // MIK-6704.IDENT.1a: a tagged digest of the verified subject (MIK-8006).
            principal: crate::gateway::record_principal::InternalPrincipal::new(runtime_principal(
                RuntimeIssuer::OidcBearer,
                &actor,
            )),
            name: actor,
            rate_limit: scopes.rate_limit,
            backends: scopes.backends.clone(),
            allowed_tools: if scopes.tools.is_empty() {
                None
            } else {
                Some(scopes.tools.clone())
            },
            denied_tools: None,
            admin: false,
            authenticated: true,
            credential_kind: crate::security::audit::CredentialKind::OidcBearer,
        };
        KeyServerLookup::Valid((client, identity))
    }
}

/// What a presented key-server credential is (MIK-8286).
#[derive(Debug)]
pub(crate) enum KeyServerLookup<T> {
    /// A credential: who it is.
    Valid(T),
    /// A credential this gateway recognises (a stored token, or a JWT a
    /// configured issuer signed) whose identity names no one: refused as
    /// unauthenticated on every path, never served as anonymous.
    Nameless,
    /// A JWT a configured issuer signed that is expired or too old: refused,
    /// and proven not to be a guess.
    Stale,
    /// Not a credential this key server knows.
    Absent,
}

impl<T> KeyServerLookup<T> {
    /// The credential, if it is one.
    pub(crate) fn valid(self) -> Option<T> {
        match self {
            Self::Valid(found) => Some(found),
            Self::Nameless | Self::Stale | Self::Absent => None,
        }
    }
}

/// Who issued a runtime identity; each issuer has its own principal tag.
#[derive(Clone, Copy)]
enum RuntimeIssuer {
    KeyServerToken,
    OidcBearer,
}

/// MIK-8006: the principal of an identity issued at runtime. Configured
/// credentials own the 12-hex space (`principal_of`, `principal_of_digest`);
/// this is `<tag>:<full SHA-256 hex>`, and `:` never occurs in hex, so it can
/// equal neither a configured principal nor one under the other tag.
fn runtime_principal(issuer: RuntimeIssuer, material: &str) -> String {
    let tag = match issuer {
        RuntimeIssuer::KeyServerToken => "kst",
        RuntimeIssuer::OidcBearer => "oidc",
    };
    format!("{tag}:{}", crate::hashing::sha256_hex(material.as_bytes()))
}

fn oidc_client_identity_key(identity: &VerifiedIdentity) -> String {
    // Collision-safe (length-prefixed) — see VerifiedIdentity::stable_actor_id
    // (MIK-6702 CP.ID.1). Kept identical to the control-plane actor_id so a user
    // maps to one stable identity across both surfaces.
    identity.stable_actor_id()
}

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;

    fn identity(subject: &str, email: &str, issuer: &str) -> VerifiedIdentity {
        VerifiedIdentity::for_test(
            subject.to_string(),
            email.to_string(),
            None,
            vec![],
            issuer.to_string(),
        )
    }

    #[test]
    fn oidc_client_identity_key_uses_issuer_and_subject_not_email() {
        let first = identity(
            "same-subject",
            "shared@example.com",
            "https://issuer-a.example",
        );
        let second = identity(
            "same-subject",
            "shared@example.com",
            "https://issuer-b.example",
        );
        let missing_email = identity("subject-without-email", "", "https://issuer-a.example");

        assert_eq!(
            oidc_client_identity_key(&first),
            // Length-prefixed, collision-safe (MIK-6702 CP.ID.1):
            // issuer "https://issuer-a.example" len 24, subject "same-subject" len 12.
            "oidc:24:https://issuer-a.example:12:same-subject"
        );
        assert_ne!(
            oidc_client_identity_key(&first),
            oidc_client_identity_key(&second)
        );
        assert_eq!(
            oidc_client_identity_key(&missing_email),
            // issuer len 24, subject "subject-without-email" len 21.
            "oidc:24:https://issuer-a.example:21:subject-without-email"
        );
    }

    /// MIK-8286 R9: a stored identity is refused when it is read back, never
    /// trusted because it was valid when written. A live token whose identity
    /// names nobody (empty subject, or empty issuer) validates as no token.
    /// Mutant: the read-back check removed from the lookup.
    #[tokio::test]
    async fn a_stored_token_whose_identity_names_nobody_is_refused() {
        let ks = KeyServer::new(
            KeyServerConfig::default(),
            crate::key_server::email_hash::EmailHashKey::for_test(),
        );
        for (bearer, subject, issuer) in [
            ("mcpgw_nameless_subject", "", "https://issuer.invalid"),
            ("mcpgw_nameless_issuer", "sub", ""),
        ] {
            store::activate_for_test(
                ks.store.as_ref(),
                ks.config.token_ttl_secs,
                TemporaryToken {
                    issuance_row: None,
                    jti: format!("jti-{bearer}"),
                    token: bearer.to_string(),
                    identity: identity(subject, "u@corp.invalid", issuer),
                    scopes: store::TokenScopes::default(),
                    iat: 0,
                    exp: u64::MAX,
                    client_ip: None,
                },
            );
            assert!(ks.store.get(bearer).await.is_some(), "the store holds it");
            assert!(
                ks.validate_token(bearer).await.is_none(),
                "{bearer}: a stored identity that names nobody is no credential"
            );
        }
    }

    #[tokio::test]
    async fn oidc_token_with_empty_backends_reaches_none() {
        // BACKENDGRANT.1: the token's scopes are copied as-is, and an empty
        // backend list means none, never "all".
        let ks = KeyServer::new(
            KeyServerConfig::default(),
            crate::key_server::email_hash::EmailHashKey::for_test(),
        );
        let token = TemporaryToken {
            issuance_row: None,
            jti: "jti-empty".to_string(),
            token: "mcpgw_empty_backends".to_string(),
            identity: identity("sub", "u@corp.invalid", "https://issuer.invalid"),
            scopes: store::TokenScopes::default(),
            iat: 0,
            exp: u64::MAX,
            client_ip: None,
        };
        store::activate_for_test(ks.store.as_ref(), ks.config.token_ttl_secs, token);
        let (client, _) = ks
            .validate_token("mcpgw_empty_backends")
            .await
            .expect("token is live");
        assert!(!client.can_access_backend("x"));
    }

    /// MIK-8006 RTPRIN.1: configured credentials own the 12-lowercase-hex
    /// principals; a key-server token's principal is outside that space, so
    /// a static bearer configured with the same text is another caller.
    #[tokio::test]
    async fn key_server_token_principal_is_outside_the_configured_space() {
        let ks = KeyServer::new(
            KeyServerConfig::default(),
            crate::key_server::email_hash::EmailHashKey::for_test(),
        );
        let text = "mcpgw_runtime_principal";
        store::activate_for_test(
            ks.store.as_ref(),
            ks.config.token_ttl_secs,
            TemporaryToken {
                issuance_row: None,
                jti: "jti-runtime".to_string(),
                token: text.to_string(),
                identity: identity("sub", "u@corp.invalid", "https://issuer.invalid"),
                scopes: store::TokenScopes::default(),
                iat: 0,
                exp: u64::MAX,
                client_ip: None,
            },
        );
        let (client, _) = ks.validate_token(text).await.expect("token is live");
        let p = client.principal.storage_form();
        assert_ne!(p, crate::gateway::auth::principal_of(text).storage_form());
        assert_eq!(p, runtime_principal(RuntimeIssuer::KeyServerToken, text));
        assert!(
            !(p.len() == 12 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
            "{p} is in the configured principal space"
        );
    }

    /// MIK-8006 RTPRIN.3: each issuer has its own tag over a full digest.
    #[test]
    fn runtime_principals_carry_their_tag_and_a_full_digest() {
        let digest = crate::hashing::sha256_hex(b"x");
        assert_eq!(digest.len(), 64);
        assert_eq!(
            runtime_principal(RuntimeIssuer::KeyServerToken, "x"),
            format!("kst:{digest}")
        );
        assert_eq!(
            runtime_principal(RuntimeIssuer::OidcBearer, "x"),
            format!("oidc:{digest}")
        );
    }
}
