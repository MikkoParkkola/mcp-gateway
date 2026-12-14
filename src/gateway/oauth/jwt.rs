// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! JWT validation for agent tokens.
//!
//! Supports HS256 (shared-secret HMAC) and RS256 (RSA signature) tokens.
//!
//! # Validation Steps
//!
//! 1. Decode the header to determine `alg` (`HS256` or `RS256`).
//! 2. Decode `sub` / `client_id` claim (unverified) to find the matching
//!    [`AgentDefinition`] in the registry.
//! 3. Verify the signature using the agent's key material.
//! 4. Validate standard claims: `exp`, `iss` (if configured), `aud` (if configured).
//! 5. Return the verified [`AgentClaims`].
//!
//! # Security
//!
//! - HS256 keys are compared in full (jsonwebtoken handles constant-time
//!   HMAC comparison internally).
//! - RS256 public keys are PEM-encoded and validated at lookup time.
//! - Tokens with `alg: none` are rejected at the header-decode step.
//! - Clock leeway of 30 seconds tolerates minor skew.
//!
//! # PQC Migration Note (issue #116)
//!
//! **HS256 is the recommended algorithm for all new agent registrations.**
//! HS256 uses HMAC-SHA256 which is PQC-safe: SHA-256 is not broken by any known
//! quantum algorithm (Grover's algorithm halves the effective key length, but a
//! 256-bit HMAC key retains 128-bit post-quantum security — well above the 80-bit
//! minimum).
//!
//! RS256 (RSA-2048) is supported for backward compatibility with existing operator
//! deployments that provide `rs256_public_key` in their agent config.  RSA is
//! broken by Shor's algorithm on a CRQC (Cryptographically Relevant Quantum
//! Computer).  Operators should migrate to HS256 before a CRQC becomes available.
//!
//! Migration path: remove `rs256_public_key` from the agent config and set
//! `hs256_secret` to a cryptographically random 32-byte (256-bit) hex string.
//! Example: `openssl rand -hex 32`

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

use super::agents::{AgentDefinition, AgentRegistry};
use super::scopes::Scope;

/// Clock skew tolerated on `exp`, in seconds.
const LEEWAY_SECS: u64 = 30;

/// Claims extracted from a validated agent JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentClaims {
    /// Subject — the agent's `client_id`.
    pub sub: String,
    /// Optional issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Optional audience.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>,
    /// Expiry (Unix timestamp): required by the decoder, judged against the
    /// registry's clock by `validate_agent_token_at`.
    pub exp: u64,
    /// Issued-at (Unix timestamp).
    #[serde(default)]
    pub iat: u64,
    /// Granted scopes (space-separated in the JWT `scope` claim).
    #[serde(default)]
    pub scope: String,
    /// Authorized party, raw; read only to refuse a reserved consent client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    azp: Option<serde_json::Value>,
}

/// Error variants for agent JWT validation.
#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    /// No agent registered with the claimed `sub` / `client_id`.
    #[error("Unknown agent: {0}")]
    UnknownAgent(String),

    /// The agent definition lacks key material for the claimed algorithm.
    #[error("Missing key for algorithm {alg:?} on agent {agent}")]
    MissingKey {
        /// The agent `client_id`.
        agent: String,
        /// The algorithm that was requested.
        alg: Algorithm,
    },

    /// Invalid PEM for RS256 key.
    #[error("Invalid RS256 public key for agent {0}: {1}")]
    InvalidPublicKey(String, String),

    /// JWT decode / signature / claims verification failed.
    #[error("JWT verification failed: {0}")]
    JwtVerification(#[from] jsonwebtoken::errors::Error),

    /// The JWT header specifies an unsupported algorithm.
    #[error("Unsupported algorithm: {0:?}")]
    UnsupportedAlgorithm(Algorithm),
}

/// Validated result: claims + resolved agent definition + parsed scopes.
#[derive(Debug, Clone)]
pub struct ValidatedToken {
    /// Decoded and verified JWT claims.
    pub claims: AgentClaims,
    /// The matching agent definition from the registry.
    pub agent: AgentDefinition,
    /// Parsed scopes from the agent definition (authoritative grant).
    pub scopes: Vec<Scope>,
}

/// Validate an agent bearer token against the registry.
///
/// # Errors
///
/// Returns [`JwtError`] on any validation failure.
pub fn validate_agent_token(
    token: &str,
    registry: &AgentRegistry,
) -> Result<ValidatedToken, JwtError> {
    // A clock that reads before 1970 refuses, as an expired token would
    // (MIK-8202): there is no time to judge `exp` against.
    let now = registry.now().map_err(|_| {
        JwtError::JwtVerification(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::ExpiredSignature,
        ))
    })?;
    validate_agent_token_at(token, registry, now)
}

/// [`validate_agent_token`] judged at `now` (Unix seconds), and only at `now`:
/// a token is refused once `exp + 30 < now`, the leeway rule jsonwebtoken
/// applied. The library's own time check is off, because it reads the clock
/// again and panics on one before 1970 (MIK-8202); one sample judges the token.
/// A test moves `now` through the registry's clock.
pub(crate) fn validate_agent_token_at(
    token: &str,
    registry: &AgentRegistry,
    now: u64,
) -> Result<ValidatedToken, JwtError> {
    // 1. Decode header (no verification) to get algorithm and sub.
    let header = jsonwebtoken::decode_header(token)?;

    // Reject unsupported algorithms up-front.
    let alg = match header.alg {
        Algorithm::HS256 => Algorithm::HS256,
        // No warning here: delivery re-runs this per notification, so the
        // RS256 deprecation warning (issue #116) is the middleware's, once
        // per accepted request.
        Algorithm::RS256 => Algorithm::RS256,
        other => return Err(JwtError::UnsupportedAlgorithm(other)),
    };

    // 2. Extract `sub` claim unverified to find the agent.
    let sub = extract_sub_unverified(token)?;
    let agent = registry
        .get(&sub)
        .ok_or_else(|| JwtError::UnknownAgent(sub.clone()))?;

    // 3. Build decoding key from the agent's key material.
    let decoding_key = build_decoding_key(&agent, alg)?;

    // 4. Build validation config.
    let mut validation = Validation::new(alg);
    validation.leeway = LEEWAY_SECS;

    // Issuer check — set_issuer enables iss validation; if not configured, skip.
    if let Some(ref expected_iss) = agent.issuer {
        validation.set_issuer(&[expected_iss.as_str()]);
    }
    // When no issuer is configured we do not call set_issuer, which leaves
    // iss validation disabled (the default in jsonwebtoken 9.x).

    // Audience check — disable library-level aud check; we handle it manually
    // to support both string and array forms.
    validation.validate_aud = false;

    // The library never reads the clock (MIK-8202): `exp` stays a required
    // claim, so its presence is still enforced, and is judged below against
    // `now`. `nbf` was never checked here and still is not.
    validation.validate_exp = false;
    validation.validate_nbf = false;

    // 5. Verify signature, then exp. Adding the leeway rather than
    // subtracting it keeps a clock near the epoch from underflowing; an
    // `exp` so large the add overflows is refused, not trusted.
    let token_data = jsonwebtoken::decode::<AgentClaims>(token, &decoding_key, &validation)?;
    let claims = token_data.claims;
    if claims
        .exp
        .checked_add(LEEWAY_SECS)
        .is_none_or(|end| end < now)
    {
        return Err(JwtError::JwtVerification(
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::ExpiredSignature),
        ));
    }

    // 6. Manual audience check.
    //
    // An agent with no configured audience is refused rather than exempted. The
    // verification key is the agent's own secret or public key, so whenever that
    // key is shared across relying parties -- an IdP signing RS256 for many
    // audiences with one key pair is the ordinary case -- a token minted for
    // another service verifies here. Audience binding is what refuses that
    // substitution, and skipping it on `None` made the refusal opt-in.
    //
    // Config validation already refuses such an agent at load, so this arm is
    // unreachable through the configured ingress. It is what makes "a definition
    // with no audience cannot validate a token" a property of the verifier
    // rather than of one caller, since `AgentRegistry::register` is public and
    // validates nothing.
    let Some(ref expected_aud) = agent.audience else {
        return Err(JwtError::JwtVerification(
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidAudience),
        ));
    };
    // A token issued to a consent client is not an agent's.
    if registry.reserved.named_by(
        claims.aud.as_ref().unwrap_or(&serde_json::Value::Null),
        claims.azp.as_ref(),
    ) {
        return Err(JwtError::JwtVerification(
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidAudience),
        ));
    }
    check_audience_claim(claims.aud.as_ref(), expected_aud)?;

    // 7. Collect scopes from the agent definition (the source of truth for what
    //    the agent is *allowed* to access).  JWT `scope` claim is informational
    //    and may be used for future narrowing, but grants cannot exceed the
    //    registration-time definition.
    let scopes = agent.parsed_scopes();

    Ok(ValidatedToken {
        claims,
        agent,
        scopes,
    })
}

/// Extract the `sub` claim from a JWT without verifying the signature.
fn extract_sub_unverified(token: &str) -> Result<String, JwtError> {
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() < 2 {
        return Err(JwtError::JwtVerification(
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidToken),
        ));
    }

    let payload = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        // Accept tokens with or without padding
        parts[1].trim_end_matches('='),
    )
    .map_err(|_| {
        JwtError::JwtVerification(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidToken,
        ))
    })?;

    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|_| {
        JwtError::JwtVerification(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidToken,
        ))
    })?;

    value
        .get("sub")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| {
            JwtError::JwtVerification(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::MissingRequiredClaim("sub".to_string()),
            ))
        })
}

/// Build a [`DecodingKey`] from the agent's key material for the given algorithm.
fn build_decoding_key(agent: &AgentDefinition, alg: Algorithm) -> Result<DecodingKey, JwtError> {
    match alg {
        Algorithm::HS256 => {
            let secret = agent
                .hs256_secret
                .as_deref()
                .ok_or_else(|| JwtError::MissingKey {
                    agent: agent.client_id.clone(),
                    alg,
                })?;
            Ok(DecodingKey::from_secret(secret.as_bytes()))
        }
        Algorithm::RS256 => {
            let pem = agent
                .rs256_public_key
                .as_deref()
                .ok_or_else(|| JwtError::MissingKey {
                    agent: agent.client_id.clone(),
                    alg,
                })?;
            DecodingKey::from_rsa_pem(pem.as_bytes())
                .map_err(|e| JwtError::InvalidPublicKey(agent.client_id.clone(), e.to_string()))
        }
        other => Err(JwtError::UnsupportedAlgorithm(other)),
    }
}

/// Validate the `aud` claim against an expected audience string.
fn check_audience_claim(aud: Option<&serde_json::Value>, expected: &str) -> Result<(), JwtError> {
    let matches = match aud {
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    };

    if matches {
        Ok(())
    } else {
        Err(JwtError::JwtVerification(
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidAudience),
        ))
    }
}

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )]
    use super::*;
    use crate::gateway::oauth::agents::AgentDefinition;
    use jsonwebtoken::{EncodingKey, Header};

    /// Audience shared by [`make_hs256_agent`] and [`hs256_token`] so the
    /// fixture pair validates. Since an agent with no audience is now refused,
    /// a fixture that left it `None` would test the refusal rather than the
    /// behaviour each row is about.
    const FIXTURE_AUDIENCE: &str = "mcp-gateway-test";

    fn make_hs256_agent(id: &str, secret: &str) -> AgentDefinition {
        AgentDefinition {
            client_id: id.to_string(),
            name: id.to_string(),
            hs256_secret: Some(secret.to_string()),
            rs256_public_key: None,
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: Some(FIXTURE_AUDIENCE.to_string()),
        }
    }

    /// Mint a correctly-signed HS256 token carrying an explicit `aud` claim.
    ///
    /// Separate from [`hs256_token`] because the audience rows need a token that
    /// is valid in every respect *except* who it was minted for.
    fn hs256_token_with_aud(sub: &str, secret: &str, aud: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();

        let claims = serde_json::json!({
            "sub": sub,
            "exp": now + 3600,
            "iat": now,
            "aud": aud,
        });

        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn hs256_token(sub: &str, secret: &str, exp_offset_secs: i64) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();

        let claims = serde_json::json!({
            "sub": sub,
            "exp": now + exp_offset_secs,
            "iat": now,
            "aud": FIXTURE_AUDIENCE,
        });

        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    // ── validate_agent_token ──────────────────────────────────────────────

    #[test]
    fn hs256_valid_token_succeeds() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("agent-1", "my-secret"));

        let token = hs256_token("agent-1", "my-secret", 3600);
        let result = validate_agent_token(&token, &reg);
        assert!(result.is_ok(), "Expected Ok, got: {result:?}");

        let validated = result.unwrap();
        assert_eq!(validated.claims.sub, "agent-1");
        assert!(!validated.scopes.is_empty());
    }

    #[test]
    fn hs256_wrong_secret_fails() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("agent-1", "correct-secret"));

        let token = hs256_token("agent-1", "wrong-secret", 3600);
        let result = validate_agent_token(&token, &reg);
        assert!(result.is_err());
    }

    #[test]
    fn unknown_agent_sub_fails() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("agent-1", "secret"));

        let token = hs256_token("no-such-agent", "secret", 3600);
        let result = validate_agent_token(&token, &reg);
        assert!(matches!(result, Err(JwtError::UnknownAgent(_))));
    }

    #[test]
    fn expired_token_fails() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("agent-1", "secret"));

        // Token expired 100 seconds ago (beyond 30s leeway)
        let token = hs256_token("agent-1", "secret", -100);
        let result = validate_agent_token(&token, &reg);
        assert!(result.is_err());
    }

    #[test]
    fn missing_hs256_secret_returns_missing_key_error() {
        let reg = AgentRegistry::new();
        reg.register(AgentDefinition {
            client_id: "agent-no-key".to_string(),
            name: "NoKey".to_string(),
            hs256_secret: None,
            rs256_public_key: None,
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: None,
        });

        let token = hs256_token("agent-no-key", "any", 3600);
        let result = validate_agent_token(&token, &reg);
        assert!(matches!(result, Err(JwtError::MissingKey { .. })));
    }

    #[test]
    fn audience_check_passes_when_matching() {
        let reg = AgentRegistry::new();
        reg.register(AgentDefinition {
            client_id: "agent-aud".to_string(),
            name: "AudAgent".to_string(),
            hs256_secret: Some("secret".to_string()),
            rs256_public_key: None,
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: Some("my-gateway".to_string()),
        });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();

        let claims = serde_json::json!({
            "sub": "agent-aud",
            "exp": now + 3600,
            "iat": now,
            "aud": "my-gateway",
        });

        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();

        let result = validate_agent_token(&token, &reg);
        assert!(result.is_ok(), "Expected Ok, got: {result:?}");
    }

    #[test]
    fn audience_check_fails_when_mismatched() {
        let reg = AgentRegistry::new();
        reg.register(AgentDefinition {
            client_id: "agent-aud".to_string(),
            name: "AudAgent".to_string(),
            hs256_secret: Some("secret".to_string()),
            rs256_public_key: None,
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: Some("expected-audience".to_string()),
        });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();

        let claims = serde_json::json!({
            "sub": "agent-aud",
            "exp": now + 3600,
            "iat": now,
            "aud": "wrong-audience",
        });

        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();

        let result = validate_agent_token(&token, &reg);
        assert!(result.is_err());
    }

    // ── check_audience_claim ──────────────────────────────────────────────

    #[test]
    fn aud_string_match() {
        let aud = serde_json::json!("target");
        assert!(check_audience_claim(Some(&aud), "target").is_ok());
    }

    #[test]
    fn aud_array_match() {
        let aud = serde_json::json!(["other", "target"]);
        assert!(check_audience_claim(Some(&aud), "target").is_ok());
    }

    #[test]
    fn aud_no_match_fails() {
        let aud = serde_json::json!("wrong");
        assert!(check_audience_claim(Some(&aud), "target").is_err());
    }

    #[test]
    fn aud_none_fails() {
        assert!(check_audience_claim(None, "target").is_err());
    }

    // ── RS256 backward-compat (PQC deprecated, issue #116) ───────────────

    #[test]
    fn rs256_agent_without_public_key_returns_missing_key_error() {
        // GIVEN: an RS256 token header pointing at an agent that has no rs256_public_key.
        // This exercises the RS256 branch of build_decoding_key and verifies
        // MissingKey is returned before any signature check attempt.
        let reg = AgentRegistry::new();
        reg.register(AgentDefinition {
            client_id: "rs256-agent".to_string(),
            name: "RS256 Agent".to_string(),
            hs256_secret: None,
            rs256_public_key: None, // deliberately absent
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: None,
        });

        // Craft a token with alg=RS256 header by assembling base64url parts.
        // The signature is irrelevant — MissingKey fires before decode().
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"alg":"RS256","typ":"JWT"}"#,
        );
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            format!(
                r#"{{"sub":"rs256-agent","exp":{},"iat":{}}}"#,
                now + 3600,
                now
            ),
        );
        let crafted = format!("{header}.{payload}.fakesig");

        // WHEN: validating
        let result = validate_agent_token(&crafted, &reg);
        // THEN: MissingKey — key lookup fires before signature verification
        assert!(
            matches!(result, Err(JwtError::MissingKey { .. })),
            "Expected MissingKey, got: {result:?}"
        );
    }

    // MIK-7798 R7 (G4): the injected clock refuses exactly where the library's
    // leeway does: `exp + 30` is still accepted, `exp + 31` is not.
    #[test]
    fn a_token_is_accepted_through_exp_plus_leeway_and_refused_after() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("boundary", "boundary-secret"));
        let token = hs256_token("boundary", "boundary-secret", 3600);
        let exp = validate_agent_token(&token, &reg)
            .expect("the token is live on the real clock")
            .claims
            .exp;

        assert!(
            validate_agent_token_at(&token, &reg, exp + 30).is_ok(),
            "exp + 30 is inside the leeway"
        );
        let late = validate_agent_token_at(&token, &reg, exp + 31);
        assert!(
            matches!(
                &late,
                Err(JwtError::JwtVerification(e))
                    if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature)
            ),
            "exp + 31 is past it: {late:?}"
        );
    }

    // MIK-7798 R13 (H6): the validator is silent about RS256. Delivery re-runs
    // it for every notification, so a warning here repeats per frame; the
    // operator's warning belongs to ingress, once per accepted request.
    #[test]
    fn validating_an_rs256_token_logs_no_warning() {
        let reg = AgentRegistry::new();
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"alg":"RS256","typ":"JWT"}"#,
        );
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"sub":"rs256-agent","exp":4102444800}"#,
        );
        let crafted = format!("{header}.{payload}.fakesig");

        let records = crate::test_log_capture::records(|| {
            let _ = validate_agent_token(&crafted, &reg);
        });
        let warnings: Vec<_> = records.iter().filter(|r| r["level"] == "WARN").collect();
        assert!(
            warnings.is_empty(),
            "the validator must not warn per validation: {warnings:?}"
        );
    }

    // ── extract_sub_unverified ────────────────────────────────────────────

    #[test]
    fn extract_sub_rejects_malformed_token() {
        assert!(extract_sub_unverified("not-a-jwt").is_err());
    }

    // MIK-6746.CONTRACT.1 / C1 -- an agent with no configured audience must not
    // accept a token minted for somebody else.
    //
    // The verification key is the agent's own secret or public key. Whenever
    // that key is shared across relying parties -- the normal case for an IdP
    // signing RS256 for many audiences with one key pair -- a token minted for
    // another service verifies here. Audience binding is what stops that
    // substitution, and before this row it was opt-in: `audience: None` skipped
    // `check_audience_claim` entirely.
    #[test]
    fn agent_without_configured_audience_refuses_a_correctly_signed_token() {
        // GIVEN: an agent that configures no expected audience.
        let reg = AgentRegistry::new();
        reg.register(AgentDefinition {
            client_id: "agent-1".to_string(),
            name: "agent-1".to_string(),
            hs256_secret: Some("shared-signing-secret".to_string()),
            rs256_public_key: None,
            scopes: vec!["tools:*".to_string()],
            issuer: None,
            audience: None,
        });

        // AND: a token that is correct in every other respect -- right subject,
        // right secret, unexpired -- but was minted for a different service.
        let token = hs256_token_with_aud(
            "agent-1",
            "shared-signing-secret",
            "https://some-other-service.example",
        );

        // WHEN / THEN: refused, and refused *for the audience*. A bare
        // `is_err()` would still pass if a later change started rejecting this
        // token for some unrelated reason, so the row asserts the kind.
        let err = validate_agent_token(&token, &reg).expect_err(
            "an agent with no configured audience accepted a token minted for another service",
        );
        assert!(
            matches!(
                err,
                JwtError::JwtVerification(ref e)
                    if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidAudience)
            ),
            "the refusal must be an audience failure, not an incidental one: {err:?}"
        );
    }

    /// MIK-8202: a clock before 1970 refuses a live agent token, and never panics.
    #[test]
    fn a_clock_before_the_epoch_refuses_a_live_agent_token() {
        let reg = AgentRegistry::new();
        reg.register(make_hs256_agent("agent-1", "my-secret"));
        let token = hs256_token("agent-1", "my-secret", 3600);
        assert!(
            validate_agent_token(&token, &reg).is_ok(),
            "control: a token expiring in an hour validates on the real clock"
        );

        let _clock = crate::clock::test_clock::before_epoch();
        let judged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_agent_token(&token, &reg)
        }));
        let Ok(judged) = judged else {
            panic!("an unreadable clock panicked the token decoder");
        };
        assert!(
            judged.is_err(),
            "an unreadable clock admitted an agent token"
        );
    }
}
