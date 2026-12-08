// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! ES256 (P-256) acceptance and its once-per-issuer deprecation warning.

use super::*;

// ── ES256 (P-256) accepted with a one-time warning per issuer ──

use crate::security::firewall::response_tests::audit::capture_warnings;
use jsonwebtoken::EncodingKey;

pub(super) const KID: &str = "k1";

/// An EC signing key and the JWKS that publishes its public half.
pub(super) fn ec_issuer_key(alg: &'static rcgen::SignatureAlgorithm) -> (EncodingKey, JwkSet) {
    use base64::Engine as _;
    let pair = rcgen::KeyPair::generate_for(alg).expect("EC key pair");
    let point = pair.public_key_raw();
    let coord = (point.len() - 1) / 2; // 0x04 || X || Y
    let crv = if coord == 32 { "P-256" } else { "P-384" };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({ "keys": [{
        "kty": "EC", "crv": crv, "use": "sig", "kid": KID,
        "x": b64.encode(&point[1..=coord]),
        "y": b64.encode(&point[coord + 1..]),
    }]}))
    .expect("JWKS parses");
    let key = EncodingKey::from_ec_pem(pair.serialize_pem().as_bytes()).expect("EC PEM");
    (key, jwks)
}

/// A verifier for `issuers`, each with `jwks` pre-seeded in the cache so
/// no network fetch happens.
fn seeded_verifier(issuers: &[&str], jwks: &JwkSet) -> OidcVerifier {
    let providers = issuers
        .iter()
        .map(|iss| KeyServerProviderConfig {
            issuer: (*iss).to_string(),
            jwks_uri: Some(format!("{iss}/jwks-not-fetched")),
            discovery_url: None,
            auto_discover: false,
            audiences: vec!["gw".to_string()],
            allowed_domains: Vec::new(),
            allowed_tenants: Vec::new(),
            login: None,
        })
        .collect();
    let verifier = OidcVerifier::new(providers);
    for iss in issuers {
        verifier.jwks_cache.inner.insert(
            (*iss).to_string(),
            CachedJwks {
                keys: jwks.clone(),
                fetched_at: Instant::now(),
                ttl: Duration::from_secs(3600),
            },
        );
    }
    verifier
}

fn token(alg: Algorithm, key: &EncodingKey, iss: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Header::new(alg);
    header.kid = Some(KID.to_string());
    let claims = serde_json::json!({
        "iss": iss, "sub": "u1", "aud": "gw", "email": "u1@example.com",
        "iat": now, "exp": now + 300,
    });
    jsonwebtoken::encode(&header, &claims, key).expect("sign")
}

/// Run `verify` for each token on a current-thread runtime, inside the
/// warning capture, and return the results plus the captured log.
fn verify_all(
    verifier: &OidcVerifier,
    tokens: &[String],
) -> (Vec<Result<VerifiedIdentity, OidcError>>, String) {
    let config = KeyServerOidcConfig {
        max_token_age_secs: 300,
    };
    capture_warnings(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokens
            .iter()
            .map(|t| rt.block_on(verifier.verify(t, &config)))
            .collect()
    })
}

#[test]
fn es256_token_validates_and_warns_once_per_issuer() {
    let (key, jwks) = ec_issuer_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (a, b) = ("https://idp-a.example", "https://idp-b.example");
    let verifier = seeded_verifier(&[a, b], &jwks);
    let tokens = [
        token(Algorithm::ES256, &key, a),
        token(Algorithm::ES256, &key, a),
        token(Algorithm::ES256, &key, b),
    ];

    let (results, log) = verify_all(&verifier, &tokens);

    for r in &results {
        assert!(r.is_ok(), "ES256 must still validate: {r:?}");
    }
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("ES256")).collect();
    assert_eq!(warnings.len(), 2, "one warning per issuer, got: {log}");
    assert!(warnings.iter().any(|l| l.contains(a)), "{log}");
    assert!(warnings.iter().any(|l| l.contains(b)), "{log}");
    assert!(
        warnings.iter().all(|l| l.contains("ES384")),
        "the warning must name the alternative: {log}"
    );
}

#[test]
fn a_forged_es256_token_does_not_use_up_the_warning() {
    let (key, jwks) = ec_issuer_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (wrong_key, _) = ec_issuer_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let iss = "https://idp-d.example";
    let verifier = seeded_verifier(&[iss], &jwks);

    // Captured separately, so the test can tell which attempt warned.
    let (forged, forged_log) = verify_all(&verifier, &[token(Algorithm::ES256, &wrong_key, iss)]);
    let (genuine, genuine_log) = verify_all(&verifier, &[token(Algorithm::ES256, &key, iss)]);

    assert!(
        forged[0].is_err(),
        "a token signed by another key must fail"
    );
    assert!(
        !forged_log.contains("ES256"),
        "the forged token must not warn: {forged_log}"
    );
    assert!(
        genuine[0].is_ok(),
        "the genuine token validates: {:?}",
        genuine[0]
    );
    let warnings = genuine_log.lines().filter(|l| l.contains("ES256")).count();
    assert_eq!(warnings, 1, "the verified token warns once: {genuine_log}");
}

#[test]
fn es384_token_validates_without_warning() {
    let (key, jwks) = ec_issuer_key(&rcgen::PKCS_ECDSA_P384_SHA384);
    let iss = "https://idp-c.example";
    let verifier = seeded_verifier(&[iss], &jwks);

    let (results, log) = verify_all(&verifier, &[token(Algorithm::ES384, &key, iss)]);

    assert!(results[0].is_ok(), "ES384 must validate: {:?}", results[0]);
    assert!(log.trim().is_empty(), "ES384 must not warn, got: {log}");
}
