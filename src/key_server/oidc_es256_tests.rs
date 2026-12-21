// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An ES256 issuer is warned about once per verifier, and only after one of its
//! tokens verified; ES384 is never warned about.
#![allow(
    clippy::disallowed_methods,
    reason = "test code: random fixtures and throwaway keys, never shipped"
)]

use axum::{Json, Router, routing::get};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
use serde_json::json;

use crate::config::{KeyServerOidcConfig, KeyServerProviderConfig};
use crate::key_server::{OidcVerifier, TokenAgeCap};
use crate::test_log_capture::capture_warnings;

const ISS_A: &str = "https://idp-a.example";
const ISS_B: &str = "https://idp-b.example";

/// A loopback JWKS server on its own runtime, and a verifier trusting two
/// issuers whose keys it serves.
struct Rig {
    rt: tokio::runtime::Runtime,
    verifier: OidcVerifier,
}

impl Rig {
    /// `served` is the one key both issuers publish, as `crv` with
    /// coordinates `coord` bytes long.
    fn new(served: &KeyPair, crv: &str, coord: usize) -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let point = served.public_key_raw();
        let b64 =
            |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b);
        let jwks = json!({"keys": [{
            "kty": "EC", "crv": crv, "kid": "k1",
            "x": b64(&point[1..=coord]), "y": b64(&point[1 + coord..]),
        }]});
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = Router::new().route("/jwks", get(move || async move { Json(jwks) }));
        rt.spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        let provider = |issuer: &str| KeyServerProviderConfig {
            issuer: issuer.to_string(),
            jwks_uri: Some(format!("http://{addr}/jwks")),
            discovery_url: None,
            auto_discover: false,
            audiences: vec!["gw".to_string()],
            allowed_domains: Vec::new(),
            email_trusted: false,
        };
        let verifier = OidcVerifier::with_http_client(
            vec![provider(ISS_A), provider(ISS_B)],
            reqwest::Client::new(),
        );
        Self { rt, verifier }
    }

    /// Verify `token`: whether it passed, and the warnings it logged.
    fn verify(&self, token: &str) -> (bool, String) {
        let cfg = KeyServerOidcConfig {
            token_age: TokenAgeCap::MaxIat(300),
        };
        let (result, warnings) =
            capture_warnings(|| self.rt.block_on(self.verifier.verify(token, &cfg)));
        (result.is_ok(), warnings)
    }
}

/// An ID token for `iss` signed by `signer`.
fn token(signer: &KeyPair, alg: Algorithm, iss: &str) -> String {
    let now = i64::try_from(crate::clock::unix_secs().expect("clock")).expect("fits i64");
    let claims = json!({
        "iss": iss, "sub": "user-1", "aud": "gw", "email": "u@example.com",
        "iat": now, "exp": now + 300,
    });
    let mut header = Header::new(alg);
    header.kid = Some("k1".to_string());
    let key = EncodingKey::from_ec_pem(signer.serialize_pem().as_bytes()).expect("pem");
    jsonwebtoken::encode(&header, &claims, &key).expect("sign")
}

fn p256() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("p256 key")
}

fn es256_lines(warnings: &str) -> Vec<&str> {
    warnings.lines().filter(|l| l.contains("ES256")).collect()
}

#[test]
fn es256_validates_and_warns_once_per_issuer() {
    let key = p256();
    let rig = Rig::new(&key, "P-256", 32);
    let mut lines = Vec::new();
    for iss in [ISS_A, ISS_A, ISS_B] {
        let (ok, warnings) = rig.verify(&token(&key, Algorithm::ES256, iss));
        assert!(ok, "a genuine ES256 token for {iss} must verify");
        lines.extend(es256_lines(&warnings).into_iter().map(str::to_owned));
    }
    assert_eq!(lines.len(), 2, "one warning per issuer: {lines:?}");
    assert!(
        lines[0].contains(ISS_A) && lines[1].contains(ISS_B),
        "{lines:?}"
    );
    assert!(lines.iter().all(|l| l.contains("ES384")), "{lines:?}");
}

#[test]
fn a_forged_es256_token_does_not_use_up_the_warning() {
    let genuine = p256();
    let rig = Rig::new(&genuine, "P-256", 32);
    let (ok, warnings) = rig.verify(&token(&p256(), Algorithm::ES256, ISS_A));
    assert!(!ok, "a token signed by another key must be refused");
    assert!(es256_lines(&warnings).is_empty(), "{warnings}");
    let (ok, warnings) = rig.verify(&token(&genuine, Algorithm::ES256, ISS_A));
    assert!(ok, "the genuine token must verify");
    assert_eq!(es256_lines(&warnings).len(), 1, "{warnings}");
}

#[test]
fn es384_validates_with_no_warning() {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("p384 key");
    let rig = Rig::new(&key, "P-384", 48);
    let (ok, warnings) = rig.verify(&token(&key, Algorithm::ES384, ISS_A));
    assert!(ok, "a genuine ES384 token must verify");
    assert!(warnings.is_empty(), "{warnings}");
}
