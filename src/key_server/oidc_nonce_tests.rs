// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Direct rows for `verify_consent_token`: what a consent ID token must be
//! beyond a valid signature, each refusal on its own.

use jsonwebtoken::errors::ErrorKind;
use serde_json::{Value, json};

use super::{OidcError, verify_consent_token};
use crate::gateway::oauth::GatewayKeyPair;

const ISSUER: &str = "https://accounts.example.test";
const CLIENT: &str = "consent-client";

fn now() -> i64 {
    i64::try_from(crate::clock::unix_secs().expect("a clock after the epoch")).expect("fits i64")
}

/// An ES256 token from `key` over the standard consent claims for `nonce`
/// with `set` merged on top; a `null` in `set` removes that claim.
fn signed(key: &GatewayKeyPair, nonce: &str, set: &Value) -> String {
    let info = key.key_info();
    let now = now();
    let mut claims = json!({"iss": ISSUER, "sub": "google-sub-1", "aud": CLIENT,
                            "iat": now, "exp": now + 300, "nonce": nonce});
    for (name, value) in set.as_object().expect("object") {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(name);
        } else {
            claims[name] = value.clone();
        }
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(info.kid.clone());
    let pem = jsonwebtoken::EncodingKey::from_ec_pem(info.private_key_pem.as_bytes()).expect("pem");
    jsonwebtoken::encode(&header, &claims, &pem).expect("sign")
}

/// Judge such a token as the answer to a sign-in with a nonce of its own.
fn verify(set: &Value) -> Result<String, OidcError> {
    let key = GatewayKeyPair::generate().expect("keypair");
    let jwks = serde_json::to_string(&key.jwks()).expect("jwks");
    let nonce = crate::ids::new_v4().to_string();
    let token = signed(&key, &nonce, set);
    verify_consent_token(&token, &jwks, ISSUER, CLIENT, &nonce).map(|claims| claims.sub)
}

fn kind(result: Result<String, OidcError>) -> ErrorKind {
    match result {
        Err(OidcError::JwtError(error)) => error.into_kind(),
        other => panic!("expected a JWT refusal, got {other:?}"),
    }
}

#[test]
fn a_one_element_audience_list_naming_the_client_verifies() {
    assert_eq!(verify(&json!({"aud": [CLIENT]})).unwrap(), "google-sub-1");
}

#[test]
fn another_issuer_is_refused() {
    let refused = verify(&json!({"iss": "https://elsewhere.example.test"}));
    assert!(
        matches!(refused, Err(OidcError::IssuerMismatch { .. })),
        "{refused:?}"
    );
}

/// Google's second issuer spelling is Google's alone.
#[test]
fn googles_other_issuer_spelling_is_refused_for_another_provider() {
    let refused = verify(&json!({"iss": "accounts.google.com"}));
    assert!(
        matches!(refused, Err(OidcError::IssuerMismatch { .. })),
        "{refused:?}"
    );
}

#[test]
fn an_expired_token_is_refused() {
    let past = now() - 3_600;
    let refused = verify(&json!({"iat": past - 300, "exp": past}));
    assert!(matches!(kind(refused), ErrorKind::ExpiredSignature));
}

#[test]
fn a_token_naming_no_subject_is_refused() {
    let refused = verify(&json!({"sub": ""}));
    assert!(matches!(kind(refused), ErrorKind::MissingRequiredClaim(claim) if claim == "sub"));
}

#[test]
fn a_token_without_a_subject_claim_is_refused() {
    assert!(verify(&json!({"sub": null})).is_err());
}

#[test]
fn another_sign_ins_nonce_is_refused() {
    let refused = verify(&json!({"nonce": "another-sign-in"}));
    assert!(
        matches!(refused, Err(OidcError::NonceMismatch)),
        "{refused:?}"
    );
}

#[test]
fn a_non_string_nonce_is_refused() {
    let refused = verify(&json!({"nonce": 7}));
    assert!(
        matches!(refused, Err(OidcError::NonceMismatch)),
        "{refused:?}"
    );
}
