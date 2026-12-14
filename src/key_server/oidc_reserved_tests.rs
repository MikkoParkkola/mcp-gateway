// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Gateway authentication refuses a token whose `aud` member or `azp` names a
//! reserved consent client, through the real verifier and a served JWKS.

use serde_json::{Value, json};

use super::{OidcError, OidcVerifier};
use crate::config::KeyServerOidcConfig;
use crate::key_server::TokenAgeCap;
use crate::key_server::oidc_test_harness::{AUD, Harness, ISS_A, config_yaml};
use crate::personal_accounts::reserved_clients::ReservedClients;

const CONSENT: &str = "consent-client.apps.example";

/// A verifier over the harness's providers that reserves `reserved`, and a
/// token the harness key signed with `claims` merged over the defaults.
async fn run(reserved: &[&str], claims: &Value) -> Result<(), OidcError> {
    run_aged(reserved, claims, TokenAgeCap::MaxIat(300)).await
}

async fn run_aged(
    reserved: &[&str],
    claims: &Value,
    token_age: TokenAgeCap,
) -> Result<(), OidcError> {
    let h = Harness::start(&config_yaml("[]", "")).await;
    let verifier = OidcVerifier::with_http_client(h.ks.config.oidc.clone(), reqwest::Client::new())
        .with_reserved(ReservedClients::of(reserved));
    let token = h.mint(ISS_A, "sub-1", claims);
    let cfg = KeyServerOidcConfig { token_age };
    verifier.verify(&token, &cfg).await.map(|_| ())
}

fn refused(result: &Result<(), OidcError>) -> bool {
    matches!(
        result,
        Err(OidcError::JwtError(e))
            if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidAudience)
    )
}

/// The streaming Access site re-verifies a held assertion with `ExpOnly`.
#[tokio::test]
async fn a_reserved_client_is_refused_on_the_streaming_cf_site() {
    let result = run_aged(
        &[CONSENT],
        &json!({"aud": [AUD, CONSENT]}),
        TokenAgeCap::ExpOnly,
    )
    .await;
    assert!(refused(&result), "{result:?}");
}

#[tokio::test]
async fn a_token_whose_aud_list_names_a_reserved_client_is_refused() {
    let result = run(&[CONSENT], &json!({"aud": [AUD, CONSENT]})).await;
    assert!(refused(&result), "{result:?}");
}

#[tokio::test]
async fn a_token_whose_azp_names_a_reserved_client_is_refused() {
    let result = run(&[CONSENT], &json!({"azp": CONSENT})).await;
    assert!(refused(&result), "{result:?}");
}

#[tokio::test]
async fn a_string_aud_naming_a_reserved_client_is_refused() {
    // The id is also (wrongly) a provider audience, so only the reserved list
    // can refuse it; the one-string shape is the non-list `aud`.
    let h = Harness::start(&config_yaml("[]", "")).await;
    let mut providers = h.ks.config.oidc.clone();
    providers[0].audiences = vec![CONSENT.to_owned()];
    let verifier = OidcVerifier::with_http_client(providers, reqwest::Client::new())
        .with_reserved(ReservedClients::of(&[CONSENT]));
    let cfg = KeyServerOidcConfig {
        token_age: TokenAgeCap::MaxIat(300),
    };
    let token = h.mint(ISS_A, "sub-1", &json!({"aud": CONSENT}));
    let result = verifier.verify(&token, &cfg).await.map(|_| ());
    assert!(refused(&result), "{result:?}");
}

#[tokio::test]
async fn a_token_that_is_only_for_the_reserved_client_is_refused() {
    let h = Harness::start(&config_yaml("[]", "")).await;
    let mut providers = h.ks.config.oidc.clone();
    providers[0].audiences = vec![CONSENT.to_owned()];
    let verifier = OidcVerifier::with_http_client(providers, reqwest::Client::new())
        .with_reserved(ReservedClients::of(&[CONSENT]));
    let cfg = KeyServerOidcConfig {
        token_age: TokenAgeCap::MaxIat(300),
    };
    let token = h.mint(ISS_A, "sub-1", &json!({"aud": [CONSENT]}));
    let result = verifier.verify(&token, &cfg).await.map(|_| ());
    assert!(refused(&result), "{result:?}");
}

#[tokio::test]
async fn a_token_with_another_azp_and_no_reserved_id_verifies() {
    let result = run(&[CONSENT], &json!({"azp": "some-other-client"})).await;
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test]
async fn a_signed_claim_with_the_exact_padded_reserved_id_is_refused() {
    let padded = " abc ";
    for claims in [json!({"aud": [AUD, padded]}), json!({"azp": padded})] {
        let result = run(&[padded], &claims).await;
        assert!(refused(&result), "{claims}: {result:?}");
    }
    // The trimmed text is another id; an all-whitespace id reserves nothing.
    let result = run(&[padded], &json!({"azp": "abc"})).await;
    assert!(result.is_ok(), "{result:?}");
    let result = run(&["   "], &json!({"azp": "   "})).await;
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn from_accounts_of_none_is_empty() {
    let reserved = ReservedClients::from_accounts(None);
    assert!(reserved.key_of(CONSENT).is_none());
    assert!(!reserved.named_by(&json!([CONSENT]), Some(&json!(CONSENT))));
}

#[test]
fn a_reserved_client_refusal_logs_reserved_client_token_and_returns_invalid_audience() {
    let (result, log) = crate::test_log_capture::capture_warnings(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(run(&[CONSENT], &json!({"aud": [AUD, CONSENT]})))
    });
    assert!(refused(&result), "{result:?}");
    assert!(log.contains("reserved_client_token"), "{log}");
    assert!(!log.contains(CONSENT), "the id itself is not logged: {log}");
}
