// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Per-client rate limits and circuit breakers are keyed by the credential,
//! not by the operator-chosen display name.

use std::time::Duration;

use super::*;
use crate::config::{ApiKeyConfig, AuthConfig, CircuitBreakerConfig};

fn key(secret: &str, name: &str, rate_limit: u32) -> ApiKeyConfig {
    ApiKeyConfig {
        key: secret.to_string(),
        name: name.to_string(),
        rate_limit,
        backends: vec![],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
    }
}

fn resolved(keys: Vec<ApiKeyConfig>) -> ResolvedAuthConfig {
    ResolvedAuthConfig::from_config(&AuthConfig {
        enabled: true,
        bearer_token: Some("the-bearer".to_string()),
        api_keys: keys,
        public_paths: vec![],
        client_circuit_breaker: Some(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 1,
            success_threshold: 1,
            reset_timeout: Duration::from_secs(60),
        }),
        single_user: false,
    })
}

fn client(cfg: &ResolvedAuthConfig, secret: &str) -> AuthenticatedClient {
    cfg.validate_token(secret).expect("secret validates")
}

fn assert_isolated(keys: Vec<ApiKeyConfig>) {
    let cfg = resolved(keys);
    let a = client(&cfg, "secret-a");
    let b = client(&cfg, "secret-b");

    // Rate limit: exhausting A leaves B untouched.
    assert!(cfg.check_authenticated_client_rate_limit(&a));
    assert!(!cfg.check_authenticated_client_rate_limit(&a));
    assert!(cfg.check_authenticated_client_rate_limit(&b));

    // Breaker: opening A's leaves B closed.
    cfg.record_client_failure(&a);
    assert!(!cfg.check_client_circuit_breaker(&a));
    assert!(cfg.check_client_circuit_breaker(&b));
    assert_eq!(cfg.client_circuit_state(&a), Some(CircuitState::Open));
    assert_eq!(cfg.client_circuit_state(&b), Some(CircuitState::Closed));
}

#[test]
fn same_name_keys_have_separate_state() {
    assert_isolated(vec![
        key("secret-a", "shared", 1),
        key("secret-b", "shared", 1),
    ]);
}

#[test]
fn same_name_keys_have_separate_state_in_reverse_order() {
    assert_isolated(vec![
        key("secret-b", "shared", 1),
        key("secret-a", "shared", 1),
    ]);
}

#[test]
fn unnamed_keys_have_separate_state() {
    assert_isolated(vec![key("secret-a", "", 1), key("secret-b", "", 1)]);
}

#[test]
fn one_key_presented_twice_shares_its_bucket() {
    let cfg = resolved(vec![key("secret-a", "solo", 1)]);
    let first = client(&cfg, "secret-a");
    let second = client(&cfg, "secret-a");

    assert!(cfg.check_authenticated_client_rate_limit(&first));
    assert!(!cfg.check_authenticated_client_rate_limit(&second));

    cfg.record_client_failure(&first);
    assert!(!cfg.check_client_circuit_breaker(&second));
}

#[test]
fn key_named_like_a_reserved_word_does_not_touch_the_bearer() {
    let cfg = resolved(vec![key("secret-a", "bearer", 1)]);
    let a = client(&cfg, "secret-a");
    let bearer = client(&cfg, "the-bearer");

    cfg.record_client_failure(&a);
    assert!(!cfg.check_client_circuit_breaker(&a));
    assert!(cfg.check_client_circuit_breaker(&bearer));
    assert_eq!(
        cfg.client_circuit_state(&bearer),
        Some(CircuitState::Closed)
    );
}

#[test]
fn identity_without_a_credential_falls_back_to_a_label_key() {
    let cfg = resolved(vec![]);
    let mut anon = client(&cfg, "the-bearer");
    anon.principal = String::new();
    anon.name = "bearer".to_string();

    cfg.record_client_failure(&anon);
    assert_eq!(cfg.client_circuit_state(&anon), Some(CircuitState::Open));
    // A real credential named "bearer" is a different bucket from the label.
    let real = client(&cfg, "the-bearer");
    assert!(cfg.check_client_circuit_breaker(&real));
}

#[test]
fn same_name_keys_keep_their_own_quotas_from_startup() {
    let cfg = resolved(vec![
        key("secret-a", "shared", 1),
        key("secret-b", "shared", 3),
    ]);
    // Both buckets exist before any request creates one lazily.
    assert_eq!(cfg.rate_limiters.len(), 2);
    let a = client(&cfg, "secret-a");
    let b = client(&cfg, "secret-b");

    assert!(cfg.check_authenticated_client_rate_limit(&a));
    assert!(!cfg.check_authenticated_client_rate_limit(&a));
    for _ in 0..3 {
        assert!(cfg.check_authenticated_client_rate_limit(&b));
    }
    assert!(!cfg.check_authenticated_client_rate_limit(&b));
}

#[test]
fn duplicate_secret_uses_the_entry_authentication_selects() {
    // `validate_token` selects the first entry, so its quota (1) must apply
    // and the later entry's quota (100) must not replace it.
    let cfg = resolved(vec![
        key("secret-a", "first", 1),
        key("secret-a", "second", 100),
    ]);
    assert_eq!(cfg.rate_limiters.len(), 1);
    let a = client(&cfg, "secret-a");
    assert_eq!(a.name, "first");

    assert!(cfg.check_authenticated_client_rate_limit(&a));
    assert!(!cfg.check_authenticated_client_rate_limit(&a));
}

#[test]
fn duplicate_secret_without_a_quota_first_stays_unlimited() {
    // The selected first entry has no quota; a later duplicate's quota must
    // not turn it into a limited client.
    let cfg = resolved(vec![
        key("secret-a", "first", 0),
        key("secret-a", "second", 1),
    ]);
    assert_eq!(cfg.rate_limiters.len(), 0);
    let a = client(&cfg, "secret-a");
    assert_eq!(a.name, "first");

    for _ in 0..3 {
        assert!(cfg.check_authenticated_client_rate_limit(&a));
        assert!(cfg.check_rate_limit(&a));
    }
}

#[test]
fn distinct_secrets_with_one_fingerprint_are_refused() {
    let mut seen = std::collections::HashMap::new();
    assert!(claim_principal(&mut seen, "fp", "secret-a").unwrap());
    assert!(!claim_principal(&mut seen, "fp", "secret-a").unwrap());
    assert!(claim_principal(&mut seen, "fp", "secret-b").is_err());
}

/// The client a fresh key-server exchange yields for `issuer`/`subject`,
/// with a quota of one call a minute.
async fn exchanged_client(
    key_server: &crate::key_server::KeyServer,
    issuer: &str,
    subject: &str,
) -> AuthenticatedClient {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the host clock reads")
        .as_secs();
    let token = crate::key_server::TemporaryToken {
        jti: crate::key_server::InMemoryTokenStore::generate_jti(),
        token: crate::key_server::InMemoryTokenStore::generate_bearer(),
        identity: crate::key_server::oidc::VerifiedIdentity::new(
            subject.to_string(),
            String::new(),
            None,
            vec![],
            issuer.to_string(),
        ),
        scopes: crate::key_server::store::TokenScopes {
            backends: vec!["*".to_string()],
            tools: vec![],
            rate_limit: 1,
        },
        iat: now,
        exp: now + 3600,
        client_ip: None,
    };
    let bearer = token.token.clone();
    key_server.store.insert(token).await;
    key_server
        .validate_token(&bearer)
        .await
        .expect("the stored token validates")
        .0
}

/// A second exchange by the same person is a new token, not a new quota or
/// a closed breaker: the state follows the verified issuer and subject.
#[tokio::test]
async fn two_exchanges_by_one_person_share_one_bucket() {
    let cfg = resolved(vec![]);
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let first = exchanged_client(&key_server, "https://idp.test", "alice").await;
    let second = exchanged_client(&key_server, "https://idp.test", "alice").await;

    assert!(cfg.check_authenticated_client_rate_limit(&first));
    assert!(
        !cfg.check_authenticated_client_rate_limit(&second),
        "a fresh exchange must not bring a fresh quota"
    );
    cfg.record_client_failure(&first);
    assert!(!cfg.check_client_circuit_breaker(&second));
}

/// The same subject at two issuers is two people.
#[tokio::test]
async fn one_subject_at_two_issuers_has_two_buckets() {
    let cfg = resolved(vec![]);
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let at_a = exchanged_client(&key_server, "https://idp-a.test", "alice").await;
    let at_b = exchanged_client(&key_server, "https://idp-b.test", "alice").await;

    assert!(cfg.check_authenticated_client_rate_limit(&at_a));
    assert!(cfg.check_authenticated_client_rate_limit(&at_b));
    cfg.record_client_failure(&at_a);
    assert!(!cfg.check_client_circuit_breaker(&at_a));
    assert!(cfg.check_client_circuit_breaker(&at_b));
}

/// A configured key never shares a person's bucket, even when its secret is
/// that person's actor id.
#[tokio::test]
async fn an_api_key_and_a_person_never_share_a_bucket() {
    let actor = "oidc:16:https://idp.test:5:alice";
    let cfg = resolved(vec![key(actor, "lookalike", 1)]);
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let person = exchanged_client(&key_server, "https://idp.test", "alice").await;
    assert_eq!(person.name, actor, "the fixture names the actor id");
    let api_key = client(&cfg, actor);

    assert!(cfg.check_authenticated_client_rate_limit(&api_key));
    assert!(cfg.check_authenticated_client_rate_limit(&person));
    cfg.record_client_failure(&api_key);
    assert!(!cfg.check_client_circuit_breaker(&api_key));
    assert!(cfg.check_client_circuit_breaker(&person));
}

/// Two subjects at one issuer are two people.
#[tokio::test]
async fn two_subjects_at_one_issuer_have_two_buckets() {
    let cfg = resolved(vec![]);
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let alice = exchanged_client(&key_server, "https://idp.test", "alice").await;
    let bob = exchanged_client(&key_server, "https://idp.test", "bob").await;

    assert!(cfg.check_authenticated_client_rate_limit(&alice));
    assert!(cfg.check_authenticated_client_rate_limit(&bob));
    cfg.record_client_failure(&alice);
    assert!(cfg.check_client_circuit_breaker(&bob));
}

/// A person's bucket is their `oidc:` actor id, and a configured key's is a
/// hex digest, so the two spaces cannot meet.
#[tokio::test]
async fn a_person_and_a_key_are_keyed_in_separate_spaces() {
    let cfg = resolved(vec![key("secret-a", "a", 1)]);
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let person = exchanged_client(&key_server, "https://idp.test", "alice").await;
    let api_key = client(&cfg, "secret-a");

    assert!(person.state_key().starts_with("oidc:"));
    assert!(
        api_key.state_key().bytes().all(|b| b.is_ascii_hexdigit()),
        "a key's bucket is its digest: {}",
        api_key.state_key()
    );
}

/// Sessions stay owned by the token: the router keys a session's owner on
/// `principal`, so a second token of the same person cannot attach to a
/// session the first one opened, even though both share one quota.
#[tokio::test]
async fn two_tokens_of_one_person_keep_separate_session_owners() {
    let key_server = crate::key_server::KeyServer::new(crate::config::KeyServerConfig::default());
    let first = exchanged_client(&key_server, "https://idp.test", "alice").await;
    let second = exchanged_client(&key_server, "https://idp.test", "alice").await;

    assert_eq!(first.state_key(), second.state_key());
    assert_ne!(first.principal, second.principal);
    assert!(!first.principal.is_empty() && !second.principal.is_empty());
}
