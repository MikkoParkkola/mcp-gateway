// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A subscribe made with a delegated bearer is judged as every later
//! re-check will judge it: from the stored binding, which carries no trusted
//! email. Under an email or domain rule it is refused at subscribe time,
//! before any upstream work, so no subscription is accepted that could never
//! be delivered.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::{NAME, Probe, caller, seed_verified, services, url, whsec};
use crate::events::records::LiveBinding;
use crate::events::types::RpcError;
use crate::events::{EventsHub, LiveCredentials, Services};

/// One delegated-bearer subscribe under a single policy whose `match` is
/// `rule`: the answer, whether a row was stored, and the probe.
async fn subscribe_under(
    rule: Value,
    trusted: Option<&str>,
) -> (Result<Value, RpcError>, bool, Arc<Probe>) {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    seed_verified(&hub, &config, "p");

    // The running key server: one rule, its provider opted in.
    let key_server: crate::config::KeyServerConfig = serde_json::from_value(json!({
        "enabled": true,
        "delegated_bearer": true,
        "oidc": [{"issuer": "https://idp", "audiences": ["a"], "email_trusted": true}],
        "policies": [{"match": rule, "scopes": {"backends": ["*"]}}]
    }))
    .expect("key server config");
    let ks = Arc::new(crate::key_server::KeyServer::new(
        key_server,
        crate::key_server::email_hash::EmailHashKey::for_test(),
    ));
    let _ = hub.runtime.services.set(Arc::new(Services {
        credentials: LiveCredentials {
            key_server: Some(Arc::clone(&ks)),
            ..LiveCredentials::default()
        },
        ..services()
    }));

    let mut bearer = caller("p");
    bearer.credential.kind = crate::security::audit::CredentialKind::OidcBearer;
    bearer.credential.binding = Some(LiveBinding::OidcBearer {
        issuer: "https://idp".into(),
        subject: "u".into(),
        email: "u@corp.example".into(),
        groups: Vec::new(),
        issued_at: u64::try_from(chrono::Utc::now().timestamp()).ok(),
        provider_sha256: crate::gateway::auth::live::provider_fingerprint(&ks, "https://idp"),
        trusted_email: trusted.map(crate::key_server::oidc::TrustedAddress::for_test),
    });
    let arguments = json!({"k": "v"});
    let params = json!({"name": NAME, "arguments": arguments, "delivery": {
        "mode": "webhook", "url": url("p"), "secret": whsec()}});

    let answer = hub.subscribe(&bearer, Some(&params)).await;
    let id = crate::events::rpc::subscription_id("p", &url("p"), NAME, &arguments);
    let stored = hub.store.get(&id).is_some();
    (answer, stored, probe)
}

/// A stored bearer with no trusted address: the domain rule has nothing to
/// judge, so the subscribe refuses before any upstream work.
#[tokio::test]
async fn an_email_rule_refuses_a_bearer_with_no_trusted_address_and_stores_nothing() {
    let (answer, stored, probe) = subscribe_under(
        json!({"issuer": "https://idp", "domain": "corp.example"}),
        None,
    )
    .await;
    assert_eq!(answer.expect_err("refused"), RpcError::forbidden());
    assert!(!stored, "no subscription is stored");
    assert_eq!(
        probe.authorized.load(Ordering::SeqCst),
        0,
        "refused before the source's own check, so before any upstream work"
    );
    assert_eq!(probe.first.load(Ordering::SeqCst), 0, "nothing started");
}

/// The control: the same bearer under an issuer-only rule is admitted, so
/// the refusal above is the email rule and nothing else.
#[tokio::test]
async fn an_issuer_rule_admits_the_same_delegated_bearer_subscribe() {
    let (answer, stored, probe) = subscribe_under(json!({"issuer": "https://idp"}), None).await;
    answer.expect("admitted");
    assert!(stored, "the subscription is stored");
    assert_eq!(
        probe.authorized.load(Ordering::SeqCst),
        1,
        "the source judged it"
    );
}

/// The binding keeps the address the verifier trusted, so a domain rule
/// re-checked from the stored row still matches it.
#[tokio::test]
async fn a_domain_rule_admits_a_stored_bearer_whose_trusted_address_matches() {
    let (answer, stored, _) = subscribe_under(
        json!({"issuer": "https://idp", "domain": "corp.example"}),
        Some("u@corp.example"),
    )
    .await;
    answer.expect("admitted");
    assert!(stored, "the subscription is stored");
}
