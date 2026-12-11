// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A subscribe made with a delegated bearer is judged as every later
//! re-check will judge it: from the stored binding, which carries no trusted
//! email. Under an email or domain rule it is refused at subscribe time, so
//! no subscription is accepted that could never be delivered.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::json;

use super::{NAME, Probe, caller, seed_verified, services, url, whsec};
use crate::events::records::LiveBinding;
use crate::events::{EventsHub, LiveCredentials, Services};

#[tokio::test]
async fn an_email_rule_refuses_a_delegated_bearer_subscribe_and_stores_nothing() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    seed_verified(&hub, &config, "p");

    // The running key server: one domain rule, its provider opted in.
    let key_server: crate::config::KeyServerConfig = serde_json::from_value(json!({
        "enabled": true,
        "delegated_bearer": true,
        "oidc": [{"issuer": "https://idp", "audiences": ["a"], "email_trusted": true}],
        "policies": [{
            "match": {"issuer": "https://idp", "domain": "corp.example"},
            "scopes": {"backends": ["*"]}
        }]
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
    });
    let arguments = json!({"k": "v"});
    let params = json!({"name": NAME, "arguments": arguments, "delivery": {
        "mode": "webhook", "url": url("p"), "secret": whsec()}});

    assert!(
        hub.subscribe(&bearer, Some(&params)).await.is_err(),
        "the subscribe is refused"
    );
    let id = crate::events::rpc::subscription_id("p", &url("p"), NAME, &arguments);
    assert!(hub.store.get(&id).is_none(), "no subscription is stored");
    assert_eq!(
        probe.first.load(Ordering::SeqCst),
        0,
        "no upstream work started, so nothing can be delivered"
    );
}
