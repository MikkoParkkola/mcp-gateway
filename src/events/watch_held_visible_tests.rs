// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A held REST watch is visible: its subscriber's refresh is accepted and says
//! why and until when, and the operator's held listing counts it. The webhook
//! rows prove the same surfaces in `hold_tests.rs`.

use std::sync::Arc;

use base64::Engine as _;
use serde_json::json;

use super::*;
use crate::events::Caller;
use crate::events::records::Credential;

const NAME: &str = "watch.weather.changed";

/// `p`, as [`admit`] stored its row, with no credential of its own.
fn subscriber() -> Caller {
    Caller {
        previous_secret: false,
        principal: Some("p".to_owned()),
        credential: Credential {
            kind: crate::security::audit::CredentialKind::None,
            principal: String::new(),
            api_key: None,
            expires_at: None,
            binding: None,
        },
        visible_backends: std::collections::HashSet::new(),
        admin: false,
        identity: None,
        read_key: None,
    }
}

/// Mutant: the refresh answer or the listing skipping a row that is not a
/// webhook's.
#[tokio::test]
async fn a_held_watch_tells_its_subscriber_and_the_operator() {
    let dir = tempfile::tempdir().expect("dir");
    let hub = hub(dir.path());
    let host = fake(vec![target("weather", true, CredentialUse::Free)]);
    let source = Arc::new(WatchSource::new(
        &hub,
        Arc::clone(&host) as Arc<dyn WatchHost>,
    ));
    hub.register_source(Arc::clone(&source) as Arc<dyn EventSource>);
    admit(&hub, "p", NAME, &json!({}));
    source.pin_rows(&hub.store);
    let poller = run(&hub, &host, "p", NAME, &json!({}));
    // Already started, so the refresh below starts no second poller.
    let started = (SourceKind::RestWatch, poller.key.clone());
    hub.lifecycle.lock().await.insert(started);
    assert!(hub.list_held().is_empty(), "nothing is held yet");

    host.targets.lock().clear();
    poller.once(&hub, &mut None).await;

    let secret = base64::engine::general_purpose::STANDARD.encode([7_u8; 32]);
    let params = json!({"name": NAME, "arguments": {}, "delivery": {
        "mode": "webhook", "url": "https://h/p", "secret": format!("whsec_{secret}")}});
    let answer = hub
        .subscribe(&subscriber(), Some(&params))
        .await
        .expect("a held refresh is accepted");
    assert_eq!(
        answer["held"]["reason"], "capability not offered; the subscription resumes if it returns",
        "{answer}"
    );
    assert!(answer["held"]["until"].is_string(), "{answer}");

    let listed = hub.list_held();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["type"], NAME, "{listed:?}");
    assert_eq!(listed[0]["count"], 1, "{listed:?}");
    assert!(listed[0]["latestExpiry"].is_string(), "{listed:?}");
}
