// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream` admission: the credentials a stream cannot re-validate,
//! the caps, and the heartbeat grant.

use std::sync::Arc;

use serde_json::json;

use super::stream_test_support::{
    Fixture, NAME, Reader, caller, fixture, fixture_with, key_caller, keyed_fixture, services,
};
use super::types::RpcError;

async fn code_of(f: &Fixture, who: super::rpc::Caller) -> Option<i32> {
    f.open_as(who, json!({ "name": NAME }))
        .await
        .err()
        .map(|refusal| refusal.code)
}

// 3.14: with authentication on, a caller that presented nothing a stream
// could check again is refused at open.
#[tokio::test(start_paused = true)]
async fn unrevalidatable_credential_refused_at_open() {
    let mut config = crate::config::Config::default();
    config.auth.enabled = true;
    let f = fixture_with(&crate::config::EventsConfig::default(), services(config));
    assert_eq!(code_of(&f, caller("alice")).await, Some(-32024));
    assert_eq!(f.hub.stream_tasks(), 0);
    // Control: with authentication off the same caller opens.
    let open = fixture();
    assert_eq!(code_of(&open, caller("alice")).await, None);
}

// 3.15: a credential kind that is re-checked by its binding, presented
// without one, is refused at open.
#[tokio::test(start_paused = true)]
async fn bound_kind_without_binding_refused_at_open() {
    let f = fixture();
    let mut who = caller("alice");
    who.credential.kind = crate::security::audit::CredentialKind::OidcBearer;
    assert_eq!(code_of(&f, who).await, Some(-32024));
}

// 3.16: access is checked once more after the first frame is recorded,
// before the response is committed: a removal in between is a refusal.
#[tokio::test(start_paused = true)]
async fn revocation_during_the_first_active_record_is_a_json_refusal() {
    let f = Arc::new(keyed_fixture(&["k1"]));
    let (reached, release) = f.hub.streams.after_record.arm();
    let opening = Arc::clone(&f);
    let open = tokio::spawn(async move { code_of(&opening, key_caller("k1")).await });
    crate::test_pause::within("the first frame is recorded", reached.notified()).await;
    f.keep_keys(&[]);
    release.notify_one();
    let refusal = crate::test_pause::within("the open answers", open).await;
    assert_eq!(refusal.expect("joined"), Some(-32024));
    assert_eq!(f.hub.stream_tasks(), 0, "no stream was left behind");
    assert_eq!(f.hub.stream_slots_free(), super::stream::MAX_STREAMS);
}

// A credential that ends while the first frame is being recorded is refused
// too: the opening confirmation is held to the credential's own end as every
// later frame is.
#[tokio::test(start_paused = true)]
async fn expiry_during_the_first_active_record_is_a_json_refusal() {
    let f = Arc::new(fixture());
    let (reached, release) = f.hub.streams.after_record.arm();
    let opening = Arc::clone(&f);
    let open = tokio::spawn(async move {
        let mut who = caller("alice");
        who.credential.expires_at = Some(super::stream_test_support::in_seconds(3));
        code_of(&opening, who).await
    });
    crate::test_pause::within("the first frame is recorded", reached.notified()).await;
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    release.notify_one();
    let refusal = crate::test_pause::within("the open answers", open).await;
    assert_eq!(refusal.expect("joined"), Some(-32024));
    assert_eq!(f.hub.stream_tasks(), 0, "no stream was left behind");
}

// 3.18: one principal's streams are capped; another principal's are not
// affected, and a closed stream gives its place back.
#[tokio::test(start_paused = true)]
async fn per_principal_cap_refuses() {
    let events = crate::config::EventsConfig {
        max_subscriptions_per_principal: 2,
        ..crate::config::EventsConfig::default()
    };
    let f = fixture_with(&events, services(crate::config::Config::default()));
    let first = f.open().await;
    let _second = f.open().await;
    let refusal = f
        .open_as(caller("alice"), json!({ "name": NAME }))
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal, RpcError::exhausted("streams", Some(2)));
    assert_eq!(code_of(&f, caller("bob")).await, None, "control: bob opens");
    drop(first);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        code_of(&f, caller("alice")).await,
        None,
        "the place is back"
    );
}

// 3.19: the total cap refuses whoever comes next, until a stream closes.
#[tokio::test(start_paused = true)]
async fn total_cap_refuses_and_recovers() {
    let f = fixture();
    f.hub.limit_streams_for_test(2);
    let alice = f.open_for(caller("alice")).await;
    let _bob = f.open_for(caller("bob")).await;
    let refusal = f
        .open_as(caller("carol"), json!({ "name": NAME }))
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal, RpcError::exhausted("streams", Some(2)));
    drop(alice);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(code_of(&f, caller("carol")).await, None);
}

// 3.22: the suggested heartbeat is clamped to the production bounds; with
// no suggestion the grant is thirty seconds.
#[tokio::test(start_paused = true)]
async fn heartbeat_suggestion_is_clamped() {
    let f = fixture();
    for (suggested, granted) in [
        (Some(1), 5_000),
        (Some(600_000), 60_000),
        (Some(12_000), 12_000),
        (None, 30_000),
    ] {
        let mut params = json!({ "name": NAME });
        if let Some(ms) = suggested {
            params["heartbeatMs"] = json!(ms);
        }
        let opened = f.open_as(caller("alice"), params).await.expect("opened");
        let reader = Reader::of(opened);
        assert_eq!(
            reader.first["params"]["heartbeatMs"], granted,
            "{suggested:?}"
        );
    }
}
