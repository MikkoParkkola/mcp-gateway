// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stream never outlives its caller's access: every frame is checked just
//! before it goes out, every page and heartbeat in full.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::stream_test_support::{
    EVENT, HEARTBEAT, RESULT, TERMINATED, code, fixture, key_caller, keyed_fixture, method, methods,
};

fn tag(frame: &serde_json::Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

// 2.14: an API key removed from the live config ends its stream with
// Forbidden at the next tick; a stream on an untouched key is still served.
#[tokio::test(start_paused = true)]
async fn revoke_mid_stream_terminates_forbidden() {
    let f = keyed_fixture(&["k1", "k2"]);
    let mut revoked = f.open_for(key_caller("k1")).await;
    let mut control = f.open_for(key_caller("k2")).await;
    f.keep_keys(&["k2"]);
    let close = revoked.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
    assert!(revoked.item().await.is_none(), "no frame after the close");
    // Control: the other key's stream receives what comes after.
    f.put("after").await;
    let got = loop {
        let frame = control.frame().await;
        if method(&frame) == EVENT {
            break frame;
        }
        assert_eq!(method(&frame), HEARTBEAT);
    };
    assert_eq!(tag(&got), "after");
}

// 2.16: a refusal in the middle of a page drops the rest of the page.
#[tokio::test(start_paused = true)]
async fn denial_mid_page_drops_the_tail() {
    let f = keyed_fixture(&["k1"]);
    let mut reader = f.open_for(key_caller("k1")).await;
    for n in 1..=5 {
        f.put(&format!("e{n}")).await;
    }
    assert_eq!(tag(&reader.frame().await), "e1");
    assert_eq!(tag(&reader.frame().await), "e2");
    // e3 is in the channel by now; e4 waits for room and meets the removal.
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(f.hub.stream_reserves_pending(), 1, "control: e4 is waiting");
    f.keep_keys(&[]);
    assert_eq!(tag(&reader.frame().await), "e3");
    let close = reader.terminal().await;
    assert_eq!(
        methods(&close),
        [TERMINATED, RESULT],
        "e4 and e5 never went"
    );
    assert_eq!(code(&close[0]), -32024);
}

// 2.16b: a type withdrawn from the catalogue mid-page ends the stream at the
// next frame; what already passed its own check still goes out first.
#[tokio::test(start_paused = true)]
async fn withdrawal_mid_page_stops_the_next_frame() {
    let f = fixture();
    let mut reader = f.open().await;
    for n in 1..=5 {
        f.put(&format!("e{n}")).await;
    }
    assert_eq!(tag(&reader.frame().await), "e1");
    assert_eq!(tag(&reader.frame().await), "e2");
    // e3 is queued and already cleared; e4 is still waiting for room.
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(f.hub.stream_reserves_pending(), 1, "control: e4 is waiting");
    // Withdraw the type as a reload does: it stops being offered, then the
    // tap prune counts the withdrawal.
    f.probe.offered.store(false, Ordering::SeqCst);
    f.hub.tap_prune(&std::collections::HashSet::new());
    assert_eq!(
        tag(&reader.frame().await),
        "e3",
        "queued before the withdrawal"
    );
    let close = reader.terminal().await;
    assert_eq!(
        methods(&close),
        [TERMINATED, RESULT],
        "e4 and e5 never went"
    );
    assert_eq!(code(&close[0]), -32023, "the type left the catalogue");
}

// 2.17: access is checked after room is found, never before the wait: a
// frame that waited for a slow reader meets a revocation made meanwhile.
#[tokio::test(start_paused = true)]
async fn revocation_while_waiting_for_capacity_is_seen() {
    let f = keyed_fixture(&["k1"]);
    let mut reader = f.open_for(key_caller("k1")).await;
    f.put("e1").await;
    f.put("e2").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(f.hub.stream_reserves_pending(), 1, "control: e2 is waiting");
    f.keep_keys(&[]);
    assert_eq!(tag(&reader.frame().await), "e1", "sent before the removal");
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "e2 never went");
}

// 2.18: the last check sits after the judge's record, immediately before
// the send: a revocation made while the record was written is seen.
#[tokio::test(start_paused = true)]
async fn revocation_during_judge_record_is_seen() {
    let f = keyed_fixture(&["k1"]);
    let mut reader = f.open_for(key_caller("k1")).await;
    let (reached, release) = f.hub.streams.after_record.arm();
    f.put("e1").await;
    crate::test_pause::within("the frame is recorded", reached.notified()).await;
    f.keep_keys(&[]);
    release.notify_one();
    let close = reader.terminal().await;
    assert_eq!(
        methods(&close),
        [TERMINATED, RESULT],
        "the event did not go"
    );
    assert_eq!(code(&close[0]), -32024);
}

// 2.19: an idle stream's heartbeat runs the whole check: a view that no
// longer shows the backend ends the stream instead of a heartbeat.
#[tokio::test(start_paused = true)]
async fn heartbeat_runs_the_full_recheck() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.hidden_backends.lock().insert("b".to_owned());
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
    // Control: a stream whose view still shows it gets its heartbeat.
    let g = fixture();
    let mut control = g.open().await;
    assert_eq!(method(&control.frame().await), HEARTBEAT);
}

// 2.19b: the source's own refusal ends an idle stream the same way.
#[tokio::test(start_paused = true)]
async fn heartbeat_asks_the_source_again() {
    let f = fixture();
    let mut reader = f.open().await;
    f.probe.forbid.store(true, Ordering::SeqCst);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
}

// 2.20: on a busy stream a view that stops showing the backend ends it at
// the next page, before that page's occurrences go out.
#[tokio::test(start_paused = true)]
async fn profile_hides_backend_mid_stream_terminates() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    assert_eq!(
        tag(&reader.frame().await),
        "e1",
        "control: it was delivered"
    );
    f.gate.hidden_backends.lock().insert("b".to_owned());
    f.put("e2").await;
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "e2 never went");
    assert_eq!(code(&close[0]), -32024);
}

// 2.20b: a credential that no longer resolves ends the stream too.
#[tokio::test(start_paused = true)]
async fn dead_credential_mid_stream_terminates() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.dead.store(true, Ordering::SeqCst);
    f.put("e1").await;
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
}

// 2.15: a stream opened on a credential that is re-checked by its binding
// (here a key-server token) ends when that check stops admitting it. Which
// live state each kind's binding reads is the access check's own rows; this
// pins that the stream asks it, for a kind that is not an API key.
#[tokio::test(start_paused = true)]
async fn a_bound_credential_that_loses_admission_ends_its_stream() {
    use super::services::{AccessVerdict, forced_verdict};
    let f = fixture();
    let mut who = super::stream_test_support::caller("alice");
    who.credential.kind = crate::security::audit::CredentialKind::KeyServerToken;
    who.credential.binding = Some(super::LiveBinding::KeyServerToken {
        jti: "jti-1".to_owned(),
    });
    let live = forced_verdict::answer(AccessVerdict::Admits);
    let mut reader = f.open_for(who).await;
    assert_eq!(method(&reader.frame().await), HEARTBEAT, "control: live");
    drop(live);
    // No key server is configured here: the real check now refuses the jti.
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
}

// 2.21: a credential's end is a deadline of its own: it does not wait for
// a heartbeat to notice.
#[tokio::test(start_paused = true)]
async fn expiry_ends_the_stream_at_the_deadline() {
    let f = fixture();
    let mut who = super::stream_test_support::caller("alice");
    who.credential.expires_at = Some(super::stream_test_support::in_seconds(3));
    let opened = tokio::time::Instant::now();
    let mut reader = f.open_for(who).await;
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "no heartbeat first");
    assert_eq!(code(&close[0]), -32024);
    assert_eq!(opened.elapsed(), Duration::from_secs(3));
}

// A credential that ends beyond what the clock can count opens with no
// deadline of its own (the hourly recycle still ends it), never a panic.
#[tokio::test(start_paused = true)]
async fn an_expiry_beyond_the_clock_range_opens_without_a_deadline() {
    let f = fixture();
    let mut who = super::stream_test_support::caller("alice");
    who.credential.expires_at = Some(chrono::DateTime::<chrono::Utc>::MAX_UTC);
    let _reader = f.open_for(who).await;
}
