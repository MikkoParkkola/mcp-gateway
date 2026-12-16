// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An unreadable clock is no verdict on a stream's caller: nothing is
//! written while it lasts, and nothing is ended because of it.

use std::time::Duration;

use serde_json::json;

use super::stream_test_support::{
    EVENT, HEARTBEAT, NAME, caller, fixture, fixture_with, key_caller, keyed_config, method,
    services,
};

// 2.22: a heartbeat tick under an unreadable clock writes nothing and does
// not end the stream, even for an API key with an expiry, which the tap's
// own read would refuse on such a clock. When the clock reads again the
// stream goes on.
#[tokio::test(start_paused = true)]
async fn clock_unreadable_skips_the_tap_read_and_keeps_the_stream() {
    let mut config = keyed_config(&["k1"]);
    config.auth.api_keys[0].expires_at = Some(super::stream_test_support::in_seconds(86_400));
    let f = fixture_with(&crate::config::EventsConfig::default(), services(config));
    let mut reader = f.open_for(key_caller("k1")).await;
    let unreadable = crate::clock::test_clock::before_epoch();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(
        reader.opened.items.try_recv().is_err(),
        "nothing was written"
    );
    assert_eq!(f.hub.stream_tasks(), 1, "and the stream is still open");
    drop(unreadable);
    assert_eq!(
        method(&reader.frame().await),
        HEARTBEAT,
        "an interval later"
    );
    f.put("e1").await;
    assert_eq!(method(&reader.frame().await), EVENT);
}

// A clock that stays unreadable longer than the write deadline (three
// heartbeat intervals) is no fault of a reader that is taking everything:
// its stream stays open, and the heartbeat resumes when the clock reads.
#[tokio::test(start_paused = true)]
async fn clock_unreadable_past_the_write_deadline_keeps_a_reading_client() {
    let mut config = keyed_config(&["k1"]);
    config.auth.api_keys[0].expires_at = Some(super::stream_test_support::in_seconds(86_400));
    let f = fixture_with(&crate::config::EventsConfig::default(), services(config));
    let mut reader = f.open_for(key_caller("k1")).await;
    let unreadable = crate::clock::test_clock::before_epoch();
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(f.hub.stream_tasks(), 1, "a healthy reader is not aborted");
    drop(unreadable);
    assert_eq!(method(&reader.frame().await), HEARTBEAT);
}

// 3.29: an unreadable clock at open is an internal error, never Forbidden.
#[tokio::test(start_paused = true)]
async fn clock_unreadable_at_open_is_an_internal_error_not_forbidden() {
    let f = fixture();
    let unreadable = crate::clock::test_clock::before_epoch();
    let refusal = f.open_as(caller("alice"), json!({ "name": NAME })).await;
    drop(unreadable);
    let refusal = refusal.err().expect("refused");
    assert!(refusal.is_clock_unreadable(), "{refusal:?}");
    assert_eq!(f.hub.stream_tasks(), 0);
    // Control: the same open succeeds once the clock reads.
    assert!(
        f.open_as(caller("alice"), json!({ "name": NAME }))
            .await
            .is_ok()
    );
}
