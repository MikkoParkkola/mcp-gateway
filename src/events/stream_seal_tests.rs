// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A cursor that failed to seal is never handed to a stream's reader: an
//! open that cannot seal is refused, and a running stream ends before it
//! writes a frame carrying an empty place, which a resume would read as
//! "replay from the oldest retained occurrence".

use serde_json::json;

use super::stream_test_support::{NAME, Reader, caller, fixture};

fn params() -> serde_json::Value {
    json!({ "name": NAME, "heartbeatMs": 5000 })
}

// A stream that cannot seal its starting place is refused, not opened at an
// empty place.
#[tokio::test(start_paused = true)]
async fn a_failed_seal_at_open_refuses_the_stream() {
    let f = fixture();
    f.put("retained").await;
    f.hub.tap_fail_seals(true);
    let opened = f.open_as(caller("alice"), params()).await;
    assert!(
        opened.is_err(),
        "a stream opened at an empty place: its first frame was {:?}",
        opened.as_ref().map(|o| &o.first)
    );
}

// An occurrence read while seals fail is not written, and nothing after it
// is: the stream ends with no frame at all.
#[tokio::test(start_paused = true)]
async fn a_failed_seal_mid_stream_ends_the_stream_before_any_frame() {
    let f = fixture();
    let mut reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    f.hub.tap_fail_seals(true);
    f.put("after").await;
    let next = reader.item().await;
    assert!(
        next.is_none(),
        "a frame was written past a failed seal: {next:?}"
    );
}

// A heartbeat that falls due while seals fail is not written either.
#[tokio::test(start_paused = true)]
async fn a_failed_seal_while_idle_ends_the_stream_before_a_heartbeat() {
    let f = fixture();
    let mut reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    f.hub.tap_fail_seals(true);
    let next = reader.item().await;
    assert!(
        next.is_none(),
        "a heartbeat was written past a failed seal: {next:?}"
    );
}

// Guard: with seals working the same flows are unchanged.
#[tokio::test(start_paused = true)]
async fn with_working_seals_the_stream_opens_and_delivers() {
    let f = fixture();
    let mut reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    f.put("after").await;
    let frame = reader.frame().await;
    assert_eq!(frame["params"]["data"]["tag"], "after");
    assert!(
        !frame["params"]["cursor"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
}
