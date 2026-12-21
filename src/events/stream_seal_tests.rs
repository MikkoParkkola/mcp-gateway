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

// A restart's backlog probe reads pages too: one that failed to seal part-way
// through the probe refuses the open instead of deciding on frames built from
// it. 64 occurrences the judge withholds fill the probe's first page; seals
// fail at its first question; the second page, with the one occurrence the
// reader would be owed, is then unsealed.
#[tokio::test(start_paused = true)]
async fn a_failed_seal_in_the_restart_probe_refuses_the_open() {
    let f = fixture();
    let head = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    let from = head.first["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    drop(head);
    f.gate.block("hidden");
    for _ in 0..64 {
        f.put("hidden").await;
    }
    f.put("owed").await;
    let hub = std::sync::Arc::clone(&f.hub);
    *f.gate.on_admit.lock() = Some(Box::new(move || hub.tap_fail_seals(true)));
    let mut again = params();
    again["cursor"] = json!(from);
    again["maxAgeMs"] = json!(300_000);
    let opened = f.open_as(caller("alice"), again).await;
    assert!(
        opened.is_err(),
        "the probe decided on an unsealed page: {:?}",
        opened.as_ref().map(|o| &o.first)
    );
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

// A heartbeat that falls due while seals fail is not written either. The
// stream is held where its first drain found nothing and it is about to wait,
// so the failure lands on the idle read, not on the opening drain.
#[tokio::test(start_paused = true)]
async fn a_failed_seal_while_idle_ends_the_stream_before_a_heartbeat() {
    let f = fixture();
    let (reached, release) = f.hub.streams.before_idle.arm();
    let mut reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    crate::test_pause::within("the drain found nothing", reached.notified()).await;
    // Only the idle page read's seal fails; the heartbeat's own reseal would
    // succeed, so only the page guard can end the stream here.
    f.hub.tap_fail_next_seals(1);
    release.notify_one();
    let next = reader.item().await;
    assert!(
        next.is_none(),
        "a heartbeat was written past a failed seal: {next:?}"
    );
}

// A heartbeat due in the middle of a page carries the place last told,
// sealed again. When that seal fails the stream ends with no heartbeat: this
// is the one heartbeat whose only seal guard is the reseal itself.
#[tokio::test(start_paused = true)]
async fn a_failed_reseal_mid_page_ends_the_stream_without_a_heartbeat() {
    let f = fixture();
    let mut reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    f.hub.tap_fail_next_seals(1);
    assert_eq!(reader.frame().await["params"]["data"]["tag"], "e1");
    let next = reader.item().await;
    assert!(
        next.is_none(),
        "a heartbeat was written past a failed reseal: {next:?}"
    );
}

// A place is resealed only for the caller and type it was sealed for, and
// resealing gives the same place in other bytes.
#[tokio::test(start_paused = true)]
async fn a_reseal_keeps_the_place_and_the_binding() {
    let f = fixture();
    let reader = Reader::of(f.open_as(caller("alice"), params()).await.expect("opened"));
    let told = reader.first["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let again = f
        .hub
        .tap_reseal(&caller("alice"), NAME, &told)
        .expect("alice's own place reseals");
    assert_ne!(again, told, "other bytes");
    let seq = |cursor: &str| f.hub.tap_cursor_seq(&caller("alice"), NAME, cursor);
    assert_eq!(seq(&again), seq(&told), "the same place");
    assert!(seq(&told).is_some());
    assert!(
        f.hub.tap_reseal(&caller("bob"), NAME, &told).is_none(),
        "another caller's cursor is refused"
    );
    assert!(
        f.hub
            .tap_reseal(&caller("alice"), "other.type", &told)
            .is_none(),
        "another type's cursor is refused"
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
