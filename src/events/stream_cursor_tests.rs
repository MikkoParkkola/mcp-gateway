// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a stream delivers and where a reader resumes: every event frame
//! carries its own cursor, and nothing owed is lost or sent twice.

use std::time::Duration;

use serde_json::{Value, json};

use super::stream_test_support::{
    ACTIVE, EVENT, Fixture, HEARTBEAT, NAME, Reader, caller, fixture, method,
};

const SUBSCRIPTION: &str = "io.modelcontextprotocol/subscriptionId";

fn tag(frame: &Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

fn cursor(frame: &Value) -> String {
    frame["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned()
}

/// Alice's stream resuming from `from`.
async fn resume(f: &Fixture, from: &str) -> Reader {
    let params = json!({ "name": NAME, "cursor": from, "heartbeatMs": 5000 });
    Reader::of(f.open_as(caller("alice"), params).await.expect("opened"))
}

/// The tags of the next `n` frames, which must all be events.
async fn tags(reader: &mut Reader, n: usize) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..n {
        let frame = reader.frame().await;
        assert_eq!(method(&frame), EVENT);
        seen.push(tag(&frame).to_owned());
    }
    seen
}

// 2.23: the confirmation comes first, then each occurrence, all tagged with
// the request's id.
#[tokio::test(start_paused = true)]
async fn stream_opens_with_active_then_event() {
    let f = fixture();
    let mut reader = f.open().await;
    let active = &reader.first;
    assert_eq!(method(active), ACTIVE);
    assert_eq!(active["jsonrpc"], "2.0");
    assert!(!cursor(active).is_empty());
    assert_eq!(active["params"]["truncated"], false);
    assert_eq!(active["params"]["heartbeatMs"], 5000);
    assert_eq!(active["params"]["_meta"][SUBSCRIPTION], 7);
    f.put("e1").await;
    let event = reader.frame().await;
    assert_eq!(method(&event), EVENT);
    assert_eq!(event["params"]["name"], NAME);
    assert_eq!(tag(&event), "e1");
    assert!(event["params"]["eventId"].is_string());
    assert!(event["params"]["timestamp"].is_string());
    assert!(!cursor(&event).is_empty());
    assert_eq!(event["params"]["_meta"][SUBSCRIPTION], 7);
}

// 2.24: no two event frames share a cursor.
#[tokio::test(start_paused = true)]
async fn every_event_frame_has_its_own_cursor() {
    let f = fixture();
    let mut reader = f.open().await;
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    let mut cursors = Vec::new();
    for _ in 0..3 {
        cursors.push(cursor(&reader.frame().await));
    }
    cursors.sort();
    cursors.dedup();
    assert_eq!(cursors.len(), 3);
}

// 2.25: a reader cut in the middle of a page resumes at the next event.
#[tokio::test(start_paused = true)]
async fn disconnect_mid_page_resumes_at_the_next_event() {
    let f = fixture();
    let mut reader = f.open().await;
    for n in 1..=5 {
        f.put(&format!("e{n}")).await;
    }
    assert_eq!(tag(&reader.frame().await), "e1");
    let second = reader.frame().await;
    assert_eq!(tag(&second), "e2");
    drop(reader);
    let mut again = resume(&f, &cursor(&second)).await;
    assert_eq!(tags(&mut again, 3).await, ["e3", "e4", "e5"]);
    assert_eq!(method(&again.frame().await), HEARTBEAT, "nothing twice");
}

// 2.26 and 2.27: a reader that comes back gets what it missed, with no new
// insert and no tick to wake it.
#[tokio::test(start_paused = true)]
async fn reconnect_drains_backlog() {
    let f = fixture();
    let reader = f.open().await;
    let from = cursor(&reader.first);
    drop(reader);
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    let before = tokio::time::Instant::now();
    let mut again = resume(&f, &from).await;
    assert_eq!(again.first["params"]["truncated"], false);
    assert_eq!(tags(&mut again, 3).await, ["e1", "e2", "e3"]);
    assert_eq!(before.elapsed(), Duration::ZERO, "no tick was needed");
}

// 2.28: an insert between an empty drain and the wait is not missed.
#[tokio::test(start_paused = true)]
async fn nothing_lost_between_drain_and_wait() {
    let f = fixture();
    let (reached, release) = f.hub.streams.before_idle.arm();
    let mut reader = f.open().await;
    crate::test_pause::within("the drain found nothing", reached.notified()).await;
    f.put("e1").await;
    let before = tokio::time::Instant::now();
    release.notify_one();
    assert_eq!(tag(&reader.frame().await), "e1");
    assert_eq!(before.elapsed(), Duration::ZERO, "no tick was needed");
}

// 2.29: a stream opened from now delivers what comes right after, once.
#[tokio::test(start_paused = true)]
async fn null_cursor_open_loses_nothing() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    assert_eq!(tag(&reader.frame().await), "e1");
    assert_eq!(method(&reader.frame().await), HEARTBEAT, "and only once");
}

// 2.30: an occurrence the judge withholds is left out, and a reconnect from
// the cursor of a LATER event frame does not meet it again. (A reconnect from
// a quiet heartbeat's place does: a heartbeat carries the place last told,
// not the one this stream's reads reached; see the second half.)
#[tokio::test(start_paused = true)]
async fn blocked_frame_cursor_is_carried_forward() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.block("e1");
    f.put("e1").await;
    f.put("e2").await;
    let second = reader.frame().await;
    assert_eq!(tag(&second), "e2", "e1 was withheld");
    drop(reader);
    f.gate.blocked.lock().clear();
    let mut again = resume(&f, &cursor(&second)).await;
    assert_eq!(
        method(&again.frame().await),
        HEARTBEAT,
        "e1 is not replayed"
    );
    // With nothing after it, a heartbeat carries the place last told (before
    // the withheld one), sealed afresh: a reconnect from it passes the
    // withheld occurrence again, and while the judge still withholds it the
    // reader never receives it.
    let g = fixture();
    let mut quiet = g.open().await;
    g.gate.block("e1");
    g.put("e1").await;
    let beat = quiet.frame().await;
    assert_eq!(method(&beat), HEARTBEAT);
    drop(quiet);
    let mut back = resume(&g, &cursor(&beat)).await;
    assert_eq!(method(&back.frame().await), HEARTBEAT, "e1 stays withheld");
    // The place the heartbeat carried is before the withheld occurrence: when
    // the block is lifted before the reconnect, it is delivered, once.
    let h = fixture();
    let mut quiet = h.open().await;
    h.gate.block("e1");
    h.put("e1").await;
    let beat = quiet.frame().await;
    assert_eq!(method(&beat), HEARTBEAT);
    drop(quiet);
    h.gate.blocked.lock().clear();
    let mut lifted = resume(&h, &cursor(&beat)).await;
    assert_eq!(tag(&lifted.frame().await), "e1");
    assert_eq!(method(&lifted.frame().await), HEARTBEAT, "and only once");
}

// 2.31: the next page is read only once the reader has room: a backlog is
// never read or rendered ahead of a reader that is not taking it. Judge calls
// show the rendering; the tap's read count shows the reading.
#[tokio::test(start_paused = true)]
async fn more_drain_reads_only_after_capacity() {
    let f = fixture();
    let reader = f.open().await;
    let from = cursor(&reader.first);
    drop(reader);
    for n in 0..100 {
        f.put(&format!("e{n}")).await;
    }
    let mut again = resume(&f, &from).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let judged_events = || {
        let judged = f.gate.judged.lock();
        judged.iter().filter(|j| method(j) == EVENT).count()
    };
    // One in the channel; the second waits for room before it is judged.
    assert_eq!(judged_events(), 1, "nothing judged ahead of the reader");
    let reads = f.hub.tap_snapshots();
    // The first page is 64 occurrences: with 63 taken the last goes into the
    // channel, which is then full. The wait lets the stream task run up to
    // its next wait for room; page two must not have been read by then.
    let mut got = tags(&mut again, 63).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        f.hub.tap_snapshots(),
        reads,
        "page two read while the reader had no room"
    );
    got.extend(tags(&mut again, 37).await);
    assert_eq!(
        f.hub.tap_snapshots() - reads,
        1,
        "page two read once, after room"
    );
    let want: Vec<String> = (0..100).map(|n| format!("e{n}")).collect();
    assert_eq!(got, want, "control: all in order");
}

// 2.32: a backlog whose every frame is withheld still shows the reader a
// live stream.
#[tokio::test(start_paused = true)]
async fn more_drain_with_every_frame_blocked_still_heartbeats() {
    let f = fixture();
    let reader = f.open().await;
    let from = cursor(&reader.first);
    drop(reader);
    for n in 0..100 {
        f.put(&format!("e{n}")).await;
    }
    f.gate.block(EVENT);
    let opened = tokio::time::Instant::now();
    let mut again = resume(&f, &from).await;
    assert_eq!(method(&again.frame().await), HEARTBEAT);
    assert_eq!(opened.elapsed(), Duration::from_secs(5));
}
