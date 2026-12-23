// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The heartbeat: a data frame carrying the reader's place, on a schedule
//! that follows only this stream's own frames.

use std::time::Duration;

use serde_json::{Value, json};

use super::stream_test_support::{
    EVENT, Fixture, HEARTBEAT, NAME, RESULT, Reader, TERMINATED, caller, code, fixture,
    fixture_with, in_seconds, key_caller, keyed_config, method, methods, services,
};

fn tag(frame: &Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

fn cursor(frame: &Value) -> String {
    frame["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned()
}

async fn resume(f: &Fixture, from: &str) -> Reader {
    let params = json!({ "name": NAME, "cursor": from, "heartbeatMs": 5000 });
    Reader::of(f.open_as(caller("alice"), params).await.expect("opened"))
}

// 2.33 and 2.39: a heartbeat arrives within the granted interval, as a
// frame with a cursor and the subscription id.
#[tokio::test(start_paused = true)]
async fn heartbeat_within_granted_interval() {
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let mut reader = f.open().await;
    let beat = reader.frame().await;
    assert_eq!(method(&beat), HEARTBEAT);
    assert_eq!(opened.elapsed(), Duration::from_secs(5));
    assert!(!cursor(&beat).is_empty());
    assert_eq!(
        beat["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        7
    );
}

// 2.34: the interval runs from the last frame that went out.
#[tokio::test(start_paused = true)]
async fn heartbeat_runs_from_the_last_successful_send() {
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let mut reader = f.open().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    f.put("e1").await;
    assert_eq!(tag(&reader.frame().await), "e1");
    assert_eq!(method(&reader.frame().await), HEARTBEAT);
    assert_eq!(opened.elapsed(), Duration::from_secs(8), "3 s + 5 s");
}

// 2.36: a heartbeat's cursor resumes exactly where the stream is: after
// what was written, before what was not.
#[tokio::test(start_paused = true)]
async fn heartbeat_cursor_never_passes_an_unwritten_event() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    assert_eq!(tag(&reader.frame().await), "e1");
    let beat = reader.frame().await;
    assert_eq!(method(&beat), HEARTBEAT);
    drop(reader);
    f.put("e2").await;
    let mut again = resume(&f, &cursor(&beat)).await;
    assert_eq!(tag(&again.frame().await), "e2", "e1 is not repeated");
}

// 2.37: two heartbeats never carry the same bytes, whether the interval
// was quiet or held traffic hidden from this reader; both resume alike.
#[tokio::test(start_paused = true)]
async fn consecutive_heartbeat_cursors_always_differ_in_bytes_and_resume_alike() {
    for hidden_traffic in [false, true] {
        let f = fixture();
        let params = json!({ "name": NAME, "arguments": {"only": "mine"}, "heartbeatMs": 5000 });
        let opened = f.open_as(caller("alice"), params.clone()).await;
        let mut reader = Reader::of(opened.expect("opened"));
        let first = cursor(&reader.frame().await);
        if hidden_traffic {
            f.put("theirs").await;
        }
        let second = cursor(&reader.frame().await);
        assert_ne!(first, second, "hidden traffic: {hidden_traffic}");
        drop(reader);
        f.put("mine").await;
        for from in [first, second] {
            let mut params = params.clone();
            params["cursor"] = json!(from);
            let opened = f.open_as(caller("alice"), params).await;
            let mut again = Reader::of(opened.expect("opened"));
            assert_eq!(tag(&again.frame().await), "mine");
        }
    }
}

// 2.38: an occurrence for another reader's arguments writes nothing here
// and does not move this stream's next heartbeat.
#[tokio::test(start_paused = true)]
async fn other_callers_occurrence_writes_nothing() {
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let params = json!({ "name": NAME, "arguments": {"only": "mine"}, "heartbeatMs": 5000 });
    let stream = f.open_as(caller("alice"), params).await;
    let mut reader = Reader::of(stream.expect("opened"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    f.put("theirs").await;
    assert_eq!(method(&reader.frame().await), HEARTBEAT, "no frame for it");
    assert_eq!(opened.elapsed(), Duration::from_secs(5), "not re-armed");
    // Control: one that matches is written at once.
    f.put("mine").await;
    let before = tokio::time::Instant::now();
    assert_eq!(method(&reader.frame().await), EVENT);
    assert_eq!(before.elapsed(), Duration::ZERO);
}

// 2.35: a tick that falls due in the middle of a page goes out between its
// frames, carrying the place of the last one sent.
#[tokio::test(start_paused = true)]
async fn heartbeat_due_mid_page_uses_the_last_sent_cursor() {
    let f = fixture();
    let mut reader = f.open().await;
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    // e1 is in the channel; the reader takes nothing for six seconds.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let first = reader.frame().await;
    assert_eq!(tag(&first), "e1");
    let beat = reader.frame().await;
    assert_eq!(method(&beat), HEARTBEAT, "the due tick, before e2");
    assert_eq!(tag(&reader.frame().await), "e2");
    assert_eq!(tag(&reader.frame().await), "e3");
    drop(reader);
    let mut again = resume(&f, &cursor(&beat)).await;
    assert_eq!(tag(&again.frame().await), "e2", "right after e1");
}

// 2.46: a tick that falls due between two pages goes out before the next
// page is read. The frame order alone cannot show it: a tick sent mid-page
// after page two was read comes out in the same order. So the row counts the
// tap reads: when the tick arrives only its own fresh read has happened, and
// by e64 page two has been read once after it. Each count is read right
// after its frame, before any other await lets the stream task run on.
#[tokio::test(start_paused = true)]
async fn tick_due_between_pages_is_sent_before_the_next_read() {
    let f = fixture();
    let reader = f.open().await;
    let from = cursor(&reader.first);
    drop(reader);
    for n in 0..70 {
        f.put(&format!("e{n}")).await;
    }
    let mut again = resume(&f, &from).await;
    // The first page is 64 occurrences: take 63, leave the last waiting.
    for n in 0..63 {
        assert_eq!(tag(&again.frame().await), format!("e{n}"));
    }
    let reads = f.hub.tap_snapshots();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(tag(&again.frame().await), "e63");
    assert_eq!(method(&again.frame().await), HEARTBEAT, "before page two");
    assert_eq!(
        f.hub.tap_snapshots() - reads,
        1,
        "the tick's own read only: page two not read before the tick"
    );
    assert_eq!(tag(&again.frame().await), "e64");
    assert_eq!(
        f.hub.tap_snapshots() - reads,
        2,
        "the tick's own read, then page two"
    );
}

// A heartbeat due in the middle of a page carries the place of the last frame
// written, not the place the stream's own reads reached by passing an
// occurrence the judge withheld: the reader is told how far it was sent
// things, never how far hidden traffic went.
#[tokio::test(start_paused = true)]
async fn mid_page_heartbeat_does_not_pass_a_withheld_occurrence() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.block("hidden");
    *f.gate.delay.lock() = Duration::from_secs(6);
    for t in ["e1", "hidden", "e3"] {
        f.put(t).await;
    }
    let first = reader.frame().await;
    assert_eq!(tag(&first), "e1");
    // The judge took six seconds to withhold the middle one: the tick fell
    // due before e3.
    let beat = reader.frame().await;
    assert_eq!(method(&beat), HEARTBEAT);
    let seq = |frame: &Value| {
        f.hub
            .tap_cursor_seq(&caller("alice"), NAME, &cursor(frame))
            .expect("a cursor sealed for alice")
    };
    assert_eq!(
        seq(&beat),
        seq(&first),
        "the heartbeat passed the withheld occurrence"
    );
    assert_eq!(tag(&reader.frame().await), "e3");
    // The place it carries resumes right after e1: the withheld one is
    // passed again (and withheld again), e1 is not repeated, e3 comes once.
    drop(reader);
    *f.gate.delay.lock() = Duration::ZERO;
    let mut again = resume(&f, &cursor(&beat)).await;
    assert_eq!(tag(&again.frame().await), "e3");
}

// A tick that falls due in the middle of a page gets the same full access
// check an event page gets: when the caller's live view stops showing the
// backend while the reader is slow, the stream closes in place of the
// heartbeat. (The send path's own admission does not ask the live view, so
// only the full check can end it here.)
#[tokio::test(start_paused = true)]
async fn mid_page_heartbeat_runs_the_full_check() {
    let f = fixture();
    let mut reader = f.open().await;
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    f.gate.hidden_backends.lock().insert("b".to_owned());
    assert_eq!(tag(&reader.frame().await), "e1", "already in the channel");
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "no heartbeat first");
    assert_eq!(code(&close[0]), -32024);
}

// Preservation: a tick due in the middle of a page under an unreadable clock
// writes nothing, does not end the stream, and leaves the place told where
// it was; when the clock reads again the next heartbeat names it. The later
// events are withheld so that e1 stays the last place told.
#[tokio::test(start_paused = true)]
async fn mid_page_tick_under_an_unreadable_clock_defers_and_keeps_the_place() {
    let mut config = keyed_config(&["k1"]);
    config.auth.api_keys[0].expires_at = Some(in_seconds(86_400));
    let f = fixture_with(&crate::config::EventsConfig::default(), services(config));
    let mut reader = f.open_for(key_caller("k1")).await;
    f.gate.block("w2");
    f.gate.block("w3");
    for t in ["e1", "w2", "w3"] {
        f.put(t).await;
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    let unreadable = crate::clock::test_clock::before_epoch();
    let first = reader.frame().await;
    assert_eq!(tag(&first), "e1");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        reader.opened.items.try_recv().is_err(),
        "nothing was written"
    );
    assert_eq!(f.hub.stream_tasks(), 1, "and the stream is still open");
    drop(unreadable);
    let beat = reader.frame().await;
    assert_eq!(method(&beat), HEARTBEAT, "an interval later");
    let seq = |frame: &Value| {
        f.hub
            .tap_cursor_seq(&key_caller("k1"), NAME, &cursor(frame))
            .expect("a cursor sealed for k1")
    };
    assert_eq!(seq(&beat), seq(&first), "the place told did not move");
}
