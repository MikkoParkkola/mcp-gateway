// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Gaps: a reader whose place the ring evicted is told with a fresh
//! confirmation, before the next occurrence it is owed, and never on the
//! timing of another reader's traffic.

use std::time::Duration;

use serde_json::{Value, json};

use super::stream_test_support::{
    ACTIVE, EVENT, Fixture, HEARTBEAT, NAME, RESULT, Reader, caller, fixture, method, methods,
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

/// Insert `n` occurrences tagged `{prefix}{i}`: more than a ring keeps (128)
/// evicts the oldest.
async fn flood(f: &Fixture, prefix: &str, n: usize) {
    for i in 0..n {
        f.put(&format!("{prefix}{i}")).await;
    }
}

// 2.40 and 2.44: a cursor the ring evicted past opens truncated, and the
// confirmation's cursor resumes at the oldest occurrence still retained.
#[tokio::test(start_paused = true)]
async fn stale_cursor_signals_truncated() {
    let f = fixture();
    let reader = f.open().await;
    let stale = cursor(&reader.first);
    drop(reader);
    flood(&f, "e", 130).await;
    let mut again = resume(&f, &stale).await;
    assert_eq!(method(&again.first), ACTIVE);
    assert_eq!(again.first["params"]["truncated"], true);
    // 130 inserted, 128 kept: e0 and e1 are gone.
    assert_eq!(tag(&again.frame().await), "e2", "delivery continues");
    let from_active = cursor(&again.first);
    drop(again);
    let mut third = resume(&f, &from_active).await;
    assert_eq!(third.first["params"]["truncated"], false);
    assert_eq!(
        tag(&third.frame().await),
        "e2",
        "the oldest retained, again"
    );
}

// 2.41 to 2.43: a gap found mid-stream sends a second confirmation, with
// the heartbeat grant, before the occurrences of the page that found it.
#[tokio::test(start_paused = true)]
async fn gap_mid_stream_sends_a_second_active() {
    let f = fixture();
    let mut reader = f.open().await;
    flood(&f, "e", 3).await;
    // The stream holds its first page (seq 1 to 3) and waits on the reader.
    tokio::time::sleep(Duration::from_millis(1)).await;
    // Seq 4 to 203; the ring keeps 76 to 203, so the place after 3 is lost.
    flood(&f, "g", 200).await;
    for want in ["e0", "e1", "e2"] {
        assert_eq!(tag(&reader.frame().await), want);
    }
    let gap = reader.frame().await;
    assert_eq!(method(&gap), ACTIVE, "before the page's occurrences");
    assert_eq!(gap["params"]["truncated"], true);
    assert_eq!(gap["params"]["heartbeatMs"], 5000);
    let next = reader.frame().await;
    assert_eq!(method(&next), EVENT);
    assert_eq!(tag(&next), "g72", "seq 76, the oldest retained");
    // The gap's cursor resumes right there.
    drop(reader);
    let mut again = resume(&f, &cursor(&gap)).await;
    assert_eq!(tag(&again.frame().await), "g72");
}

// 2.13: a gap confirmation the judge withholds closes the stream: the
// reader must not go on believing it missed nothing.
#[tokio::test(start_paused = true)]
async fn blocked_gap_active_closes() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.block(ACTIVE);
    flood(&f, "g", 200).await;
    let (before, close) = reader.until_terminal().await;
    assert!(
        before.is_empty(),
        "no occurrence past an untold gap: {before:?}"
    );
    assert_eq!(methods(&close), [RESULT]);
}

// 2.45: a gap caused only by traffic this reader cannot see is told on the
// heartbeat schedule, exactly when a plain heartbeat would have gone.
#[tokio::test(start_paused = true)]
async fn gap_from_other_callers_traffic_waits_for_the_tick() {
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let params = json!({ "name": NAME, "arguments": {"only": "mine"}, "heartbeatMs": 5000 });
    let stream = f.open_as(caller("alice"), params).await;
    let mut reader = Reader::of(stream.expect("opened"));
    let mut control = f.open_for(caller("bob")).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    flood(&f, "theirs", 200).await;
    let gap = reader.frame().await;
    assert_eq!(method(&gap), ACTIVE);
    assert_eq!(gap["params"]["truncated"], true);
    assert_eq!(opened.elapsed(), Duration::from_secs(5), "on the tick");
    // Control: bob, who sees that traffic, was served it at once.
    assert_ne!(method(&control.frame().await), HEARTBEAT);
}
