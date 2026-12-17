// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The stream's slot (its place under the per-principal and total caps) is
//! the response body's: it goes back when the body is dropped or ends, not
//! when the stream task returns, and it goes back exactly once.

use std::time::Duration;

use axum::body::BodyDataStream;
use futures::StreamExt as _;
use serde_json::json;

use super::Opened;
use super::stream::MAX_STREAMS;
use super::stream_test_support::{Fixture, NAME, caller, fixture_with, services};
use super::types::RpcError;

/// Poll `ready` for a bounded number of turns; the failure names `what`.
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("{what} never held");
}

/// A hub that lets each principal hold `per_principal` streams.
fn capped(per_principal: usize) -> Fixture {
    let events = crate::config::EventsConfig {
        max_subscriptions_per_principal: per_principal,
        ..crate::config::EventsConfig::default()
    };
    fixture_with(&events, services(crate::config::Config::default()))
}

/// Open `who`'s stream at the floor heartbeat (five seconds).
async fn open(f: &Fixture, who: &str) -> Result<Opened, RpcError> {
    let params = json!({ "name": NAME, "heartbeatMs": 5000 });
    f.open_as(caller(who), params).await
}

/// The response body the transport would hold for `opened`, unpolled.
fn body_of(opened: Opened) -> BodyDataStream {
    crate::gateway::streaming::events_stream_response(opened)
        .into_body()
        .into_data_stream()
}

fn exhausted(cap: usize) -> RpcError {
    RpcError::exhausted("streams", Some(cap))
}

// The task ends (a stop queues its close) while the body still holds an
// unread item: the per-principal place stays taken until the body is dropped.
#[tokio::test(start_paused = true)]
async fn slot_held_until_body_dropped() {
    let f = capped(1);
    let body = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    until("the stream task ended", || f.hub.stream_tasks() == 0).await;
    let refusal = open(&f, "alice").await.err().expect("refused");
    assert_eq!(refusal, exhausted(1), "the body still holds the place");
    assert_eq!(f.hub.stream_slots_free(), MAX_STREAMS - 1);
    drop(body);
    until("the place came back", || {
        f.hub.stream_slots_free() == MAX_STREAMS
    })
    .await;
    assert!(open(&f, "alice").await.is_ok(), "the place is free again");
}

// The same through the total cap, taken by another principal.
#[tokio::test(start_paused = true)]
async fn total_cap_held_while_body_alive() {
    let f = capped(5);
    f.hub.limit_streams_for_test(1);
    let body = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    until("the stream task ended", || f.hub.stream_tasks() == 0).await;
    let refusal = open(&f, "bob").await.err().expect("refused");
    assert_eq!(refusal, exhausted(1), "the body still holds the permit");
    assert_eq!(f.hub.stream_slots_free(), 0);
    drop(body);
    until("the permit came back", || f.hub.stream_slots_free() == 1).await;
    assert!(open(&f, "bob").await.is_ok(), "the permit is free again");
}
/// What gives a body's place back.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    /// The body is dropped before it was ever polled.
    DroppedUnpolled,
    /// The body is read to its clean end and kept alive.
    ReadToEnd,
    /// The task gave up on a reader that took nothing; the body ends in an
    /// error and is kept alive.
    EndsInError,
    /// The same give-up, with the body never polled and kept alive.
    DeadlineReclaim,
}

/// Run the stream to the write deadline: two heartbeat intervals fill the
/// one-item channel, and the third wait for room is cut at three intervals
/// after the last write.
async fn to_the_write_deadline(f: &Fixture) {
    for step in [5, 5, 10] {
        tokio::time::advance(Duration::from_secs(step)).await;
    }
    until("the task gave up", || f.hub.stream_tasks() == 0).await;
}

// Each trigger returns the place once: the free count is exactly one, a
// replacement takes it, the old body going away later gives nothing back, and
// a third opener is refused.
#[tokio::test(start_paused = true)]
async fn each_trigger_gives_the_place_back_exactly_once() {
    for trigger in [
        Trigger::DroppedUnpolled,
        Trigger::ReadToEnd,
        Trigger::EndsInError,
        Trigger::DeadlineReclaim,
    ] {
        let f = capped(1);
        f.hub.limit_streams_for_test(1);
        let mut body = body_of(open(&f, "alice").await.expect("opened"));
        let mut old = None;
        match trigger {
            Trigger::DroppedUnpolled => drop(body),
            Trigger::ReadToEnd => {
                f.stop.send_replace(true);
                let ends = async { while body.next().await.is_some() {} };
                crate::test_pause::within("the body ends", ends).await;
                old = Some(body);
            }
            Trigger::EndsInError => {
                to_the_write_deadline(&f).await;
                let ends = async { while body.next().await.is_some_and(|r| r.is_ok()) {} };
                crate::test_pause::within("the body errors", ends).await;
                old = Some(body);
            }
            Trigger::DeadlineReclaim => {
                to_the_write_deadline(&f).await;
                old = Some(body);
            }
        }
        until("the place came back", || f.hub.stream_slots_free() >= 1).await;
        assert_eq!(f.hub.stream_slots_free(), 1, "{trigger:?}: back once");
        let second = body_of(open(&f, "alice").await.expect("replacement"));
        drop(old);
        assert_eq!(
            f.hub.stream_slots_free(),
            0,
            "{trigger:?}: old body gave back twice"
        );
        let third = open(&f, "bob").await.err().expect("refused");
        assert_eq!(third, exhausted(1), "{trigger:?}: the replacement holds it");
        drop(second);
    }
}

// A body polled to its end gives the place back at its end, with the body
// still alive; dropping it afterwards changes nothing.
#[tokio::test(start_paused = true)]
async fn slot_returns_when_the_body_ends_not_when_it_is_dropped() {
    let f = capped(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    let ends = async { while body.next().await.is_some() {} };
    crate::test_pause::within("the body ends", ends).await;
    assert_eq!(f.hub.stream_slots_free(), MAX_STREAMS, "free at the end");
    assert_eq!(f.hub.stream_tasks(), 0);
    drop(body);
    assert_eq!(f.hub.stream_slots_free(), MAX_STREAMS, "nothing changes");
    assert!(open(&f, "alice").await.is_ok());
}
// A body nobody polls keeps its place until the write deadline, then gives it
// back with the body still alive. Opened at 0 s: the first heartbeat is
// queued at 5 s and the second waits for room from 10 s, cut at 20 s.
#[tokio::test(start_paused = true)]
async fn unpolled_body_is_reclaimed_at_the_write_deadline() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let _body = body_of(open(&f, "alice").await.expect("opened"));
    for step in [5, 5, 9] {
        tokio::time::advance(Duration::from_secs(step)).await;
    }
    assert_eq!(f.hub.stream_slots_free(), 0, "held at 19 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(f.hub.stream_slots_free(), 1, "reclaimed at 20 s");
    assert!(open(&f, "bob").await.is_ok(), "a replacement is admitted");
}

// The stall is counted from the last frame the body handed over, not from the
// last one the task queued: handed over at 5 s, a later one queued at 10 s,
// the third wait for room is cut at 5 s + 15 s.
#[tokio::test(start_paused = true)]
async fn stall_is_measured_from_the_last_handover() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    tokio::time::advance(Duration::from_secs(5)).await;
    for what in ["the opening frame", "the first heartbeat"] {
        let read = crate::test_pause::within(what, body.next()).await;
        assert!(read.is_some_and(|r| r.is_ok()), "{what} is handed over");
    }
    for step in [5, 5, 4] {
        tokio::time::advance(Duration::from_secs(step)).await;
    }
    assert_eq!(f.hub.stream_slots_free(), 0, "held at 19 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(f.hub.stream_slots_free(), 1, "reclaimed at 20 s");
}
