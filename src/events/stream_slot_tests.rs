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
    let second = open(&f, "alice").await;
    assert!(
        second.is_err(),
        "a second open was admitted while the body still holds the place"
    );
    assert_eq!(second.err(), Some(exhausted(1)));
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
    let second = open(&f, "bob").await;
    assert!(
        second.is_err(),
        "a second open was admitted while the body still holds the permit"
    );
    assert_eq!(second.err(), Some(exhausted(1)));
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
        settle().await;
    }
    until("the task gave up", || f.hub.stream_tasks() == 0).await;
}

// Each trigger returns the place once. With two total permits and one place
// per principal: both permits are free after the trigger, the replacement
// takes one, the old body going away later gives nothing back (alice stays
// refused, bob is admitted).
#[tokio::test(start_paused = true)]
async fn each_trigger_gives_the_place_back_exactly_once() {
    for trigger in [
        Trigger::DroppedUnpolled,
        Trigger::ReadToEnd,
        Trigger::EndsInError,
        Trigger::DeadlineReclaim,
    ] {
        let f = capped(1);
        f.hub.limit_streams_for_test(2);
        let mut body = body_of(open(&f, "alice").await.expect("opened"));
        let mut old = None;
        match trigger {
            Trigger::DroppedUnpolled => drop(body),
            Trigger::ReadToEnd => {
                f.stop.send_replace(true);
                let ends = async {
                    while let Some(read) = body.next().await {
                        assert!(read.is_ok(), "{trigger:?}: a clean end carries no error");
                    }
                };
                crate::test_pause::within("the body ends", ends).await;
                old = Some(body);
            }
            Trigger::EndsInError => {
                to_the_write_deadline(&f).await;
                let ends = async {
                    loop {
                        match body.next().await {
                            Some(Ok(_)) => {}
                            other => break other,
                        }
                    }
                };
                let last = crate::test_pause::within("the body errors", ends).await;
                assert!(
                    matches!(last, Some(Err(_))),
                    "{trigger:?}: ends in an error"
                );
                old = Some(body);
            }
            Trigger::DeadlineReclaim => {
                to_the_write_deadline(&f).await;
                old = Some(body);
            }
        }
        until("the place came back", || f.hub.stream_slots_free() >= 2).await;
        assert_eq!(f.hub.stream_slots_free(), 2, "{trigger:?}: back once");
        let second = body_of(open(&f, "alice").await.expect("replacement"));
        drop(old);
        assert_eq!(
            f.hub.stream_slots_free(),
            1,
            "{trigger:?}: old body gave back twice"
        );
        let again = open(&f, "alice").await;
        assert!(
            again.is_err(),
            "{trigger:?}: the replacement holds alice's place"
        );
        assert_eq!(again.err(), Some(exhausted(1)));
        assert!(
            open(&f, "bob").await.is_ok(),
            "{trigger:?}: the spare permit is bob's"
        );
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

/// Let the stream task run whatever the last clock step woke: a fixed number
/// of scheduler turns, so no step is asserted on before the task has acted.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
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
        settle().await;
    }
    assert_eq!(f.hub.stream_slots_free(), 0, "held at 19 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    until("the slot was reclaimed at the write deadline", || {
        f.hub.stream_slots_free() == 1
    })
    .await;
    assert_eq!(f.hub.stream_slots_free(), 1, "reclaimed at 20 s");
    assert!(open(&f, "bob").await.is_ok(), "a replacement is admitted");
}

// A close that is queued and never taken: the task stops being counted, the
// body keeps the place for three heartbeat intervals (15 s) from the close,
// then the task reclaims it once, and the body's later drop gives nothing back.
// Red if the reclaim timer is not armed on the close path.
#[tokio::test(start_paused = true)]
async fn queued_close_unpolled_body_is_reclaimed_after_three_intervals() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let old = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    until("the close was queued and the task uncounted", || {
        f.hub.stream_tasks() == 0
    })
    .await;
    assert_eq!(f.hub.stream_slots_free(), 0, "held while the close waits");
    tokio::time::advance(Duration::from_secs(14)).await;
    settle().await;
    assert_eq!(f.hub.stream_slots_free(), 0, "held at 14 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    until("the slot was reclaimed after three intervals", || {
        f.hub.stream_slots_free() == 1
    })
    .await;
    let next = body_of(open(&f, "bob").await.expect("a replacement is admitted"));
    drop(old);
    assert_eq!(
        f.hub.stream_slots_free(),
        0,
        "dropping the old body gave back a second time"
    );
    drop(next);
}

// Once the task has reclaimed the stream's place, the stream is logically
// ended: the body, still alive, yields nothing further (no opening frame, no
// heartbeat, no `terminated`, no `result`). It ends in an error, as a forced
// abort does, so the transport resets it. Two reclaim paths, a row each:
// the write deadline met while a heartbeat waits for room, and a queued close
// nobody takes. Red while the body hands over what it still holds.
async fn assert_reclaimed_body_ends(body: &mut BodyDataStream, what: &str) {
    let next = crate::test_pause::within("the reclaimed body answers", body.next()).await;
    assert!(
        matches!(next, None | Some(Err(_))),
        "{what}: a reclaimed body handed over {next:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn body_reclaimed_at_the_write_deadline_yields_nothing() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    to_the_write_deadline(&f).await;
    until("the place was reclaimed", || f.hub.stream_slots_free() == 1).await;
    assert_reclaimed_body_ends(&mut body, "write deadline").await;
}

#[tokio::test(start_paused = true)]
async fn body_reclaimed_after_a_queued_close_yields_nothing() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    until("the close was queued and the task uncounted", || {
        f.hub.stream_tasks() == 0
    })
    .await;
    tokio::time::advance(Duration::from_secs(15)).await;
    until("the place was reclaimed", || f.hub.stream_slots_free() == 1).await;
    assert_reclaimed_body_ends(&mut body, "queued close").await;
}

// Guard: a body whose place was not reclaimed still hands over its close.
#[tokio::test(start_paused = true)]
async fn unreclaimed_body_still_yields_its_close() {
    let f = capped(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    f.stop.send_replace(true);
    let mut text = String::new();
    let read = async {
        while let Some(chunk) = body.next().await {
            let chunk = chunk.expect("an unreclaimed body ends cleanly");
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
    };
    crate::test_pause::within("the body ends", read).await;
    assert!(
        text.contains("resultType"),
        "the close was not handed over: {text}"
    );
}
