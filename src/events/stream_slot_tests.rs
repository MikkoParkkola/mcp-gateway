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

// A release gives the count and the permit back under the lock openers take,
// so none sees one without the other. The release stops just before the
// permit goes back (the pause point is on the release's own thread, whenever
// that thread gets to run): it holds the lock then, and the slot is still
// taken; once it goes on, the slot is free and the lock is let go.
#[tokio::test(start_paused = true)]
async fn a_release_frees_the_slot_under_the_openers_lock() {
    let f = capped(2);
    let mut opened = open(&f, "alice").await.expect("opened");
    let place = opened.take_place().expect("the body's place");
    let taken = f.hub.stream_slots_free();
    let (reached, go_on) = f.hub.streams.in_release.arm();
    let releasing = std::thread::spawn(move || place.release());
    // Waited for with the test thread blocked, not awaited: an await would
    // let the paused clock run on to the stream task's write deadline, whose
    // own give-up is a release too, on this thread, and it would take the
    // pause point (or free the slot) before the row's release does.
    crate::test_pause::reached_blocking("the release's pause point", &reached);
    assert!(f.hub.stream_openers_locked(), "the release holds the lock");
    assert_eq!(f.hub.stream_slots_free(), taken, "the permit is still out");
    go_on.notify_one();
    releasing.join().expect("the release finished");
    assert_eq!(f.hub.stream_slots_free(), taken + 1, "the slot is free");
    assert!(!f.hub.stream_openers_locked(), "and the lock is let go");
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
// ended: the body, still alive, yields nothing further and ends in an error,
// as a forced abort does, so the transport resets it. One row per check in the
// body, each red if its own check is removed: before the opening frame, after
// a queued item is taken (the write-deadline reclaim), and before each frame
// of a close (a queued close nobody takes).

/// The reclaimed body's next poll is the abort error, then it ends.
async fn assert_reclaimed_body_aborts(body: &mut BodyDataStream, what: &str) {
    let first = crate::test_pause::within("the reclaimed body answers", body.next()).await;
    assert!(
        matches!(first, Some(Err(_))),
        "{what}: a reclaimed body must end in the abort error, got {first:?}"
    );
    let after = crate::test_pause::within("the aborted body ends", body.next()).await;
    assert!(
        after.is_none(),
        "{what}: the body must end after its abort error, got {after:?}"
    );
}

/// The next poll hands over a frame.
async fn assert_hands_over(body: &mut BodyDataStream, what: &str) {
    let next = crate::test_pause::within(what, body.next()).await;
    assert!(
        matches!(next, Some(Ok(_))),
        "{what}: expected a frame, got {next:?}"
    );
}

// Red if the check before the opening frame is removed: nothing was polled
// before the reclaim, so the opening frame is what the body still holds.
#[tokio::test(start_paused = true)]
async fn body_reclaimed_before_its_first_poll_yields_nothing() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    to_the_write_deadline(&f).await;
    until("the place was reclaimed", || f.hub.stream_slots_free() == 1).await;
    assert_reclaimed_body_aborts(&mut body, "before the first poll").await;
}

// Red if the check after the channel read is removed: the opening frame was
// handed over, a heartbeat waits in the channel when the deadline reclaims.
#[tokio::test(start_paused = true)]
async fn body_reclaimed_at_the_write_deadline_yields_nothing() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    assert_hands_over(&mut body, "the opening frame").await;
    to_the_write_deadline(&f).await;
    until("the place was reclaimed", || f.hub.stream_slots_free() == 1).await;
    assert_reclaimed_body_aborts(&mut body, "write deadline").await;
}

// Red if the check before each frame of a close is removed: the type leaves
// the catalogue, so the close queues `terminated` and `result` together. The
// body hands over the opening frame and `terminated`, then the close sits
// unread for three intervals and the task reclaims; `result` must not follow.
#[tokio::test(start_paused = true)]
async fn body_reclaimed_between_close_frames_yields_nothing() {
    let f = capped(1);
    f.hub.limit_streams_for_test(1);
    let mut body = body_of(open(&f, "alice").await.expect("opened"));
    f.probe
        .offered
        .store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
    until("the close was queued and the task uncounted", || {
        f.hub.stream_tasks() == 0
    })
    .await;
    assert_hands_over(&mut body, "the opening frame").await;
    assert_hands_over(&mut body, "the first frame of the close").await;
    tokio::time::advance(Duration::from_secs(15)).await;
    until("the place was reclaimed", || f.hub.stream_slots_free() == 1).await;
    assert_reclaimed_body_aborts(&mut body, "between close frames").await;
}

// The body's own release never sets the latch, and a reclaim that comes after
// the body gave the place back changes nothing: the place goes back once.
#[tokio::test(start_paused = true)]
async fn body_release_leaves_the_latch_and_a_late_reclaim_gives_nothing_back() {
    let f = capped(1);
    f.hub.limit_streams_for_test(2);
    let (body, task, _count) = f.hub.streams.admit(&f.hub, "alice", 1).expect("admitted");
    assert_eq!(f.hub.stream_slots_free(), 1);
    drop(body);
    assert!(!task.reclaimed(), "the body's release set the latch");
    assert_eq!(f.hub.stream_slots_free(), 2, "the body gave the place back");
    let (next, _next_task, _next_count) = f
        .hub
        .streams
        .admit(&f.hub, "alice", 1)
        .expect("alice's place is free again");
    task.reclaim();
    assert!(task.reclaimed());
    assert_eq!(
        f.hub.stream_slots_free(),
        1,
        "a late reclaim gave back a place that was already back"
    );
    assert!(
        f.hub.streams.admit(&f.hub, "alice", 1).is_err(),
        "the late reclaim freed alice's replacement"
    );
    drop(next);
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
