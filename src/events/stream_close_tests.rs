// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How an `events/stream` ends: one close, entered once, whose frames go out
//! as one item; a reader that cannot take it is dropped at the write deadline.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Value, json};

use super::StreamItem;
use super::stream_test_support::{
    ACTIVE, EVENT, Fixture, HEARTBEAT, NAME, RESULT, Reader, TERMINATED, caller, code, fixture,
    method, methods,
};

/// The write deadline at the five-second floor: three intervals.
const WRITE_DEADLINE: Duration = Duration::from_secs(15);

/// Alice with a credential that ends `secs` from now.
async fn open_expiring(f: &Fixture, secs: i64) -> Reader {
    let mut who = caller("alice");
    who.credential.expires_at = Some(super::stream_test_support::in_seconds(secs));
    let params = json!({ "name": NAME, "heartbeatMs": 5000 });
    Reader::of(f.open_as(who, params).await.expect("opened"))
}

fn is_result(frame: &Value) {
    assert_eq!(method(frame), RESULT);
    assert_eq!(frame["id"], 7, "the request's own id");
    assert_eq!(frame["result"]["resultType"], "complete");
    assert_eq!(
        frame["result"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        7
    );
}

// 2.1: the close is one item: terminated and the result arrive together.
#[tokio::test(start_paused = true)]
async fn terminal_item_is_atomic() {
    let f = fixture();
    let mut reader = f.open().await;
    assert_eq!(method(&reader.first), ACTIVE, "control: the stream opened");
    let _revoked = super::stream_test_support::revoke();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
    assert!(reader.item().await.is_none(), "nothing after the close");
}

// 2.2: whatever ended it, terminated is followed by the result frame.
#[tokio::test(start_paused = true)]
async fn terminated_is_followed_by_the_result_frame() {
    for cause in ["revoked", "removed", "schema"] {
        let f = fixture();
        let mut reader = f.open().await;
        let _revoked = (cause == "revoked").then(super::stream_test_support::revoke);
        match cause {
            "removed" => f.probe.offered.store(false, Ordering::SeqCst),
            "schema" => *f.probe.input_schema.lock() = json!({"type": "object", "x": 1}),
            _ => {}
        }
        let close = reader.terminal().await;
        assert_eq!(methods(&close), [TERMINATED, RESULT], "{cause}");
        let want = match cause {
            "revoked" => -32024,
            "removed" => -32023,
            _ => -32026,
        };
        assert_eq!(code(&close[0]), want, "{cause}");
        is_result(&close[1]);
    }
}

// 2.3: a credential that ends while its reader reads gets Forbidden, then
// the result.
#[tokio::test(start_paused = true)]
async fn expiry_with_a_reading_client_writes_forbidden_then_result() {
    let f = fixture();
    let mut reader = open_expiring(&f, 12).await;
    let (before, close) = reader.until_terminal().await;
    assert_eq!(methods(&before), [HEARTBEAT, HEARTBEAT], "5 s and 10 s");
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
}

// 2.4: the hourly recycle of a live credential is graceful: the result alone.
#[tokio::test(start_paused = true)]
async fn max_age_with_a_live_credential_writes_result_only() {
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let mut reader = f.open().await;
    let (before, close) = reader.until_terminal().await;
    assert!(before.iter().all(|frame| method(frame) == HEARTBEAT));
    assert_eq!(methods(&close), [RESULT]);
    is_result(&close[0]);
    assert_eq!(opened.elapsed(), Duration::from_secs(3600));
}

// 2.5: a stop closes as the recycle does.
#[tokio::test(start_paused = true)]
async fn stop_uses_the_close_function() {
    let f = fixture();
    let mut reader = f.open().await;
    f.stop.send_replace(true);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [RESULT]);
    is_result(&close[0]);
}

/// Wait on the paused clock until the full check has asked for the live view
/// more than `before` times. With the gate's `hang` set, that check is then
/// pending, so whatever the row does next lands while it waits; a row that
/// only slept could pass with no check running at all.
async fn until_a_view_check_is_pending(f: &Fixture, before: usize) {
    for _ in 0..15 {
        if f.gate.visits.load(Ordering::SeqCst) > before {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        f.gate.visits.load(Ordering::SeqCst) > before,
        "no full check asked for the live view within 15 s"
    );
}

/// Open a stream, stop it at its first idle wait (its opening drain, which
/// runs a full check of its own, is done by then), read the view checks so
/// far, make the next one hang, and let it go idle. A later count can only
/// come from a heartbeat's check, which then never answers.
async fn open_with_the_next_check_hanging(f: &Fixture) -> (Reader, usize) {
    let (reached, release) = f.hub.streams.before_idle.arm();
    let reader = f.open().await;
    crate::test_pause::within("the opening drain", reached.notified()).await;
    let before = f.gate.visits.load(Ordering::SeqCst);
    f.gate.hang.store(true, Ordering::SeqCst);
    release.notify_one();
    (reader, before)
}

// A check that never answers (a backend that hangs) does not hold up a
// gateway stop: the stop ends the stream while the check is pending.
#[tokio::test(start_paused = true)]
async fn a_hanging_recheck_does_not_hold_up_a_stop() {
    let f = fixture();
    let (mut reader, before) = open_with_the_next_check_hanging(&f).await;
    // The next heartbeat tick starts a check that never answers.
    until_a_view_check_is_pending(&f, before).await;
    f.stop.send_replace(true);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [RESULT]);
}

// Nor does it hold the slot of a client that went away.
#[tokio::test(start_paused = true)]
async fn a_hanging_recheck_does_not_hold_a_slot_after_an_abort() {
    let f = fixture();
    let (reader, before) = open_with_the_next_check_hanging(&f).await;
    until_a_view_check_is_pending(&f, before).await;
    drop(reader);
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(f.hub.stream_tasks(), 0, "the abort ended the task");
    assert_eq!(f.hub.stream_slots_free(), super::stream::MAX_STREAMS);
}

/// The wall-clock reading the expiry rows pin (2027-01-15), so a credential
/// end set from it and the stream's own reading at open agree to the second.
const PINNED_WALL: u64 = 1_800_000_000;

// 2.6: a credential that ends at the recycle instant is Forbidden, not
// a graceful end: when both fall due together while the stream waits,
// expiry is judged first (the order of the stream's wait, `race`). The wall
// clock is pinned so the two deadlines fall on the same paused instant; on
// the moving wall clock the expiry came a few microseconds early and the row
// could not tell the rule from the timing.
#[tokio::test(start_paused = true)]
async fn expiry_beats_max_age() {
    let _pinned = crate::clock::test_clock::at_secs(PINNED_WALL);
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let mut reader = open_expiring(&f, 3600).await;
    let (_, close) = reader.until_terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
    assert_eq!(
        opened.elapsed(),
        Duration::from_secs(3600),
        "at the shared instant"
    );
}

// 2.6, the same rule where a stream is opened with both deadlines already
// due (`Limits::due`): at one instant the credential's end wins; the recycle
// alone is graceful.
#[test]
fn due_judges_expiry_before_the_recycle_at_one_instant() {
    use super::stream_limits::{Limits, Reason};
    let now = tokio::time::Instant::now();
    let at = now + Duration::from_secs(1);
    let both = Limits {
        interval: Duration::from_secs(5),
        expires: Some(at),
        recycle: at,
        last_send: now,
    };
    assert!(both.due(now).is_none(), "nothing is due before the instant");
    assert!(
        matches!(both.due(at), Some(Reason::Expired)),
        "expiry first"
    );
    let recycle_only = Limits {
        expires: None,
        ..both
    };
    assert!(matches!(recycle_only.due(at), Some(Reason::Graceful)));
}

// Control for 2.6: on the same pinned clock, a credential that ends one
// second after the recycle gets the graceful end at the recycle, so the row
// above tells the two deadlines apart.
#[tokio::test(start_paused = true)]
async fn a_credential_ending_after_the_recycle_ends_gracefully() {
    let _pinned = crate::clock::test_clock::at_secs(PINNED_WALL);
    let f = fixture();
    let opened = tokio::time::Instant::now();
    let mut reader = open_expiring(&f, 3601).await;
    let (_, close) = reader.until_terminal().await;
    assert_eq!(methods(&close), [RESULT]);
    is_result(&close[0]);
    assert_eq!(
        opened.elapsed(),
        Duration::from_secs(3600),
        "at the recycle"
    );
}

// 2.7: a reader that takes nothing through the whole write deadline is
// dropped with nothing written.
#[tokio::test(start_paused = true)]
async fn deadline_with_a_full_channel_writes_nothing() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    f.put("e2").await;
    // The reader takes nothing: e1 fills the channel, e2 waits for room.
    tokio::time::sleep(WRITE_DEADLINE + Duration::from_secs(1)).await;
    assert_eq!(f.hub.stream_tasks(), 0, "the task gave up");
    assert_eq!(method(&reader.frame().await), EVENT, "what was queued");
    assert!(reader.item().await.is_none(), "an abort: no close item");
    let waited = f.hub.stream_aborts_pending();
    assert!(waited.iter().all(|w| *w >= WRITE_DEADLINE), "{waited:?}");
    assert_eq!(waited.len(), 1);
}

// 2.8: the close waits for room; a reader that takes one item inside the
// deadline still gets it.
#[tokio::test(start_paused = true)]
async fn close_reserve_waits_for_capacity() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    tokio::task::yield_now().await;
    f.stop.send_replace(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(f.hub.stream_tasks(), 1, "control: still waiting for room");
    assert_eq!(method(&reader.frame().await), EVENT);
    assert!(matches!(reader.item().await, Some(StreamItem::Terminal(_))));
}

// 2.9: a stop that fires while the close waits for room does not start a
// second close: one item, carrying the first reason.
#[tokio::test(start_paused = true)]
async fn stop_during_close_does_not_reenter() {
    let f = fixture();
    let mut reader = open_expiring(&f, 5).await;
    f.put("e1").await;
    f.put("e2").await;
    // At 5 s the credential ends while e2 still waits for room.
    tokio::time::sleep(Duration::from_secs(6)).await;
    f.stop.send_replace(true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(method(&reader.frame().await), EVENT);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32024);
    assert!(reader.item().await.is_none(), "exactly one close item");
}

// 2.10: a frame refused at its last check gives its slot back before the
// close takes one, so a one-slot channel still carries the close.
#[tokio::test(start_paused = true)]
async fn close_after_a_denied_frame_holds_one_slot_only() {
    let f = fixture();
    let mut reader = f.open().await;
    let (reached, release) = f.hub.streams.after_record.arm();
    f.put("e1").await;
    crate::test_pause::within("the frame is recorded", reached.notified()).await;
    let _revoked = super::stream_test_support::revoke();
    release.notify_one();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "and no event frame");
}

// 2.11: a withheld terminated notice does not take the result with it.
#[tokio::test(start_paused = true)]
async fn blocked_terminated_still_gets_the_result_frame() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.block(TERMINATED);
    let _revoked = super::stream_test_support::revoke();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [RESULT]);
}

// 2.12: a heartbeat the judge withholds closes the stream: a reader must
// not sit on a stream that can no longer prove it is alive.
#[tokio::test(start_paused = true)]
async fn blocked_heartbeat_closes() {
    let f = fixture();
    let mut reader = f.open().await;
    f.gate.block(HEARTBEAT);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [RESULT]);
    // Control: without the block the same tick is a heartbeat.
    let g = fixture();
    let mut control = g.open().await;
    assert_eq!(method(&control.frame().await), HEARTBEAT);
}

// 1.5: with no event traffic at all, a reader that takes nothing is cut by
// the heartbeat's own reservation.
#[tokio::test(start_paused = true)]
async fn idle_heartbeat_with_a_full_channel_hits_the_deadline() {
    let f = fixture();
    let _reader = f.open().await;
    // 5 s: the first heartbeat fills the channel. 10 s: the second waits.
    // 20 s: three intervals after the last frame that went out.
    tokio::time::sleep(Duration::from_secs(19)).await;
    assert_eq!(f.hub.stream_tasks(), 1, "control: not before the deadline");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(f.hub.stream_tasks(), 0);
    assert_eq!(f.hub.stream_aborts_pending().len(), 1);
}

// 1.7: a reader that goes away ends an idle task at once, not at a tick.
#[tokio::test(start_paused = true)]
async fn abort_while_idle_ends_the_task() {
    let f = fixture();
    let free = f.hub.stream_slots_free();
    let reader = f.open().await;
    assert_eq!(f.hub.stream_tasks(), 1, "control: the stream runs");
    let before = tokio::time::Instant::now();
    drop(reader);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(f.hub.stream_tasks(), 0);
    assert_eq!(f.hub.stream_slots_free(), free);
    assert_eq!(f.hub.tap_readers(NAME), 0);
    assert_eq!(before.elapsed(), Duration::ZERO, "no tick was needed");
}
