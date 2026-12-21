// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! No frame is queued from a ring the type's withdrawal has since replaced:
//! the withdrawal count is read before a page is read, and compared where the
//! frame is committed.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Value, json};

use super::stream_test_support::{
    NAME, RESULT, Reader, TERMINATED, caller, code, fixture, in_seconds, methods,
};

fn tag(frame: &Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

// A withdrawal while the frame is being judged: the type is still offered
// (a re-offer with the same schemas), so no check sees anything wrong, yet
// the ring the frame came from is gone. It is not written.
#[tokio::test(start_paused = true)]
async fn withdrawal_during_the_judge_does_not_commit_the_frame() {
    let f = fixture();
    let mut reader = f.open().await;
    let (reached, release) = f.hub.streams.after_record.arm();
    f.put("e1").await;
    crate::test_pause::within("the frame is judged", reached.notified()).await;
    assert!(f.hub.withdraw(&[NAME.to_owned()]));
    release.notify_one();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "no frame first");
    assert_eq!(code(&close[0]), -32023);
}

// The same, and the type no longer offered.
#[tokio::test(start_paused = true)]
async fn withdrawal_and_removal_during_the_judge_commit_nothing() {
    let f = fixture();
    let mut reader = f.open().await;
    let (reached, release) = f.hub.streams.after_record.arm();
    f.put("e1").await;
    crate::test_pause::within("the frame is judged", reached.notified()).await;
    f.probe.offered.store(false, Ordering::SeqCst);
    assert!(f.hub.withdraw(&[NAME.to_owned()]));
    release.notify_one();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "no frame first");
    assert_eq!(code(&close[0]), -32023);
}

// An event frame waits for the rings lock between its last deadline check and
// the queueing (the pause stands for that wait). The credential ends in that
// wait: the check inside the commit, under the lock, closes the stream, and
// the frame is not queued. Without that check the frame would go out after
// the credential's end.
#[tokio::test(start_paused = true)]
async fn the_commit_asks_the_deadline_again_under_the_lock() {
    let f = fixture();
    let mut who = caller("alice");
    who.credential.expires_at = Some(in_seconds(12));
    let params = json!({ "name": NAME, "heartbeatMs": 5000 });
    let mut reader = Reader::of(f.open_as(who, params).await.expect("opened"));
    let (reached, release) = f.hub.streams.before_commit.arm();
    f.put("e1").await;
    crate::test_pause::within("the frame passed its last check", reached.notified()).await;
    tokio::time::advance(Duration::from_secs(13)).await;
    release.notify_one();
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "no frame first");
    assert_eq!(code(&close[0]), -32024);
}

// The commit step runs its closure once while the count is the one read, and
// not at all after a withdrawal; a count read after the withdrawal is current.
#[tokio::test(start_paused = true)]
async fn the_commit_runs_only_while_the_count_is_unchanged() {
    let f = fixture();
    let ring = f.hub.tap_generation(NAME);
    let mut ran = 0;
    let first = f.hub.tap_commit_if_current(NAME, ring, || {
        ran += 1;
        7
    });
    assert_eq!(first, Some(7));
    assert!(f.hub.withdraw(&[NAME.to_owned()]));
    let after = f.hub.tap_commit_if_current(NAME, ring, || {
        ran += 1;
        8
    });
    assert_eq!(after, None, "the old count is not current");
    assert_eq!(ran, 1, "the closure did not run");
    let now = f.hub.tap_generation(NAME);
    assert_eq!(f.hub.tap_commit_if_current(NAME, now, || 9), Some(9));
}

// The stream holds a page of e1, e2, e3 when the type is withdrawn and
// offered again with the same schemas. The full check that the next frame
// triggers PASSES and takes a fresh view of the signals, so only a count
// read before the page was read still tells the stream that e2 and e3 came
// from the old ring.
#[tokio::test(start_paused = true)]
async fn an_old_page_is_not_committed_after_a_same_schema_reoffer() {
    let f = fixture();
    let mut reader = f.open().await;
    for t in ["e1", "e2", "e3"] {
        f.put(t).await;
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(f.hub.withdraw(&[NAME.to_owned()]));
    let visits = f.gate.visits.load(Ordering::SeqCst);
    assert_eq!(tag(&reader.frame().await), "e1", "already queued");
    let close = reader.terminal().await;
    assert!(
        f.gate.visits.load(Ordering::SeqCst) > visits,
        "the full check ran and passed before the close"
    );
    assert_eq!(methods(&close), [TERMINATED, RESULT], "e2 never went");
    assert!(
        f.gate.judged.lock().iter().any(|frame| tag(frame) == "e2"),
        "e2 reached the judge: the stale page got to the commit"
    );
    assert_eq!(code(&close[0]), -32023);
}
