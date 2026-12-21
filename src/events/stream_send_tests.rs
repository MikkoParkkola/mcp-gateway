// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The step an event frame takes under the rings lock: the deadline is asked
//! again there, and a frame is queued only while none has passed.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Item, queue_event};
use crate::events::stream_limits::{Limits, Reason};

/// Limits whose credential ends `ends_in` from now (an hour's recycle).
fn limits_ending(ends_in: Option<Duration>) -> Limits {
    let now = Instant::now();
    Limits {
        interval: Duration::from_secs(5),
        expires: ends_in.map(|after| now + after),
        recycle: now + Duration::from_secs(3600),
        last_send: now,
    }
}

// The credential's end has passed when the commit runs: nothing is queued and
// the close reason is the expiry. A check that moved out of this step (to
// before the lock, say) leaves this step queueing the frame, and fails here.
#[tokio::test(start_paused = true)]
async fn an_event_is_not_queued_after_the_credentials_end() {
    let (tx, mut rx) = mpsc::channel::<Item>(1);
    let permit = tx.reserve_owned().await.expect("room");
    let limits = limits_ending(Some(Duration::from_secs(10)));
    tokio::time::advance(Duration::from_secs(11)).await;
    let queued = queue_event(&limits, permit, "frame".to_owned());
    assert_eq!(queued, Err(Reason::Expired));
    assert!(rx.try_recv().is_err(), "nothing was queued");
}

// Control: before the end, the frame is queued as it was given.
#[tokio::test(start_paused = true)]
async fn an_event_is_queued_before_the_credentials_end() {
    let (tx, mut rx) = mpsc::channel::<Item>(1);
    let permit = tx.reserve_owned().await.expect("room");
    let limits = limits_ending(Some(Duration::from_secs(10)));
    tokio::time::advance(Duration::from_secs(9)).await;
    assert_eq!(queue_event(&limits, permit, "frame".to_owned()), Ok(()));
    assert!(matches!(rx.try_recv(), Ok(Item::Frame(text)) if text == "frame"));
}
