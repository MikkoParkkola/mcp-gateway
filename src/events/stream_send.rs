// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How an `events/stream` task writes: room first, then the judge, then the
//! last access check, then the send; and its one close.

use serde_json::Value;
use tokio::sync::mpsc::OwnedPermit;
use tokio::time::Instant;

use super::services::AccessVerdict;
use super::stream::Item;
use super::stream_limits::{Exit, Limits, Reason, race, race_close};
use super::stream_task::StreamReader;
use super::types::RpcError;
use crate::security::tenant_reads::ReadAttribution;

/// What a frame carries into its commit: an occurrence is queued only from
/// the ring it was read from, named by the withdrawal count read before its
/// page; a place (heartbeat, gap confirmation) carries no occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Commit {
    Event(u64),
    Place,
}

/// What became of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sent {
    Written,
    /// The judge withheld it.
    Withheld,
    /// The clock could not date its last check: nothing was written, and
    /// nothing may follow from that.
    Undated,
}

/// What an event frame's commit does under the rings lock: ask the deadline
/// again (taking the lock is a wait), and queue the frame only if none has
/// passed.
fn queue_event(limits: &Limits, permit: OwnedPermit<Item>, text: String) -> Result<(), Reason> {
    if let Some(reason) = Option::<Reason>::None.filter(|_| limits.interval.is_zero()) {
        Err(reason)
    } else {
        permit.send(Item::Frame(text));
        Ok(())
    }
}

impl StreamReader {
    /// Room for one item, waited for no longer than the write deadline.
    pub(super) async fn reserve(&mut self) -> Result<OwnedPermit<Item>, Exit> {
        #[cfg(test)]
        let pending = super::stream::Pending::start(&self.hub);
        let room = self.tx.clone().reserve_owned();
        let got = race(&self.limits, &self.tx, &mut self.stop, true, room).await;
        #[cfg(test)]
        drop(pending);
        match got {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(Exit::Gone),
            Err(exit) => {
                #[cfg(test)]
                if exit == Exit::Abort {
                    self.hub.note_abort(Instant::now() - self.limits.last_send);
                }
                Err(exit)
            }
        }
    }

    /// Write `frame` into the room `permit` holds: judged and recorded,
    /// then access and expiry checked once more, then sent. Nothing waits
    /// between that last check and the send.
    pub(super) async fn send(
        &mut self,
        permit: OwnedPermit<Item>,
        frame: Value,
        hidden: Option<ReadAttribution>,
        commit: Commit,
    ) -> Result<Sent, Exit> {
        let judging = self.gate.judge(frame, hidden);
        let judged = race(&self.limits, &self.tx, &mut self.stop, true, judging).await?;
        let Some(judged) = judged else {
            return Ok(Sent::Withheld);
        };
        #[cfg(test)]
        self.hub.streams.after_record.pause().await;
        // The credential's own end is judged after the live admission wait.
        // Between this check and the send only an event frame waits (for the
        // rings lock, below); it asks the deadline again under that lock,
        // immediately before the queueing.
        match self.admitted().await {
            AccessVerdict::Admits => {}
            AccessVerdict::Undated => return Ok(Sent::Undated),
            AccessVerdict::Refuses => return Err(Exit::Close(Reason::Revoked)),
        }
        if let Some(reason) = self.limits.due(Instant::now()) {
            return Err(Exit::Close(reason));
        }
        let Some(text) = (judged.0)() else {
            return Ok(Sent::Withheld);
        };
        match commit {
            Commit::Place => {
                permit.send(Item::Frame(text));
            }
            // The ring is compared and the frame queued in one step under the
            // lock a withdrawal takes. Taking it is a wait, so the deadline is
            // asked again inside it: nothing passes it between that check and
            // the queueing.
            Commit::Event(ring) => {
                #[cfg(test)]
                self.hub.streams.before_commit.pause().await;
                let limits = self.limits;
                if let Some(reason) = limits.due(Instant::now()) {
                    return Err(Exit::Close(reason));
                }
                let queued = self
                    .hub
                    .tap_commit_if_current(&self.name, ring, || queue_event(&limits, permit, text));
                match queued {
                    None => return Err(Exit::Close(Reason::Removed)),
                    Some(Err(reason)) => return Err(Exit::Close(reason)),
                    Some(Ok(())) => {}
                }
            }
        }
        self.limits.last_send = Instant::now();
        Ok(Sent::Written)
    }

    /// The error a `terminated` notice carries for `reason`; `None` for a
    /// close that is not a termination.
    fn termination(reason: Reason) -> Option<RpcError> {
        match reason {
            Reason::Revoked | Reason::Expired => Some(RpcError::forbidden()),
            Reason::Removed => Some(RpcError::not_found()),
            Reason::Schema(feature) => Some(RpcError::schema_changed(feature)),
            Reason::Blocked | Reason::Graceful => None,
        }
    }

    /// The close is queued and not yet taken. The task has no work left, so it
    /// stops being counted; it waits for the body to go away, and a body that
    /// takes nothing through three heartbeat intervals loses the stream's place.
    async fn wait_for_body(&mut self) {
        drop(self.count.take());
        tokio::select! {
            () = self.tx.closed() => {}
            () = tokio::time::sleep(self.limits.interval * 3) => self.reclaim_place(),
        }
    }

    /// The one close. Entered once: its own waits end only when the reader
    /// goes away or the write deadline passes. The terminated notice and the
    /// result are judged separately, and whichever pass go out as one item:
    /// a reader never sees one of them delivered without the other that
    /// passed.
    pub(super) async fn close(mut self, reason: Reason) {
        let mut judged = Vec::new();
        let terminated = Self::termination(reason).map(|error| self.frames.terminated(&error));
        for frame in terminated.into_iter().chain([self.frames.result()]) {
            let judging = self.gate.judge(frame, None);
            match race_close(&self.limits, &self.tx, judging).await {
                Some(Some(frame)) => judged.push(frame),
                // Withheld: the other frame still goes.
                Some(None) => {}
                None => return self.reclaim_place(),
            }
        }
        let room = self.tx.clone().reserve_owned();
        match race_close(&self.limits, &self.tx, room).await {
            Some(Ok(permit)) => {
                // Committed only now that they are certain to be handed over.
                let frames = judged.into_iter().filter_map(|frame| (frame.0)());
                permit.send(Item::Terminal(frames.collect()));
                self.wait_for_body().await;
            }
            Some(Err(_)) => {}
            None => {
                self.reclaim_place();
                #[cfg(test)]
                if !self.tx.is_closed() {
                    self.hub.note_abort(Instant::now() - self.limits.last_send);
                }
            }
        }
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stream_send_tests.rs"]
mod tests;
