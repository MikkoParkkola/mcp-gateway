// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The life of one `events/stream` task: drain what is owed, wait, drain
//! again; a heartbeat whenever an interval passes with nothing written.

use tokio::sync::mpsc::OwnedPermit;
use tokio::time::Instant;

use super::stream::Item;
use super::stream_limits::{Exit, Reason, race};
use super::stream_send::{Commit, Sent};
use super::stream_task::{Check, StreamReader};
use super::tap::TapRead;

/// Occurrences one read asks for; the tap also bounds a page by bytes.
const PAGE: usize = 64;

/// What woke an idle stream.
enum Woke {
    Head,
    Beat,
}

impl StreamReader {
    /// Run until the reader goes away or the stream closes.
    pub(super) async fn run(mut self) {
        // A resume cursor can already be owed retained occurrences: drain
        // before the first wait.
        let mut drain = true;
        loop {
            let step = if drain {
                self.drain().await.map(|()| false)
            } else {
                self.idle().await
            };
            match step {
                Ok(next) => drain = next,
                Err(Exit::Gone) => return,
                Err(Exit::Abort) => return self.reclaim_place(),
                Err(Exit::Close(reason)) => return self.close(reason).await,
            }
        }
    }

    /// Wait for an insert or the next heartbeat; whether to drain next.
    async fn idle(&mut self) -> Result<bool, Exit> {
        #[cfg(test)]
        self.hub.streams.before_idle.pause().await;
        let due = self.beat_due();
        let wait = async {
            tokio::select! {
                biased;
                changed = self.head.changed() => changed.map(|()| Woke::Head),
                () = tokio::time::sleep_until(due) => Ok(Woke::Beat),
            }
        };
        match race(&self.limits, &self.tx, &mut self.stop, false, wait).await? {
            Ok(Woke::Head) => Ok(true),
            // A heartbeat that found occurrences owed drains next.
            Ok(Woke::Beat) => self.beat(None).await,
            // The type's ring was withdrawn: a reload removed the type.
            Err(_) => Err(Exit::Close(Reason::Removed)),
        }
    }

    /// One heartbeat, or the gap confirmation in its place. `held` is room
    /// already reserved. The full access check runs first, idle or mid-page.
    /// A heartbeat, idle or mid-page (`held` given), carries
    /// the place last told to the reader, sealed afresh, so its bytes never
    /// tell a quiet interval from activity hidden from this reader. An idle
    /// one also reads, but only to learn whether occurrences are owed and
    /// whether the reader's place was lost.
    /// Answers whether occurrences are owed, which an idle stream then drains.
    async fn beat(&mut self, held: Option<OwnedPermit<Item>>) -> Result<bool, Exit> {
        let mid_page = held.is_some();
        let mut owed = false;
        let permit = match held {
            Some(permit) => permit,
            None => self.reserve().await?,
        };
        // The full check an event page gets, for a heartbeat or a gap
        // confirmation whenever it falls due, idle or between two frames of a
        // page: access can end while a slow reader sits on a page. An
        // undated clock defers it, keeping the place told and any gap owed.
        // MUTANT A (proof only, never merged): an idle heartbeat skips the
        // full check; only a mid-page one runs it.
        if mid_page {
            match self.checked().await? {
                Check::Pass => {}
                Check::Skip => {
                    self.defer();
                    return Ok(false);
                }
                Check::Close(reason) => return Err(Exit::Close(reason)),
            }
        }
        if !mid_page {
            let read = self.read_raced(0).await?;
            let TapRead::Page(page) = read else {
                return Err(Exit::Close(Reason::Revoked));
            };
            // Before any frame is built from it: a place that failed to seal
            // would resume from the oldest retained occurrence.
            if !page.sealed() {
                return Err(Exit::Abort);
            }
            owed = page.more;
            if page.truncated {
                self.gap = true;
                self.position = page.start;
            } else {
                self.position = page.cursor;
            }
        }
        // Every ordinary heartbeat, idle or mid-page, carries the last place
        // the reader was told, sealed afresh: never the place this stream's
        // own reads reached, which passes occurrences hidden from the reader.
        // A gap confirmation carries the place the gap was found at.
        let place = if self.gap {
            self.position.clone()
        } else {
            self.told_again()?
        };
        let frame = if self.gap {
            self.frames.active(&place, true)
        } else {
            self.frames.heartbeat(&place)
        };
        match self.send(permit, frame, None, Commit::Place).await? {
            Sent::Written => {
                self.gap = false;
                self.told = place;
            }
            // A reader must not sit on a stream that cannot tell it that it
            // is alive, or that it missed something.
            Sent::Withheld => return Err(Exit::Close(Reason::Blocked)),
            Sent::Undated => self.defer(),
        }
        Ok(owed)
    }

    /// The place last told to the reader, sealed again. A place that no
    /// longer unseals, or a seal that fails, ends the stream like any other
    /// failed seal.
    fn told_again(&self) -> Result<String, Exit> {
        self.hub
            .tap_reseal(&self.caller, &self.name, &self.told)
            .ok_or(Exit::Abort)
    }

    /// [`Self::read`], ended early when the stream must close first (the
    /// reader left, the credential ended, a stop): a read that waits on a
    /// source holds up none of those.
    async fn read_raced(&self, max: usize) -> Result<TapRead, Exit> {
        let (limits, tx, mut stop) = (self.limits, self.tx.clone(), self.stop.clone());
        race(&limits, &tx, &mut stop, false, self.read(max)).await
    }

    async fn read(&self, max: usize) -> TapRead {
        self.hub
            .read_after(
                &self.caller,
                &self.name,
                &self.arguments,
                Some(&self.position),
                max,
            )
            .await
    }

    /// Read and write pages until none is left. Room is found before each
    /// read and each frame, so nothing is rendered or checked ahead of a
    /// reader that is not taking it.
    async fn drain(&mut self) -> Result<(), Exit> {
        loop {
            let mut held = Some(self.reserve().await?);
            if Instant::now() >= self.beat_due() {
                // Between pages a due tick is serviced first, in full: the
                // check, and a place sealed afresh.
                drop(held.take());
                self.beat(None).await?;
                held = Some(self.reserve().await?);
            }
            match self.checked().await? {
                Check::Pass => {}
                Check::Skip => {
                    self.defer();
                    return Ok(());
                }
                Check::Close(reason) => return Err(Exit::Close(reason)),
            }
            // Read before the page is: a withdrawal after this point shows
            // as a different count when a frame of the page is committed.
            let ring = self.hub.tap_generation(&self.name);
            let TapRead::Page(page) = self.read_raced(PAGE).await? else {
                return Err(Exit::Close(Reason::Revoked));
            };
            if !page.sealed() {
                return Err(Exit::Abort);
            }
            if page.truncated {
                self.gap = true;
                self.position = page.start;
            }
            for item in page.occurrences {
                let mut permit = match held.take() {
                    Some(permit) => permit,
                    None => self.reserve().await?,
                };
                // Judged once there is room: a tick that fell due while the
                // reader was slow goes out first, as does a gap owed.
                if self.gap || Instant::now() >= self.beat_due() {
                    self.beat(Some(permit)).await?;
                    // A gap that could not be told yet: nothing past it goes.
                    if self.gap {
                        return Ok(());
                    }
                    permit = self.reserve().await?;
                }
                let Some(frame) = self.frames.event(&item.body, &item.cursor) else {
                    self.position = item.cursor;
                    continue;
                };
                // A published config, a revoked credential or a withdrawn
                // type since the last full check: check again before this
                // frame, not at the next page.
                if self.seen.moved(&self.hub, &self.name) {
                    match self.checked().await? {
                        Check::Pass => {}
                        Check::Skip => {
                            self.defer();
                            return Ok(());
                        }
                        Check::Close(reason) => return Err(Exit::Close(reason)),
                    }
                }
                // Withheld: left out, and the place still moves past it; the
                // place the reader was told moves only with a frame written.
                match self
                    .send(permit, frame, item.attribution, Commit::Event(ring))
                    .await?
                {
                    Sent::Undated => return Ok(()),
                    Sent::Written => self.told.clone_from(&item.cursor),
                    Sent::Withheld => {}
                }
                self.position = item.cursor;
            }
            drop(held);
            self.position = page.cursor;
            if !page.more {
                return Ok(());
            }
        }
    }
}
