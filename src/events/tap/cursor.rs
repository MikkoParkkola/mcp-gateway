// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a stream asks of the tap's cursors beyond a read: whether a page's
//! places were all sealed, a place told again under a fresh seal, and (for a
//! row) where a cursor points.

#[cfg(test)]
use super::Tap;
use super::{Rings, TapPage};
use crate::events::EventsHub;
use crate::events::rpc::Caller;

impl Rings {
    /// How many times `name` has been withdrawn: the one reading every
    /// comparison of the count uses. It only grows, by one for each
    /// `Tap::withdraw` that names the type.
    pub(super) fn count(&self, name: &str) -> u64 {
        self.withdrawals.get(name).copied().unwrap_or(0)
    }
}

impl EventsHub {
    /// Run `commit` only if `name` was not withdrawn since `ring` was read
    /// from `tap_generation`; `None` when it was. The compare and the
    /// commit are one step under the lock a withdrawal takes, so none can land
    /// between them. `commit` must be synchronous and short, and must not
    /// call back into the hub: it runs under the rings lock.
    pub(in crate::events) fn tap_commit_if_current<T>(
        &self,
        name: &str,
        ring: u64,
        commit: impl FnOnce() -> T,
    ) -> Option<T> {
        let rings = self.tap.rings.lock();
        (rings.count(name) == ring).then(commit)
    }
}

#[cfg(test)]
impl Tap {
    /// Test-only: whether this seal is one a test asked to fail; a counted
    /// failure is used up, `u32::MAX` never is.
    pub(super) fn seal_fails_now(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.seal_fails
            .try_update(Relaxed, Relaxed, |left| match left {
                0 => None,
                u32::MAX => Some(u32::MAX),
                n => Some(n - 1),
            })
            .is_ok()
    }

    /// Test-only: fail the next `count` seals (`u32::MAX`: every one).
    pub(super) fn set_seal_failures(&self, count: u32) {
        self.seal_fails
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
impl EventsHub {
    /// Test-only: fail the next `count` cursor seals, then seal again.
    pub(in crate::events) fn tap_fail_next_seals(&self, count: u32) {
        self.tap.set_seal_failures(count);
    }
}

impl TapPage {
    /// Whether every place on this page was sealed. A seal that failed (no
    /// nonce could be drawn) leaves an empty string where a cursor belongs;
    /// a reader handed one would resume from the oldest retained occurrence,
    /// so a page that is not sealed is never delivered from.
    pub(crate) fn sealed(&self) -> bool {
        [&self.cursor, &self.start, &self.head]
            .into_iter()
            .chain(self.occurrences.iter().map(|t| &t.cursor))
            .all(|place| !place.is_empty())
    }
}

impl EventsHub {
    /// `cursor` sealed again, with a fresh nonce, for `caller` on `name`: the
    /// same place, other bytes. Only the unseal and the seal: no ring is read
    /// and nothing is rendered or checked, so it cannot wait on a source nor
    /// move the place. `None` when `cursor` does not unseal for this caller
    /// and type, or the seal fails.
    pub(in crate::events) fn tap_reseal(
        &self,
        caller: &Caller,
        name: &str,
        cursor: &str,
    ) -> Option<String> {
        let principal = caller.principal.as_deref().unwrap_or_default();
        let (incarnation, seq) = self.tap.open(cursor, name, principal)?;
        self.tap.seal(name, principal, incarnation, seq)
    }

    /// Test-only: the ring position a cursor sealed for `caller` on `name`
    /// names, so a row can say which occurrence a place follows.
    #[cfg(test)]
    pub(in crate::events) fn tap_cursor_seq(
        &self,
        caller: &Caller,
        name: &str,
        cursor: &str,
    ) -> Option<u64> {
        let principal = caller.principal.as_deref().unwrap_or_default();
        self.tap.open(cursor, name, principal).map(|(_, seq)| seq)
    }
}
