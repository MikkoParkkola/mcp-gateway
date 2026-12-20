// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a stream asks of the tap's cursors beyond a read: whether a page's
//! places were all sealed, a place told again under a fresh seal, and (for a
//! row) where a cursor points.

use super::TapPage;
use crate::events::EventsHub;
use crate::events::rpc::Caller;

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
