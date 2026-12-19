// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a stream asks of the tap's cursors that a poll does not: where a
//! cursor points, for a row.

use crate::events::EventsHub;
use crate::events::rpc::Caller;

impl EventsHub {
    /// Test-only: the ring position a cursor sealed for `caller` on `name`
    /// names, so a row can say which occurrence a place follows.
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
