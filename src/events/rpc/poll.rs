// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` (SEP-3415): a caller reads a type's occurrences from the
//! tap, after its own cursor.

use serde_json::Value;

use super::Caller;
use crate::events::EventsHub;
use crate::events::types::RpcError;

/// Events one page carries at most, and by default.
pub(crate) const MAX_EVENTS: usize = 128;
/// The `nextPollMs` every page suggests.
pub(crate) const NEXT_POLL_MS: u64 = 5000;

impl EventsHub {
    /// `events/poll`.
    pub(crate) async fn poll(
        &self,
        _caller: &Caller,
        _params: Option<&Value>,
    ) -> Result<Value, RpcError> {
        Err(RpcError::method_not_found())
    }
}

#[cfg(test)]
#[path = "../poll_tests.rs"]
mod tests;
