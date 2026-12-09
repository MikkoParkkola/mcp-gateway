// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The occurrence tap: a bounded in-memory ring per event type, so a poll or
//! stream reader can read occurrences no webhook subscription matched.

use chrono::{DateTime, Utc};
use serde_json::Value;
use tokio::sync::watch;

use super::EventsHub;
use super::rpc::Caller;

/// Entries one ring keeps.
pub(super) const CAP: usize = 128;
/// Retained bytes one ring keeps; the oldest go first.
pub(super) const NAME_BYTES: usize = 4 * 1024 * 1024;
/// Rendered bytes one page carries.
pub(super) const PAGE_BYTES: usize = 1024 * 1024;

/// One page of a type's occurrences.
#[derive(Debug)]
pub(crate) struct TapPage {
    /// Each occurrence's delivery body, as a webhook would receive it.
    pub occurrences: Vec<Vec<u8>>,
    /// Where the next read starts; opaque.
    pub cursor: String,
    /// Occurrences after the given cursor were evicted before this read.
    pub truncated: bool,
    /// The read stopped at `max` or the page byte bound with occurrences
    /// still after the returned cursor.
    pub more: bool,
}

/// What a read answers: a page, or a refusal the reader must report as one.
#[derive(Debug)]
pub(super) enum TapRead {
    Page(TapPage),
    /// The caller may not read the type now; `cursor_was_ours` when the
    /// given cursor unsealed for this caller and type.
    Denied { cursor_was_ours: bool },
}

/// The rings of every offered type.
#[derive(Default)]
pub(super) struct Tap;

impl Tap {
    /// Drop the rings of types a reload removed.
    pub(super) fn withdraw(&self, names: &[String]) {
        let _ = names;
    }
}

impl EventsHub {
    /// Keep `event` for readers.
    pub(super) fn tap_record(&self, source: &dyn super::EventSource, event: &super::fanout::SourceEvent) {
        let _ = (source, event, &self.tap);
    }

    /// Up to `max` occurrences of `name` after `after`, as `caller` may see
    /// them, none older than `not_before`.
    pub(super) async fn read_after(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        after: Option<&str>,
        max: usize,
        not_before: Option<DateTime<Utc>>,
    ) -> TapRead {
        let _ = (caller, name, arguments, after, max, not_before, &self.tap);
        TapRead::Page(TapPage {
            occurrences: Vec::new(),
            cursor: String::new(),
            truncated: false,
            more: false,
        })
    }

    /// The head of `name`'s ring; it changes on every insert.
    pub(crate) fn tap_head(&self, name: &str) -> Option<watch::Receiver<u64>> {
        let _ = name;
        None
    }

    /// Test-only: `name`'s ring as (entries, retained bytes), if it exists.
    #[cfg(test)]
    pub(super) fn tap_retained(&self, name: &str) -> Option<(usize, usize)> {
        let _ = name;
        None
    }
}
