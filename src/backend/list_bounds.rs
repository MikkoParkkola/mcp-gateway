// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What stops a paginated `*/list` that does not end by itself, the same for
//! the metadata cache's drain and the direct route's.

use std::collections::HashSet;

use serde_json::Value;

use super::{LIST_DRAIN_BUDGET, LIST_PAGE_CHARGE, MAX_LIST_MIB};

/// One listing's running totals.
pub(crate) struct ListBounds {
    started: tokio::time::Instant,
    read: ByteCount,
    cursors: HashSet<String>,
}

impl ListBounds {
    pub(crate) fn start() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            read: ByteCount(0),
            cursors: HashSet::new(),
        }
    }

    /// Count `page`, which names `cursor` as the next one, and say why that
    /// next page must not be asked for, if so. The reason is the metric label
    /// and, on the direct route, the error's `data.reason`.
    pub(crate) fn stop_after(&mut self, page: &Value, cursor: &Value) -> Option<&'static str> {
        self.read.0 += LIST_PAGE_CHARGE;
        // Writing a `Value` into a counter cannot fail.
        let _ = serde_json::to_writer(&mut self.read, page);
        if !self.cursors.insert(cursor.to_string()) {
            Some("cursor_repeat")
        } else if self.read.0 > MAX_LIST_MIB << 20 {
            Some("size_cap")
        } else if self.started.elapsed() >= LIST_DRAIN_BUDGET {
            Some("fill_budget")
        } else {
            None
        }
    }
}

/// Counts what is written and keeps none of it, so a page is measured without
/// a second copy.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
