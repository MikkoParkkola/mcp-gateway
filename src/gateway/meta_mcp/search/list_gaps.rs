// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a search or a whole listing could not look through, said in the answer.
//!
//! An empty search reads as "no such tool". While a server's list has not
//! loaded, or was cut short, that is not known, so the answer says so. Only
//! servers the caller may see count, and none is named.

use serde_json::Value;

use crate::backend::Completeness;
use crate::gateway::meta_mcp::{InvokeScope, MetaMcp};

const NOT_LOADED: &str = "Some servers' tool lists have not loaded yet. \
                          Searching again in a few seconds may help.";
const CUT: &str = "Some servers' tool lists could not be read to their end. \
                   A tool missing here may still exist.";

/// The gaps in the lists one answer was built from.
#[derive(Default)]
pub(super) struct ListGaps {
    not_loaded: bool,
    cut: bool,
}

impl ListGaps {
    /// Both sets of gaps.
    pub(super) fn and(self, other: &Self) -> Self {
        Self {
            not_loaded: self.not_loaded || other.not_loaded,
            cut: self.cut || other.cut,
        }
    }

    /// Add the note to `out`, if there is a gap to report.
    pub(super) fn note_in(&self, out: &mut Value) {
        let note = match (self.not_loaded, self.cut) {
            (false, false) => return,
            (true, false) => NOT_LOADED.to_owned(),
            (false, true) => CUT.to_owned(),
            (true, true) => format!("{NOT_LOADED} {CUT}"),
        };
        out["incomplete"] = note.into();
    }

    /// [`Self::note_in`] for a search answer: only one that found nothing.
    pub(super) fn note_in_empty_search(&self, out: &mut Value) {
        if out["matches"].as_array().is_some_and(Vec::is_empty) {
            self.note_in(out);
        }
    }
}

impl MetaMcp {
    /// Count `server`'s list by its state in the read the answer used, if the
    /// caller may see that server at all.
    pub(super) fn count_list(
        &self,
        gaps: &mut ListGaps,
        server: &str,
        list: Completeness,
        scope: InvokeScope<'_>,
        session_id: Option<&str>,
    ) {
        if self.admits_backend(server, scope, session_id) {
            match list {
                Completeness::Complete => {}
                Completeness::Truncated => gaps.cut = true,
                Completeness::Unknown => gaps.not_loaded = true,
            }
        }
    }

    /// The gateway's own capabilities as a list: not loaded until their first
    /// scan is complete. Read BEFORE collecting them, so a scan that ends
    /// between the two still counts.
    pub(super) fn capability_gaps(
        &self,
        scope: InvokeScope<'_>,
        session_id: Option<&str>,
    ) -> ListGaps {
        let mut gaps = ListGaps::default();
        if let Some(cap) = self.get_capabilities()
            && !cap.initial_scan_complete()
        {
            let list = Completeness::Unknown;
            self.count_list(&mut gaps, &cap.name, list, scope, session_id);
        }
        gaps
    }
}
