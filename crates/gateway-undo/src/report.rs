// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an undo did, step by step. Field names only, never contents.

use serde::Serialize;

use crate::mark::Promise;

/// How one write's undo ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Checked and possible; nothing was done yet.
    Ready,
    /// The earlier state is back, and was read back to be sure.
    Restored,
    /// It is back but for what `why` says.
    RestoredInPart,
    /// The change is not there: it never happened or was taken back already.
    NothingToUndo,
    /// Not tried: it cannot be undone.
    CannotUndo,
    /// Not tried: undoing now would harm somebody's work or is not allowed.
    Refused,
    /// Tried, and the earlier state is not back. A person has to look.
    Failed,
    /// Not reached: an earlier step stopped the undo.
    NotAttempted,
}

impl Outcome {
    /// Whether the write's effect is known to be gone.
    pub fn is_settled(self) -> bool {
        matches!(
            self,
            Self::Restored | Self::RestoredInPart | Self::NothingToUndo
        )
    }
}

/// One write in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// The write's id.
    pub id: String,
    /// The server.
    pub server: String,
    /// The tool.
    pub tool: String,
    /// When it was sent, in milliseconds since 1970.
    pub sent_ms: u64,
    /// The mark it carried before it ran.
    pub promised: Promise,
    /// How its undo ended.
    pub outcome: Outcome,
    /// Why, in plain words.
    pub why: String,
}

/// What an undo did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Every selected write is undone and everything it changed is back.
    /// Anything else must not be shown as "undone".
    pub complete: bool,
    /// Every selected write was taken back as far as it can be, and none is
    /// missing. Some may have come back only in part: then `complete` is false.
    pub finished: bool,
    /// Whether anything was changed.
    pub changed: bool,
    /// What happened, in one or two sentences.
    pub summary: String,
    /// The writes, newest first: the order they are undone in.
    pub steps: Vec<Step>,
    /// Writes of the selection that are no longer kept, so are not undone.
    pub no_longer_kept: usize,
}
