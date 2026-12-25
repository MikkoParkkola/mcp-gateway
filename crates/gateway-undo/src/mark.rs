// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The mark a write carries before it runs, and its plain words.

use serde::Serialize;

/// Whether a call can be taken back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Promise {
    /// It changes nothing that would need taking back.
    NothingToUndo,
    /// Its whole effect can be taken back.
    Yes,
    /// Part of its effect can; the words say what stays.
    Partly,
    /// A way back is known on paper and was never tried.
    Unproven,
    /// It cannot be taken back.
    No,
}

/// The mark of one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mark {
    /// The answer.
    pub promise: Promise,
    /// The answer in plain words, for a person. Holds field names, never
    /// values.
    pub words: String,
}

impl Mark {
    /// A mark of `promise` with `words`.
    pub fn new(promise: Promise, words: impl Into<String>) -> Self {
        Self {
            promise,
            words: words.into(),
        }
    }

    /// "Cannot be undone", and why.
    pub fn no(why: impl AsRef<str>) -> Self {
        Self::new(
            Promise::No,
            format!("Cannot be undone: {}", sentence(why.as_ref())),
        )
    }
}

/// `text` as the rest of a sentence: one full stop at its end.
pub(crate) fn sentence(text: &str) -> String {
    let text = text.trim();
    if text.ends_with(['.', '!', '?']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}
