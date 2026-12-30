// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The reviewed list: one entry per tool, saying what it may send.

use std::collections::HashMap;

/// What one tool may send.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    /// `https://<host>`, with a port only when it is not 443.
    pub(crate) origin: String,
    pub(crate) method: String,
    /// The path, with `{name}` for a segment the caller fills.
    pub(crate) path: String,
    /// Query names the caller may fill.
    pub(crate) query: Vec<String>,
    /// Query parts that never change.
    pub(crate) fixed_query: Vec<(String, String)>,
    /// Every header the tool sends, in lower case.
    pub(crate) headers: Vec<(String, String)>,
    /// The hash of the reviewed definition.
    pub(crate) definition: String,
    /// Whether the service lets its text be shortened.
    #[serde(default)]
    pub(crate) shorten: super::answer::Shorten,
}

/// Every reviewed operation, by tool name.
#[derive(Debug, Clone, Default)]
pub(crate) struct Manifest {
    pub(crate) entries: HashMap<String, Entry>,
}
