// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability lock format v1: one `{sha256, name}` entry per (root, relative
//! path), parsed from at most [`MAX_LOCK_BYTES`].

use std::collections::BTreeMap;

/// The most bytes a lock may hold. A constant, not a setting.
pub(crate) const MAX_LOCK_BYTES: u64 = 4 * 1024 * 1024;

/// One approved file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) sha256: String,
    pub(crate) name: String,
}

/// A parsed lock. Keys are the root as written in `gateway.yaml` and the path
/// below it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lock {
    entries: BTreeMap<(String, String), Entry>,
}

/// Why bytes are not a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseError(pub(crate) String);

impl Lock {
    pub(crate) fn get(&self, _root: &str, _relative: &str) -> Option<&Entry> {
        None
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The relative path of every entry, in key order.
    pub(crate) fn paths(&self) -> Vec<String> {
        self.entries.keys().map(|(_, path)| path.clone()).collect()
    }
}

/// Parse lock bytes.
///
/// # Errors
///
/// The bytes are not a v1 lock.
pub(crate) fn parse(_bytes: &[u8]) -> Result<Lock, ParseError> {
    Err(ParseError("not implemented".to_owned()))
}
