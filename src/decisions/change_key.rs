// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock key and the digests an accept of a changed item is checked
//! against. They come from one reading of the file and are never listed.

/// How the lock refuses the file, as that reading found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChangeReason {
    /// The file has an entry and its digest differs.
    Mismatch,
    /// The file has no entry and carries a reserved name.
    Shadowing,
}

/// Where the file sits in the lock and what that reading saw there. A change
/// with no key (a pin mismatch, no lock) has nothing to replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChangeKey {
    /// The root as configured (the first key).
    pub(crate) root: String,
    /// The path under the root (the second key).
    pub(crate) relative: String,
    /// The entry's digest at that key; empty when there is none.
    pub(crate) expected: String,
    /// The digest of the lock that reading used.
    pub(crate) lock_digest: String,
    pub(crate) reason: ChangeReason,
}

/// Whether the catalogue still serves a capability loaded from a changed file
/// (an earlier approved version): only an `Off` change says its tool is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Serving {
    /// A capability loaded from the file still answers calls.
    Served,
    /// Nothing is served from the file.
    Off,
}
