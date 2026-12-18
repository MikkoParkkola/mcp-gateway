// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the lock leaves for an operator to look at, as the decision set
//! holds it: one finding per file, and the raw parts an approval acts on.

use serde_json::Value;

/// Why a lock leaves a file for the operator to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FindingKind {
    /// Unlisted, with a name no entry holds: served unpinned until approved.
    Unapproved,
    /// Unlisted, with a name some entry holds: refused.
    Shadowing,
    /// Not served although it was approved, or although it is unlisted and
    /// serviceable: it failed to parse or a later check refused it.
    NotLoadable,
}

/// One file the lock holds back or has not approved, as the last load of its
/// root judged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapabilityFinding {
    /// The capability's path on disk; never shown.
    pub(crate) file: String,
    /// The root as configured: the lock's first key; never shown.
    pub(crate) root: String,
    /// The path below the root: the lock's second key; never shown.
    pub(crate) relative: String,
    /// SHA-256 of the bytes judged.
    pub(crate) digest: String,
    /// Digest of the lock those bytes were judged against: the lock state an
    /// approval of this file is shown and checked against.
    pub(crate) lock_digest: String,
    /// The name its bytes parse to, or the lock's.
    pub(crate) name: String,
    pub(crate) kind: FindingKind,
}

/// An open capability item as a resolve finds it: the item as listed, plus,
/// for an item a lock finding made, its backend name and the finding whose
/// raw parts an approval acts on (none of which the list shows).
pub(crate) struct CapabilityHit {
    /// The listed item.
    pub(crate) item: Value,
    /// Backend name and finding; `None` for an edited approved file's item.
    pub(crate) found: Option<(String, CapabilityFinding)>,
}
