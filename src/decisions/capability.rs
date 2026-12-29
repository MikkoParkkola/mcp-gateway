// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the lock leaves for an operator to look at, as the decision set
//! holds it: one finding per file, and the raw parts an approval acts on.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use serde_json::Value;

/// The item kinds a lock's verdicts list: the ones an approval acts on.
pub(crate) const CAPABILITY_KINDS: [&str; 8] = [
    "capability_unapproved",
    "capability_shadows",
    "capability_not_loadable",
    "capability_changed",
    "capability_lock_missing",
    "capability_lock_corrupt",
    "capability_lock_unusable",
    "capability_lock_misplaced",
];

impl super::Shared {
    /// The key the set's ids and digests are made with, for work that cannot
    /// hold the set (a blocking write).
    pub(crate) fn digest_key(&self) -> [u8; 32] {
        self.set.read().key
    }

    /// The set's count of lock writes, for the writer to check and advance
    /// under the sidecar: a confirmation listed before the last write there is
    /// refused, so a copy of one is never applied twice, even after the lock
    /// is put back by hand. It starts at 0 in every process, which is safe:
    /// the set's key is random per process, so no digest from before a
    /// restart matches one listed after it.
    pub(crate) fn lock_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.set.read().lock_epoch)
    }
}

impl super::DecisionSet {
    /// Build the shown items again at once, so what an accept did is in the
    /// answer that follows it, and make every tick that began before it stale.
    pub(crate) fn republish(&mut self) {
        self.accepts_published += 1;
        self.refresh();
    }

    /// How many accepts were published. A tick reads it before it collects and
    /// publishes its capability findings only while it is the same, so what it
    /// saw before an accept never comes back after it; the next tick reads
    /// again.
    pub(crate) fn accepts_published(&self) -> u64 {
        self.accepts_published
    }
}

/// A keyed digest over `parts`, as a capability item's scope digest is made: a
/// reader of an answer cannot test a guess against it, nor match it across
/// installations.
pub(crate) fn keyed_digest(key: &[u8; 32], parts: &[&str]) -> String {
    super::items::capability_digest(key, parts)
}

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
    /// No lock beside the config while capabilities are loaded: the 3.x
    /// upgrade, offered as a migration of the files the operator picks.
    LockMissing,
    /// A lock that does not parse: replaced by a repair bound to its bytes.
    LockCorrupt,
    /// A lock the app cannot repair (too large, not a plain file, unreadable,
    /// still moving): the operator is told what to do by hand.
    LockUnusable,
    /// A lock in a place the gateway refuses to read: relocation only.
    LockMisplaced,
}

impl FindingKind {
    /// True for a finding about the lock file as a whole, not a capability file.
    pub(crate) const fn about_the_lock(self) -> bool {
        matches!(
            self,
            Self::LockMissing | Self::LockCorrupt | Self::LockUnusable | Self::LockMisplaced
        )
    }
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
    /// The name its bytes parse to, or the lock's; empty when there is neither.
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
    /// Backend name and change, read from the same set as the item, for an
    /// edited approved file's item; `None` for every other kind.
    pub(crate) change: Option<(String, super::CapabilityChange)>,
    /// The lock epoch the item's scope digest was built at: what the writer
    /// checks under the sidecar.
    pub(crate) epoch: u64,
}
