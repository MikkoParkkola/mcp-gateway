// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock a delete holds while its store call can still run, one file per
//! name under `<config dir>/secrets-inflight/`, and the probe that settles a
//! delete's mark once no such call can be running (ADR-028 rule 6).

use std::path::{Path, PathBuf};

use super::index::Index;
use super::unused::suffix_of;
use super::{InFlight, SecretStore, StoreKind};

/// The directory of in-flight locks, beside the index.
const DIR: &str = "secrets-inflight";

/// What a probe did with one mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Probed {
    /// The entry is still in its store: the mark is ended, and the entry is an
    /// ordinary unused one again.
    Ended,
    /// The entry is gone: the delete landed, and its removal line is written.
    Retired,
    /// Still pending: a call may be running, or nothing could be read. `class`
    /// is the error that kept it, when there was one.
    Kept { class: Option<String> },
}

/// Why a name's in-flight lock was not taken.
#[derive(Debug)]
pub(super) enum NotTaken {
    /// A call for the name holds it, in this process or another.
    Busy,
    /// The lock could not be used at all; the text says why.
    Failed(String),
}

/// The lock file for `name`, or `None` for a name with no generated suffix.
pub(super) fn lock_path(config_dir: &Path, name: &str) -> Option<PathBuf> {
    let suffix = suffix_of(name)?;
    Some(config_dir.join(DIR).join(format!("{suffix}.lock")))
}

/// Takes `name`'s in-flight lock without waiting.
pub(super) fn take(_index: &Index, _name: &str) -> Result<InFlight, NotTaken> {
    // STUB (red base): no lock is taken.
    Err(NotTaken::Failed("not built".to_owned()))
}

/// Settles the mark on (`name`, `store`) for a caller that holds its lock.
pub(super) fn resolve(_index: &Index, _store: &dyn SecretStore, _name: &str) -> Probed {
    // STUB (red base): the mark is left as it is.
    Probed::Kept { class: None }
}

/// Every mark on `stores`, each probed under its own lock.
pub(super) fn probe_all(
    _index: &Index,
    _stores: &[&dyn SecretStore],
) -> Vec<(String, StoreKind, Probed)> {
    // STUB (red base): no probe runs.
    Vec::new()
}
