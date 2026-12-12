// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Warnings the seen and schedule stores collect while they hold their state
//! lock, written to the log only after that lock is dropped, and the
//! per-call directory check that raises the first of them.

use std::path::{Path, PathBuf};

/// Checks `dir` for one call of a store, never remembering the answer: it
/// must pass `create_private_dir` now, else the call keeps to memory. Only
/// the first failure of a run (tracked in `failing`, under the store's lock)
/// adds a warning to `later`; `lost` names what the store gives up.
pub(crate) fn usable_dir(
    dir: &Path,
    failing: &mut bool,
    lost: &'static str,
    later: &mut Vec<Deferred>,
) -> bool {
    let Err(error) = super::records::create_private_dir(dir) else {
        *failing = false;
        return true;
    };
    let first_of_run = !*failing;
    *failing = true;
    if first_of_run {
        later.push(Deferred {
            what: "events: private directory not usable",
            lost,
            error,
            path: dir.to_owned(),
        });
    }
    false
}

/// One held-back warning about a store's private directory.
pub(crate) struct Deferred {
    /// The log message.
    pub(crate) what: &'static str,
    /// What the store gives up while the directory cannot be used.
    pub(crate) lost: &'static str,
    pub(crate) error: std::io::Error,
    /// The directory concerned.
    pub(crate) path: PathBuf,
}

impl Deferred {
    /// Writes the warning, tagged with `store`. The caller holds no lock.
    pub(crate) fn log(self, store: &'static str) {
        let Self {
            what,
            lost,
            error,
            path,
        } = self;
        let dir = path.display();
        tracing::warn!(%error, %dir, store, lost, "{what}");
    }
}
