// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Warnings the seen and schedule stores collect while they hold their state
//! lock, written to the log only after that lock is dropped.

use std::path::PathBuf;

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
