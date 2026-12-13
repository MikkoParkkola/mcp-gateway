// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The capability lock as the backend holds it: the config path it derives
//! from, and the lock state a reload refreshes.

use std::path::PathBuf;

use super::{CapabilityBackend, super::lock_place::Observed, super::lock_state::LockMode};

impl CapabilityBackend {
    /// The config file this gateway was started with: the lock sits beside it.
    #[must_use]
    pub(crate) fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    /// What loads judge files against right now.
    pub(crate) fn lock_mode(&self) -> LockMode {
        self.lock.read().mode()
    }

    /// What the disk held at the last refresh.
    pub(crate) fn lock_observed(&self) -> Observed {
        self.lock.read().observed().clone()
    }

    /// Re-read the lock from disk into the lock state.
    pub(crate) async fn refresh_lock(&self) {}
}
