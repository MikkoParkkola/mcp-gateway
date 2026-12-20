// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock in force: the last good lock, sticky, beside what the disk holds.

use std::sync::Arc;

use super::lock::Lock;
use super::lock_place::Observed;

/// What a load judges files against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LockMode {
    Enforced(Arc<Lock>),
    /// No lock has been read in this process.
    DegradedOpen,
}

impl LockMode {
    /// The lock in force; `None` is degraded-open.
    pub(crate) fn lock(&self) -> Option<Arc<Lock>> {
        match self {
            Self::Enforced(lock) => Some(Arc::clone(lock)),
            Self::DegradedOpen => None,
        }
    }
}

/// Effective (last good) and observed (disk now).
#[derive(Clone, Debug)]
pub(crate) struct LockState {
    effective: Option<Arc<Lock>>,
    observed: Observed,
}

impl Default for LockState {
    fn default() -> Self {
        Self {
            effective: None,
            observed: Observed::Missing,
        }
    }
}

impl LockState {
    /// Record what the disk holds. A good lock replaces the one in force; any
    /// other observation leaves it standing (sticky), so a transient bad read
    /// never widens admission.
    pub(crate) fn refresh(&mut self, observed: Observed) {
        if let Observed::Present(lock) = &observed
            && self.effective.as_deref() != Some(lock)
        {
            self.effective = Some(Arc::new(lock.clone()));
        }
        self.observed = observed;
    }

    pub(crate) fn mode(&self) -> LockMode {
        self.effective
            .clone()
            .map_or(LockMode::DegradedOpen, LockMode::Enforced)
    }

    pub(crate) fn observed(&self) -> &Observed {
        &self.observed
    }
}
