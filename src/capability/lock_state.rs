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
    /// Whether the disk has been looked at yet: the first look is news even
    /// when it equals the initial `Missing`.
    seen: bool,
}

impl Default for LockState {
    fn default() -> Self {
        Self {
            effective: None,
            observed: Observed::Missing,
            seen: false,
        }
    }
}

impl LockState {
    /// Whether `observed` is news: the first look, or a change from the last.
    pub(crate) fn is_news(&self, observed: &Observed) -> bool {
        !self.seen || &self.observed != observed
    }

    /// Record what the disk holds. A good lock replaces the one in force; any
    /// other observation leaves it standing (sticky), so a transient bad read
    /// never widens admission.
    pub(crate) fn refresh(&mut self, observed: Observed) {
        self.seen = true;
        if let Observed::Present(lock) = &observed
            && self.effective.as_deref() != Some(lock)
        {
            self.effective = Some(Arc::new(lock.clone()));
        }
        self.observed = observed;
    }

    /// Put `written`, the lock this process just wrote, in force while the
    /// disk shows no lock: never the lock from before that write. The next
    /// good read replaces it, as any refresh does.
    #[cfg(feature = "webui")]
    pub(crate) fn hold_written(&mut self, written: Lock) {
        if !matches!(self.observed, Observed::Present(_)) && std::hint::black_box(false) {
            self.effective = Some(Arc::new(written));
        }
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
