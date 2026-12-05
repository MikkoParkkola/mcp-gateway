// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The revision stamp on the published generation: how it is read and put
//! in place without a publish, and the test seams around it.

use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;

use super::{Applied, Published};
use crate::config_reload::generation::Stamp;

impl Published {
    /// The published revision snapshot, from the generation's stamp.
    pub(super) fn applied(&self) -> Option<&Applied> {
        self.generation.stamp().published.as_deref()
    }

    /// Put `stamp` in place without a publish: a generation sharing every
    /// part of the current one by reference, with `stamp`. The current
    /// generation stays when `stamp` names the same state.
    pub(super) fn restamp(&mut self, stamp: Stamp) {
        if !self.generation.stamp().same_as(&stamp) {
            self.generation = Arc::new(self.generation.restamped(stamp));
        }
    }

    /// A stamp with `published` and the current running revision.
    pub(super) fn stamp_with(&self, published: Option<Arc<Applied>>) -> Stamp {
        Stamp {
            published,
            running: self.generation.stamp().running.clone(),
        }
    }
}

impl Applied {
    /// Whether `self` and `other` name the same revision state: inputs
    /// (capability sequence included), revision and pending fields.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.inputs == other.inputs
            && self.revision == other.revision
            && self.pending_restart == other.pending_restart
    }
}

#[cfg(test)]
impl super::LiveConfig {
    /// Install the pause a decision record runs before it reads a revision.
    pub(crate) fn set_decision_pause(&self, pause: Arc<dyn Fn() + Send + Sync>) {
        *self.decision_pause.lock() = Some(pause);
    }

    /// Run the decision pause, if one is installed.
    pub(crate) fn decision_pause(&self) {
        let pause = self.decision_pause.lock().clone();
        if let Some(pause) = pause {
            pause();
        }
    }

    /// Publish-observer calls and credentials signals since construction.
    pub(crate) fn signals(&self) -> (u64, u64) {
        (
            self.signals[0].load(Ordering::SeqCst),
            self.signals[1].load(Ordering::SeqCst),
        )
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "live_config_stamp_tests.rs"]
mod tests;
