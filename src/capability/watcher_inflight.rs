// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! In-flight reload bookkeeping for the capability watcher.

use std::sync::Arc;
use std::time::{Duration, Instant};

/// In-flight reload bookkeeping: the loop holds
/// the spawned reload's start time and the stage it last reported, and warns
/// once when the reload runs past `reload_slow`. A hung reload is reported,
/// never cancelled or healed.
pub(super) struct InFlight {
    pub(super) started: Instant,
    pub(super) stage: Arc<std::sync::atomic::AtomicU8>,
    pub(super) warned: bool,
}

impl InFlight {
    /// The slow-reload warning, at most once: `Some(message)` when `now` has
    /// reached `started + reload_slow` and no warning has fired yet, `None`
    /// before that and on every later call.
    pub(super) fn slow_warning(&mut self, now: Instant, reload_slow: Duration) -> Option<String> {
        if self.warned {
            return None;
        }
        if now.saturating_duration_since(self.started) < reload_slow {
            return None;
        }
        self.warned = true;
        let stage = match self.stage.load(std::sync::atomic::Ordering::SeqCst) {
            1 => "scan",
            2 => "reload",
            3 => "callback",
            // 0, and anything else: the task reports 1-3 before each step.
            _ => "starting",
        };
        let slow_secs = reload_slow.as_secs();
        Some(format!(
            "capability reload still running after {slow_secs}s: stage {stage}"
        ))
    }
}
