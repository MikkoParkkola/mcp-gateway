// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A metric handle kept across calls, so an update on the call path costs an
//! atomic instead of building the series' key and looking it up.
//!
//! One cell holds one series. A cell lives in the object its labels describe
//! (the gateway, one configured backend), never in a map keyed by a name a
//! caller sent, so the cells are as many as those objects.

use std::sync::OnceLock;

/// One series' handle, empty until its first update after the recorder was
/// installed.
pub(crate) struct Kept<T>(OnceLock<T>);

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self(OnceLock::new())
    }
}

impl<T> Kept<T> {
    /// Apply `update` to the kept handle, or to the one `register` returns.
    ///
    /// A handle taken before the recorder exists goes nowhere for good, so it
    /// is used once and not kept. The recorder is asked about first: asked
    /// after `register`, an installation between the two would keep a dead
    /// handle. The recorder drops no idle series, so a kept one stays live.
    pub(crate) fn update(&self, register: impl FnOnce() -> T, update: impl FnOnce(&T)) {
        if let Some(handle) = self.0.get() {
            update(handle);
            return;
        }
        let keep = installed();
        let handle = register();
        update(&handle);
        if keep {
            let _ = self.0.set(handle);
        }
    }
}

#[cfg(feature = "metrics")]
fn installed() -> bool {
    crate::metrics::installed()
}

#[cfg(not(feature = "metrics"))]
fn installed() -> bool {
    false
}
