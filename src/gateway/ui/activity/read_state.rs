// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Stub for a failing-first base: only the constant the age rows read. The
//! reads themselves are not built here.

/// How long after its intent a save may still be running: twice the reload
/// lock's wait.
#[cfg(test)]
pub(super) const IN_PROGRESS: std::time::Duration =
    crate::config_reload::RELOAD_LOCK_WAIT.saturating_mul(2);
