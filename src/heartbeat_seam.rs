// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test-only targets for the heartbeat task, keyed by data dir (declared in
//! `src/heartbeat.rs` as `seam`, under `cfg(test)`).

use std::path::{Path, PathBuf};

/// What `start` uses for a registered data dir instead of the process's
/// own build, URL, client and clock.
pub(crate) struct Target {
    pub(crate) url: String,
    pub(crate) client: reqwest::Client,
    pub(crate) today: super::Today,
    /// The check interval for this dir (production: one hour).
    pub(crate) every: std::time::Duration,
    /// When set, the check's filesystem thread stalls before its first
    /// filesystem call (a stalled disk).
    pub(crate) stall: Option<Stall>,
}

/// A stalled disk: the filesystem thread sends `reached` on arrival,
/// waits for `release`, and sends `done` as it exits.
pub(crate) struct Stall {
    pub(crate) reached: std::sync::mpsc::Sender<()>,
    pub(crate) release: std::sync::mpsc::Receiver<()>,
    pub(crate) done: std::sync::mpsc::Sender<()>,
}

/// Removes the registration when dropped.
pub(crate) struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        targets().remove(&self.0);
        outcomes_by_dir().remove(&self.0);
    }
}

/// The registered targets, by data dir.
fn targets() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Target>> {
    static TARGETS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Target>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    TARGETS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Register `target` for `dir`, until the guard drops.
pub(crate) fn register(dir: &Path, target: Target) -> Guard {
    targets().insert(dir.to_path_buf(), target);
    Guard(dir.to_path_buf())
}

/// What `start` uses for a registered `dir`.
pub(super) fn resolved(dir: &Path) -> Option<super::Resolved> {
    targets().get(dir).map(|t| super::Resolved {
        url: t.url.clone(),
        client: t.client.clone(),
        today: t.today,
        every: t.every,
        from_seam: true,
    })
}

/// What the started task's checks returned, by data dir.
fn outcomes_by_dir()
-> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Vec<super::Outcome>>> {
    static OUTCOMES: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Vec<super::Outcome>>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    OUTCOMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record a finished check for a registered `dir`.
pub(super) fn record(dir: &Path, outcome: super::Outcome) {
    if targets().contains_key(dir) {
        outcomes_by_dir()
            .entry(dir.to_path_buf())
            .or_default()
            .push(outcome);
    }
}

/// The outcomes of every check the task ran for `dir`, in order.
pub(crate) fn outcomes(dir: &Path) -> Vec<super::Outcome> {
    outcomes_by_dir().get(dir).cloned().unwrap_or_default()
}

/// The stall registered for `dir`, taken once.
pub(super) fn take_stall(dir: &Path) -> Option<Stall> {
    targets().get_mut(dir).and_then(|t| t.stall.take())
}

// Per thread: a `#[tokio::test]` runtime is single-threaded, so the task
// `start` spawns sees the flag of the row that set it, and no other row does.
thread_local! {
    static NO_RELEASE_CLIENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Heartbeat tasks started on this thread.
    pub(crate) static STARTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// While this is held, the release client cannot be built on this thread.
pub(crate) struct ClientBroken;

impl Drop for ClientBroken {
    fn drop(&mut self) {
        NO_RELEASE_CLIENT.with(|flag| flag.set(false));
    }
}

/// Make [`super::production_builder`]'s client fail to build on this
/// thread until the returned guard drops.
pub(crate) fn break_release_client() -> ClientBroken {
    NO_RELEASE_CLIENT.with(|flag| flag.set(true));
    ClientBroken
}

pub(super) fn release_client_broken() -> bool {
    NO_RELEASE_CLIENT.with(std::cell::Cell::get)
}
