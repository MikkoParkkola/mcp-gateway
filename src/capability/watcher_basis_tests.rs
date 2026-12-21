// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The first stale check compares the lock the backend holds, the one its
//! catalogue was built under, with the lock the armed baseline saw on disk. A
//! lock edit between the two is adopted by one reload, not kept as the baseline.
//! A child of `watcher_tests`, so it shares that module's imports.

use tempfile::TempDir;

use super::super::fingerprint;
use super::*;
use crate::capability::lock_place::lock_path;
use crate::capability::lock_place_tests::{config_dir, lock_text};
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn backend_for(config: &Path, root: &TempDir) -> Arc<CapabilityBackend> {
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.to_path_buf());
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    Arc::new(backend)
}

/// A loop whose baseline is armed from the disk as it is now.
fn armed(backend: &CapabilityBackend) -> LoopState {
    let baseline = fingerprint::with_lock(
        &backend.watched_directories(),
        backend.lock_inputs(),
        fingerprint::fingerprint,
    );
    LoopState {
        baseline,
        ..LoopState::default()
    }
}

/// A lock written to disk after the backend last read it.
fn edit_the_lock(config: &Path) {
    std::fs::write(lock_path(config), lock_text("a.yaml", "a")).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_lock_edited_after_the_backend_read_it_queues_one_reload() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.refresh_lock().await;
    edit_the_lock(&config);
    let mut state = armed(&backend);

    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));

    assert!(state.pending_reload, "the edit is adopted by a reload");
}

#[tokio::test(flavor = "current_thread")]
async fn a_lock_that_is_the_one_the_backend_read_queues_nothing() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.refresh_lock().await;
    let mut state = armed(&backend);

    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));

    assert!(!state.pending_reload, "nothing changed since the read");
}

#[tokio::test(flavor = "current_thread")]
async fn the_comparison_waits_for_the_startup_scan_and_runs_once() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.begin_initial_scan();
    backend.refresh_lock().await;
    edit_the_lock(&config);
    let mut state = armed(&backend);

    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));
    assert!(!state.pending_reload, "the scan is still reading locks");

    backend.mark_initial_scan_complete();
    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));
    assert!(
        state.pending_reload,
        "once the scan is complete it compares"
    );

    state.pending_reload = false;
    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));
    assert!(!state.pending_reload, "and only once");
}

#[test]
fn a_backend_with_no_config_path_never_queues() {
    let root = TempDir::new().unwrap();
    let backend = Arc::new(CapabilityBackend::new(
        "caps",
        Arc::new(CapabilityExecutor::new()),
    ));
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    let mut state = armed(&backend);

    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));

    assert!(!state.pending_reload, "no lock, no comparison");
}

/// Through the loop's own tick: a lock edited after the backend read it asks
/// for a reload (the reload's before-fingerprint walk starts) with no file event.
#[tokio::test(flavor = "current_thread")]
async fn the_loop_tick_adopts_a_lock_edited_after_the_backend_read_it() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.refresh_lock().await;
    edit_the_lock(&config);
    let mut state = armed(&backend);

    CapabilityWatcher::on_tick(
        &mut state,
        &backend,
        None,
        Duration::from_secs(1),
        Duration::from_secs(60),
        true,
    )
    .await;

    assert!(
        state.fingerprint_state.awaiting_before,
        "the tick started the reload"
    );
}

/// A reload already pending or running makes the heal a no-op, so the one check
/// must wait instead of being spent: it queues once the loop is idle.
#[tokio::test(flavor = "current_thread")]
async fn a_reload_already_pending_defers_the_comparison_until_the_loop_is_idle() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.refresh_lock().await;
    edit_the_lock(&config);
    let mut state = armed(&backend);
    state.pending_reload = true;

    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));
    state.pending_reload = false;
    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));

    assert!(
        state.pending_reload,
        "the check was not spent while a reload was pending"
    );
}

/// The real arming then the check: a baseline armed by the loop's own walk
/// result, with the lock already edited, queues the reload.
#[tokio::test(flavor = "current_thread")]
async fn a_baseline_armed_by_the_loop_then_checked_queues_the_reload() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    backend.refresh_lock().await;
    edit_the_lock(&config);
    let found = fingerprint::with_lock(
        &backend.watched_directories(),
        backend.lock_inputs(),
        fingerprint::fingerprint,
    );
    let mut state = LoopState::default();

    CapabilityWatcher::on_fingerprint_found(&mut state, found, Duration::from_secs(1));
    assert!(state.baseline.is_some(), "the walk armed the baseline");
    CapabilityWatcher::check_built_under(&mut state, &backend, Duration::from_secs(1));

    assert!(state.pending_reload, "the first check adopts the edit");
}
