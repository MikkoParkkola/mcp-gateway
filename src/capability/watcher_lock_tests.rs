// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock and the watcher: a directory watch on the config directory, and
//! lock state in the stale-check fingerprint. Rows T9, T22b, N1, N2.

use tempfile::TempDir;
use tokio::sync::broadcast;

use super::*;
use crate::capability::lock_place::lock_path;
use crate::capability::lock_place_tests::{config_dir, lock_text, project, swap_data};
use crate::capability::lock_state::LockMode;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn backend_for(config: &Path, root: &TempDir) -> Arc<CapabilityBackend> {
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.to_path_buf());
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    Arc::new(backend)
}

fn listed(backend: &CapabilityBackend) -> Vec<String> {
    match backend.lock_mode() {
        LockMode::Enforced(lock) => lock.paths(),
        LockMode::DegradedOpen => Vec::new(),
    }
}

async fn eventually(f: impl Fn() -> bool) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < crate::test_wait::HANG_BOUND {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

/// N1: a change of the lock alone moves the fingerprint, with every
/// capability file untouched.
#[test]
fn a_lock_change_alone_moves_the_fingerprint() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    let walk: WalkFn = fingerprint::fingerprint;
    let missing = full_fingerprint(&backend, walk).unwrap();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    let present = full_fingerprint(&backend, walk).unwrap();
    assert_ne!(missing, present, "missing to present");
    std::fs::write(lock_path(&config), lock_text("b.yaml", "b")).unwrap();
    assert_ne!(present, full_fingerprint(&backend, walk).unwrap(), "edited");
    std::fs::write(lock_path(&config), "version: 1\nroots: [").unwrap();
    let corrupt = full_fingerprint(&backend, walk).unwrap();
    assert_ne!(present, corrupt, "corrupt");
}

/// N2: nothing changed, nothing moves.
#[test]
fn an_unchanged_lock_leaves_the_fingerprint_equal() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    let walk: WalkFn = fingerprint::fingerprint;
    assert_eq!(
        full_fingerprint(&backend, walk),
        full_fingerprint(&backend, walk)
    );
}

/// T9 (LOCK.6): a hand edit of the lock reloads, through the real file watcher
/// on the config directory, with no capability file touched.
#[tokio::test(flavor = "multi_thread")]
async fn a_hand_edit_of_the_lock_reloads() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    backend.reload().await.unwrap();
    let (tx, rx) = broadcast::channel(1);
    let _watcher = CapabilityWatcher::start(Arc::clone(&backend), rx, None).unwrap();
    std::fs::write(lock_path(&config), lock_text("b.yaml", "b")).unwrap();
    assert!(
        eventually(|| listed(&backend) == ["b.yaml"]).await,
        "the edited lock is in force: {:?}",
        listed(&backend)
    );
    drop(tx);
}

/// T22b (LOCK.2): an atomic `..data` swap reloads the new generation.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_data_swap_reloads() {
    let (dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    project(dir.path(), "..2026_a", &lock_text("a.yaml", "a"));
    backend.reload().await.unwrap();
    assert_eq!(listed(&backend), ["a.yaml"]);
    let (tx, rx) = broadcast::channel(1);
    let _watcher = CapabilityWatcher::start(Arc::clone(&backend), rx, None).unwrap();
    let next = dir.path().join("..2026_b");
    std::fs::create_dir(&next).unwrap();
    std::fs::write(next.join("capabilities.lock"), lock_text("b.yaml", "b")).unwrap();
    swap_data(dir.path(), "..2026_b");
    assert!(
        eventually(|| listed(&backend) == ["b.yaml"]).await,
        "the swapped generation is in force: {:?}",
        listed(&backend)
    );
    drop(tx);
}
