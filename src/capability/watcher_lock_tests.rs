// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock and the watcher: a directory watch on the config directory, and
//! lock state in the stale-check fingerprint. Rows T9, T22b, N1, N2.

use tempfile::TempDir;
use tokio::sync::broadcast;

use super::*;
use crate::capability::lock_place::lock_path;
#[cfg(unix)]
use crate::capability::lock_place_tests::project;
use crate::capability::lock_place_tests::{config_dir, lock_text};
use crate::capability::lock_state::LockMode;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn backend_for(config: &Path, root: &TempDir) -> Arc<CapabilityBackend> {
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.to_path_buf());
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    Arc::new(backend)
}

/// The stale-check fingerprint of `backend`: its directories and its lock.
fn full_fingerprint(backend: &CapabilityBackend, walk: WalkFn) -> Option<Fingerprint> {
    fingerprint::with_lock(&backend.watched_directories(), backend.lock_inputs(), walk)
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
    // Only the digest changes: same length, same names.
    let flipped = lock_text("b.yaml", "b").replace("3f1c", "4f1c");
    std::fs::write(lock_path(&config), &flipped).unwrap();
    let digest_only = full_fingerprint(&backend, walk).unwrap();
    std::fs::write(lock_path(&config), flipped.replace("4f1c", "5f1c")).unwrap();
    assert_ne!(
        digest_only,
        full_fingerprint(&backend, walk).unwrap(),
        "a digest-only edit"
    );
    std::fs::write(lock_path(&config), "version: 1\nroots: [").unwrap();
    let corrupt = full_fingerprint(&backend, walk).unwrap();
    assert_ne!(present, corrupt, "corrupt");
}

/// N1 through the production loop: with every file event silenced, a lock-only
/// edit is still found by the 60 s stale check (here 150 ms) and reloaded.
#[tokio::test(flavor = "current_thread")]
async fn the_stale_check_reloads_a_lock_only_edit() {
    let (_guard, mut counts) = crate::test_log_capture::live_counts_at(&[(
        tracing::Level::INFO,
        "Capability stale check armed",
    )]);
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend_for(&config, &root);
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    backend.reload().await.unwrap();
    let (_event_tx, event_rx) = tokio::sync::mpsc::channel(1);
    let (_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (fires-only): the row only needs the stale check to fire at all
        stale_check: Some(Duration::from_millis(150)),
        // limit-under-test (fires-only): the debounce only has to elapse before the reload
        debounce: Duration::from_millis(50),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(
        Arc::clone(&backend),
        event_rx,
        shutdown_rx,
        None,
        tuning,
    );
    // The edit waits for the baseline, so the stale check is what finds it.
    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[0] >= 1))
        .await
        .expect("the stale check arms within the hang bound")
        .expect("the log counter is alive");
    std::fs::write(lock_path(&config), lock_text("b.yaml", "b")).unwrap();
    assert!(
        eventually(|| listed(&backend) == ["b.yaml"]).await,
        "the stale check applied the edit: {:?}",
        listed(&backend)
    );
}

/// The event filter: the lock and its projection links reload, a YAML file
/// beside the lock (the config itself) does not, a YAML file in a root does.
#[test]
fn only_lock_and_capability_events_are_relevant() {
    let dir = Path::new("/etc/mcp-gateway");
    let roots = ["/etc/mcp-gateway/caps".to_owned()];
    let at = |name: &str| dir.join(name);
    assert!(fingerprint::relevant(
        Some(dir),
        &roots,
        &at("capabilities.lock")
    ));
    assert!(fingerprint::relevant(Some(dir), &roots, &at("..data")));
    assert!(!fingerprint::relevant(
        Some(dir),
        &roots,
        &at("gateway.yaml")
    ));
    assert!(fingerprint::relevant(
        Some(dir),
        &roots,
        &at("caps").join("a.yaml")
    ));
    // A config directory that is itself a root keeps its YAML events.
    let same = ["/etc/mcp-gateway".to_owned()];
    assert!(fingerprint::relevant(Some(dir), &same, &at("a.yaml")));
}

/// The event filter, two spellings: the watch is registered under the
/// configured directory, and the event names the same directory by its real
/// path (macOS reports `/private/var` for `/var`).
#[cfg(unix)]
#[test]
fn an_event_under_the_real_path_is_relevant() {
    let real = TempDir::new().unwrap();
    let holder = TempDir::new().unwrap();
    let via = holder.path().join("via");
    std::os::unix::fs::symlink(real.path(), &via).unwrap();
    let roots: [String; 0] = [];
    let lock = real.path().join("capabilities.lock");
    assert!(fingerprint::relevant(Some(&via), &roots, &lock));
    assert!(!fingerprint::relevant(
        Some(&via),
        &roots,
        &real.path().join("gateway.yaml")
    ));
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
    // Staged before the watcher exists: only the rename below can announce it.
    let next = dir.path().join("..2026_b");
    std::fs::create_dir(&next).unwrap();
    std::fs::write(next.join("capabilities.lock"), lock_text("b.yaml", "b")).unwrap();
    let tmp = dir.path().join("..data_tmp");
    std::os::unix::fs::symlink("..2026_b", &tmp).unwrap();
    let _watcher = CapabilityWatcher::start(Arc::clone(&backend), rx, None).unwrap();
    std::fs::rename(&tmp, dir.path().join("..data")).unwrap();
    assert!(
        eventually(|| listed(&backend) == ["b.yaml"]).await,
        "the swapped generation is in force: {:?}",
        listed(&backend)
    );
    drop(tx);
}

/// Production runs the stale check every 60 s: the interval the row below
/// stands in for with a short one.
#[test]
fn production_runs_the_stale_check_every_minute() {
    assert_eq!(
        ReloadTuning::default().stale_check,
        Some(Duration::from_secs(60))
    );
}

/// An approval whose post-commit reload never happens (the request was
/// cancelled, or the reload failed) leaves the lock committed and the catalogue
/// not reloaded. This row shows that state is followed, with no further request
/// and every file event silenced, by the served catalogue matching the lock: the
/// stale check finds the lock-only change and reloads. It proves the detection
/// mechanism on a directly committed approval, not a cancelled handler request;
/// the interval here is 150 ms, production's is 60 s (the row above), the same loop.
#[cfg(feature = "webui")]
#[tokio::test(flavor = "current_thread")]
async fn an_approval_with_no_reload_is_followed_by_the_stale_check() {
    use super::super::lock_write::{Target, approve};
    use super::super::verify_fixture_tests::{Fx, cap_yaml, served};
    let (_guard, mut counts) = crate::test_log_capture::live_counts_at(&[(
        tracing::Level::INFO,
        "Capability stale check armed",
    )]);
    let fx = Fx::new(1);
    let listed_text = cap_yaml("old", "listed");
    let new_text = cap_yaml("fresh", "new");
    fx.write(0, "a.yaml", &listed_text);
    fx.write(0, "b.yaml", &new_text);
    fx.lock(&[(0, "a.yaml", &listed_text, "old")]);
    let backend = Arc::new(fx.backend());
    backend.reload().await.unwrap();
    assert!(
        served(&backend, "fresh")
            .is_some_and(|c| c.providers.integrity() == crate::capability::Integrity::Unpinned),
        "served unapproved first"
    );
    let (_event_tx, event_rx) = tokio::sync::mpsc::channel(1);
    let (_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (fires-only): the row only needs the stale check to fire at all
        stale_check: Some(Duration::from_millis(150)),
        // limit-under-test (fires-only): the debounce only has to elapse before the reload
        debounce: Duration::from_millis(50),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(
        Arc::clone(&backend),
        event_rx,
        shutdown_rx,
        None,
        tuning,
    );
    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[0] >= 1))
        .await
        .expect("the stale check arms within the hang bound")
        .expect("the log counter is alive");
    // The approval, committed with no reload after it.
    let roots = vec![fx.root(0)];
    let lock_digest = backend
        .lock_in_force()
        .map(|lock| lock.digest().to_owned())
        .expect("a lock in force");
    let digest = crate::hashing::sha256_hex(new_text.as_bytes());
    let target = Target {
        root: &roots[0],
        relative: "b.yaml",
        file_digest: &digest,
        lock_digest: &lock_digest,
    };
    let written = approve(&fx.config, &roots, &target, &mut |_, _| true).expect("approved");
    drop(written);
    let verified = || {
        served(&backend, "fresh")
            .is_some_and(|c| c.providers.integrity() == crate::capability::Integrity::Verified)
    };
    // The wait is `eventually`'s HANG_BOUND, a generous upper bound: it fails
    // only when the stale check never reloads, not when it is merely slow.
    assert!(
        eventually(verified).await,
        "the stale check brought the catalogue to the lock"
    );
}
