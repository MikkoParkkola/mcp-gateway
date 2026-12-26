// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock through a backend: wired from the config path, refreshed by
//! reload, never written. Rows B1, B2, T21 and T25 at reload level.

use std::sync::Arc;

use tempfile::TempDir;

use super::lock_place::{Observed, Unreadable, lock_path};
use super::lock_place_tests::{config_dir, lock_text};
use super::lock_state::LockMode;
use super::{CapabilityBackend, CapabilityExecutor};

fn backend(config: &std::path::Path, root: &TempDir) -> CapabilityBackend {
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.to_path_buf());
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    backend
}

fn listed(backend: &CapabilityBackend) -> Vec<String> {
    match backend.lock_mode() {
        LockMode::Enforced(lock) => lock.paths(),
        LockMode::DegradedOpen => Vec::new(),
    }
}

/// B1: a reload reads the lock beside the config; with none, it is
/// degraded-open and nothing fails.
#[tokio::test]
async fn reload_refreshes_the_lock_state() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend(&config, &root);
    backend.reload().await.unwrap();
    assert_eq!(backend.lock_mode(), LockMode::DegradedOpen);
    assert_eq!(backend.lock_observed(), Observed::Missing);
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    backend.reload().await.unwrap();
    assert_eq!(listed(&backend), ["a.yaml"]);
}

/// B1: a backend with no config path has no lock and no error.
#[tokio::test]
async fn a_backend_without_a_config_path_is_degraded_open() {
    let root = TempDir::new().unwrap();
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()));
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    backend.reload().await.unwrap();
    assert_eq!(backend.lock_mode(), LockMode::DegradedOpen);
}

/// T21, T25 (LOCK.1): a truncated or corrupt lock at reload keeps the last
/// good lock in force and the reload still installs.
#[tokio::test]
async fn a_corrupt_lock_at_reload_keeps_the_last_good_lock() {
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend(&config, &root);
    let text = lock_text("a.yaml", "a");
    std::fs::write(lock_path(&config), &text).unwrap();
    backend.reload().await.unwrap();
    std::fs::write(lock_path(&config), &text[..text.len() / 2]).unwrap();
    backend.reload().await.expect("the reload still installs");
    assert_eq!(listed(&backend), ["a.yaml"]);
    assert!(matches!(
        backend.lock_observed(),
        Observed::Unreadable(Unreadable::Parse(_))
    ));
    std::fs::write(lock_path(&config), lock_text("b.yaml", "b")).unwrap();
    backend.reload().await.unwrap();
    assert_eq!(listed(&backend), ["b.yaml"]);
}

/// B2 (LOCK.4): a lock that aliases the config is misplaced through a backend
/// reload too: nothing is enforced and the config does not change. Unix only:
/// Windows has no file identity here, so a hard link is not seen there.
#[cfg(unix)]
#[tokio::test]
async fn reload_with_a_lock_aliasing_the_config_enforces_and_writes_nothing() {
    use crate::capability::lock_place::Misplaced;
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend(&config, &root);
    let config_bytes = std::fs::read(&config).unwrap();
    std::fs::hard_link(&config, lock_path(&config)).unwrap();
    backend.reload().await.unwrap();
    assert_eq!(
        backend.lock_observed(),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
    assert_eq!(backend.lock_mode(), LockMode::DegradedOpen);
    assert_eq!(std::fs::read(&config).unwrap(), config_bytes);
}

/// B2 (LOCK.4): a lock inside a root is misplaced through a backend reload:
/// nothing is enforced and the lock does not change.
#[tokio::test]
async fn reload_with_a_lock_inside_a_root_enforces_and_writes_nothing() {
    use crate::capability::lock_place::Misplaced;
    // The config directory is itself a root.
    let (dir2, config2) = config_dir();
    let backend2 = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config2.clone());
    backend2.register_directories(&[dir2.path().to_str().unwrap().to_owned()]);
    let text = lock_text("a.yaml", "a");
    std::fs::write(lock_path(&config2), &text).unwrap();
    backend2.reload().await.unwrap();
    assert_eq!(
        backend2.lock_observed(),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
    assert_eq!(backend2.lock_mode(), LockMode::DegradedOpen);
    assert_eq!(std::fs::read(lock_path(&config2)).unwrap(), text.as_bytes());
}

/// B2: a reload never creates or changes the lock, whatever state it is in.
#[tokio::test]
async fn reload_never_writes_the_lock() {
    let (dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend(&config, &root);
    let names = |dir: &std::path::Path| {
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        all.sort();
        all
    };
    let before = names(dir.path());
    backend.reload().await.unwrap();
    assert_eq!(names(dir.path()), before, "no lock created when missing");
    std::fs::write(lock_path(&config), "not a lock").unwrap();
    let bytes = std::fs::read(lock_path(&config)).unwrap();
    backend.reload().await.unwrap();
    assert_eq!(std::fs::read(lock_path(&config)).unwrap(), bytes);
    assert_eq!(names(dir.path()), ["capabilities.lock", "gateway.yaml"]);
}

/// A minimal capability file.
#[cfg(feature = "webui")]
fn tiny(name: &str) -> String {
    [
        format!("name: {name}"),
        "description: d".to_owned(),
        "providers:".to_owned(),
        "  primary:".to_owned(),
        "    service: rest".to_owned(),
        "    config:".to_owned(),
        "      base_url: https://api.invalid".to_owned(),
        "      path: /k".to_owned(),
    ]
    .join("\n")
        + "\n"
}

/// The 3.x upgrade is offered only where there is something to migrate: no
/// lock and no capability is no finding; no lock with a capability loaded is
/// one; a lock in place is none.
#[cfg(feature = "webui")]
#[tokio::test]
async fn a_missing_lock_is_a_finding_only_when_capabilities_are_loaded() {
    use crate::decisions::FindingKind;
    let (_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let backend = backend(&config, &root);
    backend.reload().await.unwrap();
    assert!(backend.held_lock_files().is_empty(), "an empty install");
    std::fs::write(root.path().join("a.yaml"), tiny("one")).unwrap();
    backend.reload().await.unwrap();
    let held = backend.held_lock_files();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].kind, FindingKind::LockMissing);
    // The web UI's tick asks every 2 s, so the answer copies no definition.
    let before = super::catalogue_copies();
    assert_eq!(backend.held_lock_files().len(), 1);
    assert_eq!(super::catalogue_copies(), before, "the catalogue is copied");
    assert_eq!(backend.list_capabilities().len(), 1);
    assert_eq!(super::catalogue_copies(), before + 1, "the counter counts");
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    backend.reload().await.unwrap();
    assert!(
        backend
            .held_lock_files()
            .iter()
            .all(|found| found.kind != FindingKind::LockMissing)
    );
}
