// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! S4 on the two startup paths. An unreadable directory, and separately one
//! unreadable file in a readable directory, make the capability part Partial.
//!
//! The HTTP scan runs in the background: this waits until it reports
//! complete, yielding, and gives up at 30s. Nothing sleeps.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::Gateway;
use super::warmstart::{WarmStartMode, WarmerGuard};
use crate::capability::{CapabilityBackend, CapabilityWatcher};
use crate::config::Config;
use crate::config_reload::LiveConfig;
use crate::config_reload::refusals::ReloadReporting;
use crate::config_reload::revision::{
    AppliedInputs, CapabilityPart, PartDigest, config_revision, part_digest,
};
use crate::gateway::webhooks::WebhookRegistry;

fn yaml_bytes(name: &str) -> String {
    format!(
        "name: {name}\ndescription: served\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://example.com\n      path: /{name}\n"
    )
}

fn write_good(dir: &Path, name: &str) {
    std::fs::write(dir.join(format!("{name}.yaml")), yaml_bytes(name))
        .expect("the capability file writes");
}

/// Restores a mode of 000 so the temp directory can remove the path.
struct ModeGuard(PathBuf);

impl ModeGuard {
    /// Clears the mode and checks the premise: a process that can still read
    /// the path (one running as root) would make the row prove nothing.
    fn deny(path: &Path) -> Self {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))
            .expect("the mode can be cleared");
        let guard = Self(path.to_path_buf());
        let readable = if path.is_dir() {
            std::fs::read_dir(path).is_ok()
        } else {
            std::fs::read(path).is_ok()
        };
        assert!(!readable, "the premise: {} cannot be read", path.display());
        guard
    }
}

/// The id of `part` alone, under `key`. Built from literals in each row.
fn id_of(key: &[u8; 32], part: &CapabilityPart<PartDigest>) -> String {
    config_revision(
        key,
        &AppliedInputs {
            capabilities: part.clone(),
            ..AppliedInputs::default()
        },
    )
}

/// Partial over the one file installed: `alpha` in `dir`, as configured.
fn alpha_only(key: &[u8; 32], dir: &str) -> CapabilityPart<PartDigest> {
    CapabilityPart::Partial(vec![(
        std::path::Path::new(&dir)
            .join("alpha.yaml")
            .display()
            .to_string(),
        part_digest(key, yaml_bytes("alpha").as_bytes()),
    )])
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

struct HttpScan {
    backend: Arc<CapabilityBackend>,
    key: [u8; 32],
    // Held: dropping the sender closes the scan's shutdown subscription.
    _shutdown: tokio::sync::broadcast::Sender<()>,
    _watcher: Option<CapabilityWatcher>,
}

async fn http_scan(dirs: &[PathBuf]) -> HttpScan {
    let mut config = Config::default();
    config.capabilities.enabled = true;
    config.capabilities.directories = dirs.iter().map(|dir| dir.display().to_string()).collect();
    let gateway = Gateway::new(config).await.expect("the gateway builds");
    let meta = gateway
        .build_meta_mcp()
        .await
        .expect("the meta-mcp builds")
        .meta_mcp;
    let webhooks = Arc::new(parking_lot::RwLock::new(WebhookRegistry::new(
        gateway.config.webhooks.clone(),
    )));
    let (shutdown, _) = tokio::sync::broadcast::channel(4);
    let watcher = gateway
        .start_capability_watcher(&meta, &webhooks, &shutdown)
        .await
        .expect("the capability step starts");
    let backend = meta.get_capabilities().expect("the catalogue is installed");
    // As run does after this step, once LiveConfig is built and before the bind.
    backend.attach_revision(Arc::new(LiveConfig::new(gateway.config.clone())));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !backend.initial_scan_complete() {
        assert!(tokio::time::Instant::now() < deadline, "hung past 30s");
        tokio::task::yield_now().await;
    }
    HttpScan {
        backend,
        key: meta.record_key().config_revision_key(),
        _shutdown: shutdown,
        _watcher: watcher,
    }
}

async fn stdio_catalogue(dirs: &[String]) -> (Arc<CapabilityBackend>, [u8; 32]) {
    let mut config = Config::default();
    config.capabilities.enabled = true;
    config.capabilities.directories = dirs.to_vec();
    let gateway = Gateway::new(config).await.expect("the gateway builds");
    let meta = gateway
        .build_meta_mcp()
        .await
        .expect("the meta-mcp builds")
        .meta_mcp;
    let warmer = WarmerGuard::new(&gateway.backends, WarmStartMode::Stdio, None);
    let live = Arc::new(LiveConfig::new(gateway.config.clone()));
    match tokio::time::timeout(
        Duration::from_secs(30),
        gateway.install_stdio_startup_catalogue(
            &meta,
            &live,
            None,
            &warmer,
            ReloadReporting::default(),
        ),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("stdio startup refused: {error}"),
        Err(elapsed) => panic!("hung past 30s: {elapsed}"),
    }
    let backend = meta.get_capabilities().expect("the catalogue is installed");
    (backend, meta.record_key().config_revision_key())
}

fn display(path: &Path) -> String {
    path.to_str().expect("the temp path is utf-8").to_owned()
}

/// Off the runtime thread: a catalogue lock the stub does not take yet still
/// fails at 30s instead of stalling the workers the scan is running on.
fn snapshot(backend: &Arc<CapabilityBackend>) -> CapabilityPart<PartDigest> {
    let backend = Arc::clone(backend);
    let (done, wait) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let part = backend.capability_snapshot();
        let _ = done.send(part);
    });
    match wait.recv_timeout(Duration::from_secs(30)) {
        Ok(part) => {
            worker.join().expect("the snapshot panicked");
            part
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("hung past 30s"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => std::panic::resume_unwind(
            worker
                .join()
                .expect_err("the snapshot ended without reporting"),
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_http_scan_unreadable_directory_is_partial() {
    let root = tempfile::tempdir().expect("a temp dir");
    let good = root.path().join("good");
    let bad = root.path().join("bad");
    std::fs::create_dir(&good).expect("the readable directory");
    std::fs::create_dir(&bad).expect("the unreadable directory");
    write_good(&good, "alpha");
    let _mode = ModeGuard::deny(&bad);
    let configured = display(&good);
    let scan = Box::pin(http_scan(&[good, bad])).await;
    let part = snapshot(&scan.backend);
    assert_eq!(
        id_of(&scan.key, &part),
        id_of(&scan.key, &alpha_only(&scan.key, &configured)),
        "HTTP scan: an unreadable directory makes the part Partial"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_http_scan_unreadable_file_is_partial() {
    let dir = tempfile::tempdir().expect("a temp dir");
    write_good(dir.path(), "alpha");
    write_good(dir.path(), "secret");
    let _mode = ModeGuard::deny(&dir.path().join("secret.yaml"));
    let scan = Box::pin(http_scan(&[dir.path().to_path_buf()])).await;
    let part = snapshot(&scan.backend);
    assert_eq!(
        id_of(&scan.key, &part),
        id_of(&scan.key, &alpha_only(&scan.key, &display(dir.path()))),
        "HTTP scan: an unreadable file in a readable directory makes the part Partial"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn s4_stdio_startup_unreadable_directory_is_partial() {
    let root = tempfile::tempdir().expect("a temp dir");
    let good = root.path().join("good");
    let bad = root.path().join("bad");
    std::fs::create_dir(&good).expect("the readable directory");
    std::fs::create_dir(&bad).expect("the unreadable directory");
    write_good(&good, "alpha");
    let _mode = ModeGuard::deny(&bad);
    let (backend, key) = Box::pin(stdio_catalogue(&[display(&good), display(&bad)])).await;
    let part = snapshot(&backend);
    assert_eq!(
        id_of(&key, &part),
        id_of(&key, &alpha_only(&key, &display(&good))),
        "stdio startup: an unreadable directory makes the part Partial"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn s4_stdio_startup_unreadable_file_is_partial() {
    let dir = tempfile::tempdir().expect("a temp dir");
    write_good(dir.path(), "alpha");
    write_good(dir.path(), "secret");
    let _mode = ModeGuard::deny(&dir.path().join("secret.yaml"));
    let (backend, key) = Box::pin(stdio_catalogue(&[display(dir.path())])).await;
    let part = snapshot(&backend);
    assert_eq!(
        id_of(&key, &part),
        id_of(&key, &alpha_only(&key, &display(dir.path()))),
        "stdio startup: an unreadable file in a readable directory makes the part Partial"
    );
}

/// DUPNAME.4 and R5 at startup: three directories, one file each,
/// all named `dup_cap`. Startup serves the last registered one, and warns
/// once, naming it and the two it shadows.
mod duplicate_names_at_startup {
    use super::*;
    use crate::gateway::session_id::log_capture::{Captured, capture_debug};

    const SHADOW_WARNING: &str = "capability name is defined in more than one file";
    const TAGS: [&str; 3] = ["alpha", "bravo", "charlie"];

    /// One directory per tag under `root`, each holding `dup.yaml`.
    fn dup_dirs(root: &Path) -> Vec<PathBuf> {
        TAGS.iter()
            .map(|tag| {
                let dir = root.join(tag);
                std::fs::create_dir(&dir).expect("the directory");
                std::fs::write(
                    dir.join("dup.yaml"),
                    format!(
                        "name: dup_cap\ndescription: from {tag}\nproviders:\n  primary:\n    \
                         service: rest\n    config:\n      base_url: https://example.com\n      \
                         path: /{tag}\n"
                    ),
                )
                .expect("the capability file writes");
                dir
            })
            .collect()
    }

    /// Served by the last directory; one warning naming all three files.
    fn assert_startup(backend: &Arc<CapabilityBackend>, dirs: &[PathBuf], text: &str) {
        let served = backend.get("dup_cap").expect("the name resolves");
        assert_eq!(
            served.description, "from charlie",
            "the last directory wins"
        );
        assert_eq!(backend.list(), ["dup_cap"], "one name listed");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(SHADOW_WARNING))
            .collect();
        assert_eq!(lines.len(), 1, "one warning per name:\n{text}");
        let file = |dir: &PathBuf| display(&dir.join("dup.yaml"));
        assert!(
            lines[0].contains(&format!("served={}", file(&dirs[2]))),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains(&file(&dirs[0])), "{}", lines[0]);
        assert!(lines[0].contains(&file(&dirs[1])), "{}", lines[0]);
    }

    /// The scan logs after its operation lock drops, which can be after it
    /// reports complete: wait for its last directory line, at most 30s.
    async fn scan_logged(captured: &Captured, dirs: usize) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let text = captured.text();
            let logged = text
                .lines()
                .filter(|l| l.contains("Loaded capabilities") && l.contains("directory="))
                .count();
            if logged == dirs {
                return text;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "hung past 30s:\n{text}"
            );
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_http_scan_serves_the_last_file_and_warns_once() {
        let root = tempfile::tempdir().expect("a temp dir");
        let dirs = dup_dirs(root.path());
        let (captured, guard) = capture_debug();
        let scan = Box::pin(http_scan(&dirs)).await;
        let text = scan_logged(&captured, dirs.len()).await;
        drop(guard);
        assert_startup(&scan.backend, &dirs, &text);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stdio_startup_serves_the_last_file_and_warns_once() {
        let root = tempfile::tempdir().expect("a temp dir");
        let dirs = dup_dirs(root.path());
        let configured: Vec<String> = dirs.iter().map(|dir| display(dir)).collect();
        let (captured, guard) = capture_debug();
        let (backend, _key) = Box::pin(stdio_catalogue(&configured)).await;
        drop(guard);
        assert_startup(&backend, &dirs, &captured.text());
    }
}
