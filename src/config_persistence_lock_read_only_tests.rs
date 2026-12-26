// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A config folder this account cannot write, with a lock file already in it: a start and a reload
//! go on, sharing the lock where they can read it, and every other protection stays.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, flock};
use tempfile::TempDir;

use super::{ReaderLock, lock_path, reader_lock, reader_lock_deferred};
use crate::config_reload::startup_settle::{StartError, finish_start, prepare_start_within};
use crate::fs_lock::lock_attempts;
use crate::gateway::test_helpers::write_owner_only;
use crate::identity_grants::journal::resolved;

const CONFIG: &str = "server:\n  port: 7\n";
/// Long enough for a loaded runner, for outcomes that must not depend on the wait.
const LONG: Duration = Duration::from_secs(20);
/// For outcomes that must be "still held".
const SHORT: Duration = Duration::from_secs(1);

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// A config folder that is writable again on drop, so it can be removed.
struct Folder(TempDir);

impl Drop for Folder {
    fn drop(&mut self) {
        set_mode(self.0.path(), 0o755);
    }
}

impl Folder {
    /// A config with an empty lock file beside it, as a command that wrote the config leaves.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        write_owner_only(dir.path().join("gateway.yaml"), CONFIG).expect("config");
        let folder = Self(dir);
        write_owner_only(folder.lock(), "").expect("lock file");
        folder
    }

    fn config(&self) -> PathBuf {
        self.0.path().join("gateway.yaml")
    }

    fn lock(&self) -> PathBuf {
        lock_path(&self.config())
    }

    /// The lock file at `mode`, in a folder this account can no longer write. `0400` is a lock
    /// file it can only read; `0000` stands in for one another account owns.
    fn sealed(self, mode: u32) -> Self {
        set_mode(&self.lock(), mode);
        set_mode(self.0.path(), 0o555);
        self
    }

    /// A writer's handle on the lock file, opened while it could still be written.
    fn writer(&self) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.lock())
            .expect("open the lock file as a writer")
    }
}

/// What a writer does to take the lock, without waiting.
fn writer_takes(writer: &File) -> bool {
    flock(writer, FlockOperation::NonBlockingLockExclusive).is_ok()
}

/// Permission bits do not bind root, so a row that relies on them proves nothing there.
fn root() -> bool {
    rustix::process::geteuid().is_root()
}

fn loads(outcome: &ReaderLock) -> bool {
    !matches!(outcome, ReaderLock::Skip(_))
}

fn told(outcome: &ReaderLock) -> &str {
    match outcome {
        ReaderLock::Skip(why) => why,
        _ => "it may load",
    }
}

/// A start, through its second check, and both kinds of reload accept `config`.
async fn starts_and_reloads(row: &str, config: &Path) {
    let session = prepare_start_within(config, LONG)
        .await
        .unwrap_or_else(|error| panic!("{row}: the start must go on, got {error:?}"));
    assert_eq!(
        finish_start(session, None).await,
        Ok(()),
        "{row}: the start's second check"
    );
    for (kind, outcome) in [
        ("reload", reader_lock(config, Instant::now() + LONG).await),
        (
            "audited reload",
            reader_lock_deferred(config, Instant::now() + LONG).await,
        ),
    ] {
        assert!(loads(&outcome), "{row}: {kind}: {}", told(&outcome));
    }
}

/// A start refuses `config` as unproven, and a reload skips it.
async fn refused(row: &str, config: &Path) {
    let start = prepare_start_within(config, SHORT).await;
    assert_eq!(
        start.err(),
        Some(StartError::ArtifactCheckFailed),
        "{row}: the start"
    );
    let outcome = reader_lock(config, Instant::now() + SHORT).await;
    assert!(!loads(&outcome), "{row}: the reload must skip");
}

#[tokio::test]
async fn a_lock_file_it_can_only_read_stops_neither_start_nor_reload() {
    if root() {
        return;
    }
    let folder = Folder::new().sealed(0o400);
    starts_and_reloads("read-only lock file", &folder.config()).await;
}

#[tokio::test]
async fn a_lock_file_it_cannot_read_stops_neither_start_nor_reload() {
    if root() {
        return;
    }
    let folder = Folder::new().sealed(0o000);
    starts_and_reloads("unreadable lock file", &folder.config()).await;
}

#[tokio::test]
async fn a_writer_at_work_is_waited_for_and_never_read_past() {
    if root() {
        return;
    }
    let folder = Folder::new();
    let writer = folder.writer();
    assert!(writer_takes(&writer), "premise: the writer holds the lock");
    let folder = folder.sealed(0o400);
    let config = folder.config();

    let start = prepare_start_within(&config, SHORT).await;
    assert_eq!(
        start.err(),
        Some(StartError::Busy),
        "a start while it is held"
    );
    let outcome = reader_lock(&config, Instant::now() + SHORT).await;
    assert!(
        told(&outcome).contains("another writer holds the lock"),
        "a reload while it is held: {}",
        told(&outcome)
    );

    // Three attempts: the normal lock, the shared one, and its first retry.
    let lock = lock_path(&resolved(&config));
    let retried = lock_attempts(&lock) + 3;
    let start = prepare_start_within(&config, LONG);
    tokio::pin!(start);
    let early = tokio::select! {
        biased;
        done = &mut start => Some(done),
        () = async {
            while lock_attempts(&lock) < retried {
                tokio::task::yield_now().await;
            }
        } => None,
    };
    assert!(early.is_none(), "ended while the lock was held: {early:?}");
    drop(writer);
    let start = start.await;
    assert!(start.is_ok(), "a start once it is free: {start:?}");
}

#[tokio::test]
async fn a_writer_is_kept_out_while_a_start_or_a_reload_reads() {
    if root() {
        return;
    }
    let folder = Folder::new();
    let writer = folder.writer();
    let folder = folder.sealed(0o400);
    let config = folder.config();

    let session = prepare_start_within(&config, LONG).await.expect("a start");
    assert!(!writer_takes(&writer), "a writer during the start");
    assert_eq!(finish_start(session, None).await, Ok(()));

    let outcome = reader_lock(&config, Instant::now() + LONG).await;
    assert!(loads(&outcome), "{}", told(&outcome));
    assert!(!writer_takes(&writer), "a writer during the reload");
    drop(outcome);
    assert!(writer_takes(&writer), "a writer once both are done");
}

#[tokio::test]
async fn what_a_dead_writer_left_still_refuses_beside_a_lock_file() {
    if root() {
        return;
    }
    for left in [
        ".gateway.yaml.replace-journal",
        "gateway.yaml.abandoned",
        "gateway.yaml.abandoned.retired",
    ] {
        for mode in [0o400, 0o000] {
            let folder = Folder::new();
            write_owner_only(folder.0.path().join(left), "left").expect("leftover");
            let folder = folder.sealed(mode);
            refused(&format!("{left}, lock file {mode:o}"), &folder.config()).await;
        }
    }
}

#[tokio::test]
async fn a_folder_it_can_write_still_needs_the_lock() {
    if root() {
        return;
    }
    let folder = Folder::new();
    set_mode(&folder.lock(), 0o000);
    refused("writable folder", &folder.config()).await;
}

#[tokio::test]
async fn only_a_regular_file_counts_as_the_lock_file() {
    if root() {
        return;
    }
    let linked = Folder::new();
    let elsewhere = linked.0.path().join("elsewhere");
    std::fs::rename(linked.lock(), &elsewhere).expect("move the lock file");
    std::os::unix::fs::symlink(&elsewhere, linked.lock()).expect("symlink");
    set_mode(linked.0.path(), 0o555);
    refused("a link", &linked.config()).await;

    for mode in [0o500, 0o000] {
        let folder = Folder::new();
        std::fs::remove_file(folder.lock()).expect("remove the lock file");
        std::fs::create_dir(folder.lock()).expect("a folder in its place");
        let folder = folder.sealed(mode);
        refused(&format!("a folder, {mode:o}"), &folder.config()).await;
    }
}

/// Opening a pipe for reading waits for a writer unless the open says not to.
#[tokio::test]
async fn a_named_pipe_as_the_lock_file_is_refused_without_hanging() {
    if root() {
        return;
    }
    for mode in [0o600, 0o400, 0o000] {
        let folder = Folder::new();
        std::fs::remove_file(folder.lock()).expect("remove the lock file");
        crate::test_fifo::make_fifo(&folder.lock());
        let folder = folder.sealed(mode);
        let row = format!("a named pipe, {mode:o}");
        tokio::time::timeout(LONG, refused(&row, &folder.config()))
            .await
            .unwrap_or_else(|_| panic!("{row}: hung"));
    }
}

/// The service's own case: the folder is mounted read-only for this process. The row runs itself
/// again in a private mount namespace, where it may make that mount.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_read_only_mount_with_a_lock_file_starts_and_reloads() {
    const DIR: &str = "MCP_GW_TEST_READ_ONLY_MOUNT";
    const DONE: &str = "read-only mount child ok";
    const MOUNT: &str = r#"mount --bind "$1" "$1" && mount -o remount,bind,ro "$1" && echo mounted \
        && exec "$2" --exact "$3" --nocapture"#;
    if let Some(dir) = std::env::var_os(DIR) {
        let dir = PathBuf::from(dir);
        let made = File::create(dir.join("probe")).expect_err("premise: the mount is read-only");
        assert_eq!(made.kind(), std::io::ErrorKind::ReadOnlyFilesystem);
        starts_and_reloads("read-only mount", &dir.join("gateway.yaml")).await;
        println!("{DONE}");
        return;
    }
    let folder = Folder::new();
    let (_, module) = module_path!().split_once("::").expect("a module path");
    let out = std::process::Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount"])
        .args(["sh", "-c", MOUNT, "sh"])
        .arg(folder.0.path())
        .arg(std::env::current_exe().expect("this test binary"))
        .arg(format!(
            "{module}::a_read_only_mount_with_a_lock_file_starts_and_reloads"
        ))
        .env(DIR, folder.0.path())
        .output();
    let (ok, stdout, stderr) = match out {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(error) => (false, String::new(), error.to_string()),
    };
    if !stdout.contains("mounted") {
        // CI allows private mounts and says so with this variable: there, no mount is a failure.
        assert!(
            std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_none(),
            "no private read-only mount: {stderr}"
        );
        eprintln!("skipped: no private read-only mount: {stderr}");
        return;
    }
    assert!(ok && stdout.contains(DONE), "{stdout}\n{stderr}");
}
