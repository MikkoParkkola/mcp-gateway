// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Placement and observation of the lock on disk (unix: links, FIFOs, modes).
//! Rows T22, T22c, T29, T50, P4 and the Missing/Present basics.

use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::lock_place::{Misplaced, Observed, Unreadable, lock_path, observe};

pub(super) const HEX: &str = "3f1c0a9be1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d5e4f30211203948576";

pub(super) fn lock_text(path: &str, name: &str) -> String {
    format!(
        "version: 1\nroots:\n  \"/caps\":\n    \"{path}\": {{sha256: \"{HEX}\", name: {name}}}\n"
    )
}

/// A config directory holding `gateway.yaml`; returns (dir, config path).
pub(super) fn config_dir() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("gateway.yaml");
    std::fs::write(&config, "server:\n  port: 1\n").unwrap();
    (dir, config)
}

pub(super) fn present_paths(observed: &Observed) -> Vec<String> {
    match observed {
        Observed::Present(lock) => lock.paths(),
        other => panic!("expected a lock, got {other:?}"),
    }
}

#[test]
fn a_missing_lock_is_missing() {
    let (_dir, config) = config_dir();
    assert_eq!(observe(&config, &[]), Observed::Missing);
}

#[test]
fn a_plain_lock_beside_the_config_is_present() {
    let (dir, config) = config_dir();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    assert_eq!(lock_path(&config), dir.path().join("capabilities.lock"));
    assert_eq!(present_paths(&observe(&config, &[])), ["a.yaml"]);
}

/// T22 (LOCK.2): a `ConfigMap` projection (the lock links to `..data/...`, which
/// links to a `..2026_a` generation) is enforced.
#[cfg(unix)]
#[test]
fn a_configmap_projection_is_read() {
    let (dir, config) = config_dir();
    project(dir.path(), "..2026_a", &lock_text("a.yaml", "a"));
    assert_eq!(present_paths(&observe(&config, &[])), ["a.yaml"]);
}

/// Lay out a projection: `..<gen>/capabilities.lock`, `..data -> ..<gen>`,
/// `capabilities.lock -> ..data/capabilities.lock`.
#[cfg(unix)]
pub(super) fn project(dir: &Path, generation: &str, text: &str) {
    let gen_dir = dir.join(generation);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(gen_dir.join("capabilities.lock"), text).unwrap();
    swap_data(dir, generation);
    let link = dir.join("capabilities.lock");
    if std::fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink("..data/capabilities.lock", &link).unwrap();
    }
}

/// Atomically point `..data` at `generation`, as the kubelet does.
#[cfg(unix)]
pub(super) fn swap_data(dir: &Path, generation: &str) {
    let tmp = dir.join("..data_tmp");
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(generation, &tmp).unwrap();
    std::fs::rename(&tmp, dir.join("..data")).unwrap();
}

/// T22c (LOCK.2): a link out of the config directory is misplaced.
#[cfg(unix)]
#[test]
fn a_link_out_of_the_config_dir_is_misplaced() {
    let (dir, config) = config_dir();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("l"), lock_text("a.yaml", "a")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("l"), lock_path(&config)).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::OutsideDir)
    );
    drop(dir);
}

/// T29 (LOCK.3), filesystem-root shape: a config directly under `/` puts the
/// lock at `/capabilities.lock`; that is a derived path like any other, and
/// reading it never panics or reports it misplaced. (A real root-owned file
/// cannot be built in a unit test; the read-only directory row below covers
/// the unwritable half.)
#[test]
fn a_config_at_the_filesystem_root_derives_a_lock_at_the_root() {
    assert_eq!(
        lock_path(Path::new("/gateway.yaml")),
        Path::new("/capabilities.lock")
    );
    assert!(matches!(
        observe(Path::new("/gateway.yaml"), &[]),
        Observed::Missing | Observed::Present(_)
    ));
}

/// T29 (LOCK.3): a read-only lock in a directory the gateway cannot write is
/// enforced, and reading it changes nothing.
#[cfg(unix)]
#[test]
fn a_read_only_lock_in_a_read_only_dir_is_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, config) = config_dir();
    let lock = lock_path(&config);
    std::fs::write(&lock, lock_text("a.yaml", "a")).unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let before = std::fs::read(&lock).unwrap();
    let seen = observe(&config, &[]);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(present_paths(&seen), ["a.yaml"]);
    assert_eq!(std::fs::read(&lock).unwrap(), before);
}

/// T50 (LOCK.5): one byte over 4 MiB is unreadable; exactly 4 MiB is read.
#[test]
fn an_oversized_lock_is_unreadable() {
    let (_dir, config) = config_dir();
    let mut text = lock_text("a.yaml", "a");
    // The limit as specified (4 MiB), not read back from the implementation.
    let pad = 4_194_304 - text.len() - 1;
    text.push_str(&"#".repeat(pad));
    text.push('\n');
    std::fs::write(lock_path(&config), &text).unwrap();
    assert_eq!(present_paths(&observe(&config, &[])), ["a.yaml"]);
    text.push('#');
    std::fs::write(lock_path(&config), &text).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Unreadable(Unreadable::TooLarge)
    );
}

#[test]
fn an_unparseable_lock_is_unreadable_with_the_parse_error() {
    let (_dir, config) = config_dir();
    std::fs::write(lock_path(&config), "version: 1\nroots: [").unwrap();
    assert!(matches!(
        observe(&config, &[]),
        Observed::Unreadable(Unreadable::Parse(_))
    ));
}

/// P4: a FIFO named like the lock never blocks the read.
#[cfg(unix)]
#[test]
fn a_fifo_lock_is_not_regular_and_does_not_block() {
    let (_dir, config) = config_dir();
    let fifo = lock_path(&config);
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let (path, held) = (config.clone(), fifo.clone());
    std::thread::spawn(move || tx.send(observe(&path, &[])));
    let seen = rx.recv_timeout(crate::test_wait::HANG_BOUND);
    // Release a reader parked in a blocking open, so a red run ends.
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&held);
    }
    assert_eq!(
        seen.expect("the read returns within the hang bound"),
        Observed::Unreadable(Unreadable::NotRegular)
    );
}
