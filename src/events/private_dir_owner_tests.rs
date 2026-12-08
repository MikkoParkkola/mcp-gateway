// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A private directory is judged by owner before its mode is touched: another
//! account's directory is refused and keeps its mode.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::create_private_dir;
use crate::secret_store::TEST_OWNER;

/// Runs `f` with the expected owner set to an account that is not this one.
/// Reset on drop, so a panicking row cannot leak the stand-in.
fn as_other<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_OWNER.with(|owner| owner.set(None));
        }
    }
    let other = rustix::process::geteuid().as_raw().wrapping_add(1);
    TEST_OWNER.with(|owner| owner.set(Some(other)));
    let _reset = Reset;
    f()
}

fn mode(dir: &Path) -> u32 {
    std::fs::symlink_metadata(dir).unwrap().mode() & 0o7777
}

fn dir_with_mode(root: &Path, mode: u32) -> std::path::PathBuf {
    let dir = root.join("events");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    dir
}

/// Makes its directory 0700 again when dropped, panic included, so a row
/// that locked one leaves nothing the temp dir's cleanup cannot remove.
struct Reopen(std::path::PathBuf);

impl Drop for Reopen {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn another_accounts_directory_is_refused_with_its_mode_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let dir = dir_with_mode(root.path(), 0o755);
    let error = as_other(|| create_private_dir(&dir)).expect_err("another account's directory");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(mode(&dir), 0o755, "refused before any chmod");
}

#[test]
fn a_symlink_at_the_last_component_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let real = dir_with_mode(root.path(), 0o755);
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(create_private_dir(&link).is_err(), "a link is not followed");
    assert_eq!(mode(&real), 0o755, "the link's target is untouched");
    assert_eq!(
        std::fs::read_dir(&real).unwrap().count(),
        0,
        "nothing made through it"
    );
}

#[test]
fn this_accounts_directory_is_made_owner_only() {
    let root = tempfile::tempdir().unwrap();
    let existing = dir_with_mode(root.path(), 0o755);
    create_private_dir(&existing).unwrap();
    assert_eq!(mode(&existing), 0o700);
    let fresh = root.path().join("a/b");
    create_private_dir(&fresh).unwrap();
    assert_eq!(mode(&fresh), 0o700);
}

/// A regular file at the path is refused as not a directory, and left as it
/// was.
#[test]
fn a_regular_file_at_the_path_is_refused_as_not_a_directory() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("events");
    std::fs::write(&file, b"kept").unwrap();
    let error = create_private_dir(&file).expect_err("a regular file is not a directory");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "refused as not a directory: {error}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");
}

#[test]
fn a_trailing_slash_or_dot_does_not_follow_a_link() {
    let root = tempfile::tempdir().unwrap();
    let real = dir_with_mode(root.path(), 0o755);
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for suffix in ["/", "/.", "/./"] {
        let shown = std::format!("{}{suffix}", link.display());
        assert!(
            create_private_dir(Path::new(&shown)).is_err(),
            "{shown}: a link reached through a trailing / or /. is refused"
        );
        assert_eq!(
            mode(&real),
            0o755,
            "{shown}: the link's target is untouched"
        );
    }
}

/// Linux: an owned directory its owner cannot read (0300) is repaired
/// through an `O_PATH` handle, not refused.
#[cfg(target_os = "linux")]
#[test]
fn an_owned_unreadable_directory_is_repaired() {
    let root = tempfile::tempdir().unwrap();
    let dir = dir_with_mode(root.path(), 0o300);
    let _reopen = Reopen(dir.clone());
    create_private_dir(&dir).expect("an owned 0300 directory is repaired, not refused");
    assert_eq!(mode(&dir), 0o700);
}

/// Linux: the repair judges the owner first; another account's unreadable
/// directory is refused and keeps its mode.
#[cfg(target_os = "linux")]
#[test]
fn another_accounts_unreadable_directory_keeps_its_mode() {
    let root = tempfile::tempdir().unwrap();
    let dir = dir_with_mode(root.path(), 0o300);
    let _reopen = Reopen(dir.clone());
    let refused = as_other(|| create_private_dir(&dir));
    assert!(
        refused.is_err(),
        "another account's 0300 directory is refused"
    );
    assert_eq!(mode(&dir), 0o300, "refused before any chmod");
}

/// A refused seen directory is neither read nor written: the id is held in
/// memory only.
#[test]
fn a_refused_seen_directory_is_neither_loaded_nor_written() {
    use crate::events::dedupe::Seen;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("seen");
    let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    assert!(Seen::new(dir.clone(), 8).first_sighting("r", "k", now));
    let record = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let before = std::fs::read(&record).unwrap();
    let later = now + crate::duration_bound::delta!(minutes, 1);
    let seen = Seen::new(dir.clone(), 8);
    assert!(
        as_other(|| seen.first_sighting("r", "k", later)),
        "the refused directory's record was not loaded"
    );
    assert_eq!(std::fs::read(&record).unwrap(), before, "nothing written");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

/// Only a final refusal is remembered: a seen directory that failed with a
/// passing I/O error (its parent briefly unsearchable) is retried, and the
/// next id persists once the error clears.
#[test]
fn a_passing_io_error_is_retried_not_remembered() {
    // Root searches a 0000 directory anyway, so the error cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("p");
    std::fs::create_dir(&parent).unwrap();
    let dir = parent.join("seen");
    let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let seen = crate::events::dedupe::Seen::new(dir.clone(), 8);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
    let reopen = Reopen(parent.clone());
    assert!(seen.first_sighting("r", "a", now), "kept in memory");
    drop(reopen);
    assert!(!dir.exists(), "the failing call made nothing");
    assert!(seen.first_sighting("r", "b", now));
    assert_eq!(
        std::fs::read_dir(&dir)
            .expect("the directory is made once the error clears")
            .count(),
        1,
        "the id after the error cleared persists"
    );
}
