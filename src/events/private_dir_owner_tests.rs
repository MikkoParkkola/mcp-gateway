// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A private directory is judged by owner before its mode is touched: another
//! account's directory is refused and keeps its mode.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::create_private_dir;
use crate::secret_store::TEST_OWNER;

/// Runs `f` with the expected owner set to an account that is not this one.
fn as_other<T>(f: impl FnOnce() -> T) -> T {
    let other = rustix::process::geteuid().as_raw().wrapping_add(1);
    TEST_OWNER.with(|owner| owner.set(Some(other)));
    let out = f();
    TEST_OWNER.with(|owner| owner.set(None));
    out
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
    let real = dir_with_mode(root.path(), 0o700);
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(create_private_dir(&link).is_err(), "a link is not followed");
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
