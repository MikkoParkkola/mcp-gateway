// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The task store judges its directory by owner as well as mode: another
//! account's directory is refused and keeps its mode.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::StoreError;
use super::platform::{create_private_dir, judge_store_dir};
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
    let dir = root.join("tasks");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    dir
}

#[test]
fn judge_store_dir_refuses_another_accounts_directory() {
    let root = tempfile::tempdir().unwrap();
    let dir = dir_with_mode(root.path(), 0o700);
    assert_eq!(
        as_other(|| judge_store_dir(&dir)).err(),
        Some(StoreError::UnsafeStore)
    );
}

#[test]
fn create_private_dir_refuses_another_accounts_directory_with_its_mode_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let dir = dir_with_mode(root.path(), 0o755);
    assert!(as_other(|| create_private_dir(&dir)).is_err());
    assert_eq!(mode(&dir), 0o755, "refused before any chmod");
}

#[test]
fn this_accounts_directory_is_created_and_accepted() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("tasks");
    create_private_dir(&dir).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert!(judge_store_dir(&dir).is_ok());
}
