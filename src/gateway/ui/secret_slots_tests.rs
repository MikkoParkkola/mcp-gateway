// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which vault lock a UI write takes in a test build: its own, beside its
//! config, only for a files write on a files config.

use super::own_lock;
use crate::config::SecretStoreChoice::{Auto, Files, Keychain};

/// Two rows' configs, two lock files, each inside its own row's directory.
#[test]
fn two_rows_lock_in_their_own_directories() {
    let (a, b) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let lock_a = own_lock(a.path(), Files, Files);
    let lock_b = own_lock(b.path(), Files, Files);
    assert_eq!(lock_a, Some(a.path().join("vault.lock")));
    assert_eq!(lock_b, Some(b.path().join("vault.lock")));
    assert_ne!(lock_a, lock_b);
}

/// Only a files write on a files config gets its own lock. A config on auto or
/// the keychain (whatever the write targets), and a keychain write on a files
/// config (a keychain delete), keep the per-user lock.
#[test]
fn only_a_files_write_on_a_files_config_gets_its_own_lock() {
    let dir = tempfile::tempdir().expect("dir");
    assert_eq!(
        own_lock(dir.path(), Files, Files),
        Some(dir.path().join("vault.lock"))
    );
    for (store, target) in [
        (Auto, Auto),
        (Keychain, Keychain),
        (Files, Keychain),
        (Auto, Files),
        (Keychain, Files),
    ] {
        assert_eq!(
            own_lock(dir.path(), store, target),
            None,
            "config {store:?}, write into {target:?}"
        );
    }
}
