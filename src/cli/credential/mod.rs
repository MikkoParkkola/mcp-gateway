// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the CLI keeps a pasted key: the OS keychain, or an owner-only file
//! under a root the caller names, and the profile that records which one and
//! under what entry. A profile names the key's place, never the key; a key is
//! held only as [`WipedBytes`] and never longer than one call.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the CLI login, a later step, calls the store")
)]

mod files;

use std::path::Path;

use crate::config::SecretStoreChoice;
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::secret_store::{SecretStore, StoreError, StoreKind};
use crate::wiped_bytes::WipedBytes;

/// The largest key the CLI takes, stores or reads back, and the largest
/// profile file it reads, in bytes. The one definition every reader and
/// writer uses; a store with a lower limit of its own applies that too.
pub(crate) const MAX_BYTES: usize = 4096;

/// What a profile records: the gateway, the entry the key is under, and the
/// store chosen when the key was saved. Never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    pub(crate) origin: String,
    pub(crate) entry: String,
    pub(crate) backend: StoreKind,
}

/// The store a save goes to, and whether `auto` took files because no
/// keychain answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub(crate) kind: StoreKind,
    pub(crate) fell_back: bool,
}

/// Where a key lives: the OS keychain, written through `store` and read
/// through `read`, or owner-only files under `root`.
#[derive(Clone, Copy)]
pub(crate) enum Backend<'a> {
    Keychain {
        store: &'a dyn SecretStore,
        read: &'a dyn KeychainRead,
    },
    Files {
        root: &'a Path,
    },
}

/// Why a store call did nothing. Names a reason, never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CredentialError {
    /// No such entry or profile.
    Missing,
    /// The secret store refused or failed a write, a delete or a choice.
    Store(StoreError),
    /// The keychain refused a read.
    Keychain(KeychainError),
    /// A file or directory broke a custody rule: which one, never a value.
    Refused(&'static str),
    /// The OS failed: the operation and its reason.
    Failed(String),
}

/// The store a save goes to. `pinned` is the store a profile already names:
/// it is used as it is or the call fails, so a saved key never moves to a
/// weaker store. Without one, `choice` decides, and `auto` takes files only
/// when no keychain answers.
pub(crate) fn resolve_backend(
    choice: SecretStoreChoice,
    _pinned: Option<StoreKind>,
    os: Option<&dyn SecretStore>,
) -> Result<Resolved, StoreError> {
    let files = |fell_back| {
        Ok(Resolved {
            kind: StoreKind::Files,
            fell_back,
        })
    };
    let keychain = Ok(Resolved {
        kind: StoreKind::Keychain,
        fell_back: false,
    });
    match (choice, os) {
        (SecretStoreChoice::Files, _) => files(false),
        (SecretStoreChoice::Keychain, None) => Err(StoreError::Unavailable(
            "this platform has no keychain store".to_owned(),
        )),
        (SecretStoreChoice::Keychain, Some(_)) => keychain,
        (SecretStoreChoice::Auto, None) => files(true),
        (SecretStoreChoice::Auto, Some(store)) => match store.probe() {
            Ok(()) => keychain,
            Err(_) => files(true),
        },
    }
}

fn not_built() -> CredentialError {
    CredentialError::Store(StoreError::Unavailable("not built".to_owned()))
}

/// Saves `value` as `entry`, durably, or saves nothing.
pub(crate) fn write_secret(
    _backend: Backend<'_>,
    _entry: &str,
    _value: &[u8],
) -> Result<(), CredentialError> {
    Err(not_built())
}

/// The exact bytes saved as `entry`.
pub(crate) fn read_secret(
    _backend: Backend<'_>,
    _entry: &str,
) -> Result<WipedBytes, CredentialError> {
    Err(not_built())
}

/// Removes `entry`; an entry already absent counts as removed.
pub(crate) fn delete_secret(_backend: Backend<'_>, _entry: &str) -> Result<(), CredentialError> {
    Err(not_built())
}

/// Replaces the profile `name` under `root`, durably.
pub(crate) fn write_profile(
    _root: &Path,
    _name: &str,
    _profile: &Profile,
) -> Result<(), CredentialError> {
    Err(not_built())
}

/// The profile `name` under `root`; `None` only when there is none. A file
/// that cannot be read as a profile is an error, never `None`.
pub(crate) fn read_profile(_root: &Path, _name: &str) -> Result<Option<Profile>, CredentialError> {
    Ok(None)
}

/// A row's stand-in for the user this process runs as, so a directory can
/// look owned by someone else without root.
#[cfg(all(test, unix))]
thread_local! {
    static OWNER_FOR_TEST: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(tp1)]
#[cfg(test)]
mod test_vault;

#[cfg(tp1)]
#[cfg(test)]
mod store_tests;

#[cfg(tp1)]
#[cfg(test)]
mod crash_tests;

#[cfg(tp1)]
#[cfg(test)]
mod select_tests;

#[cfg(tp1)]
#[cfg(all(test, windows))]
mod windows_tests;
