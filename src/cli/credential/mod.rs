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
mod login;
#[cfg(feature = "webui")]
pub(crate) use login::{PreviousKey, login, select_backend};
mod logout;
#[cfg(feature = "webui")]
pub(crate) use logout::{Logged, logout};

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

/// Why a store call failed. Names a reason, never a key. A failure after the
/// change on disk (a folder sync after the replace or the remove) can leave
/// that change in place with its durability unknown; see [`write_secret`].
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
    /// A directory above the root that another account could rewrite: the
    /// directory, and why, so the user can fix the layout. Unix only: Windows
    /// judges the root's own access and holds it open instead.
    #[cfg(unix)]
    Ancestry {
        path: std::path::PathBuf,
        why: &'static str,
    },
    /// A profile name over the longest one a login can store: the limit and
    /// the name's length, both in bytes.
    NameTooLong { limit: usize, got: usize },
    /// The OS failed: the operation and its reason.
    Failed(String),
}

/// The store a save goes to. `pinned` is the store a profile already names:
/// it is used as it is or the call fails, so a saved key never moves to a
/// weaker store. Without one, `choice` decides, and `auto` takes files only
/// when no keychain answers.
pub(crate) fn resolve_backend(
    choice: SecretStoreChoice,
    pinned: Option<StoreKind>,
    os: Option<&dyn SecretStore>,
) -> Result<Resolved, StoreError> {
    let resolved = |kind, fell_back| Ok(Resolved { kind, fell_back });
    match (pinned, choice) {
        (Some(StoreKind::Files), _) | (None, SecretStoreChoice::Files) => {
            resolved(StoreKind::Files, false)
        }
        (Some(StoreKind::Keychain), _) | (None, SecretStoreChoice::Keychain) => {
            answering(os)?;
            resolved(StoreKind::Keychain, false)
        }
        (None, SecretStoreChoice::Auto) => match os {
            Some(store) if store.probe().is_ok() => resolved(StoreKind::Keychain, false),
            _ => resolved(StoreKind::Files, true),
        },
    }
}

/// The keychain answers its probe; anything else is `Unavailable`, so a
/// caller never reads a failed probe as permission to use files.
fn answering(os: Option<&dyn SecretStore>) -> Result<(), StoreError> {
    let store = os
        .ok_or_else(|| StoreError::Unavailable("this platform has no keychain store".to_owned()))?;
    store.probe().map_err(|error| match error {
        StoreError::Unavailable(_) => error,
        other => StoreError::Unavailable(other.reason()),
    })
}

/// `value` fits under `limit`, or the refusal names the store's limit.
fn fits(value: &[u8], limit: usize, store: StoreKind) -> Result<(), CredentialError> {
    if value.len() > limit {
        return Err(CredentialError::Store(StoreError::TooLarge {
            limit,
            store,
        }));
    }
    Ok(())
}

/// Saves `value` as `entry`, durably. An error before the replace leaves
/// nothing saved; a folder sync failing after it, or a keychain call that
/// timed out (`StoreError::TimedOut`), can leave the new value in place with
/// its durability unknown, so a caller treats those as "maybe saved" and reads
/// before it assumes absence. The bound is
/// [`MAX_BYTES`], or the keychain's own limit when that is lower; a key over
/// it is refused, never moved to another store.
pub(crate) fn write_secret(
    backend: Backend<'_>,
    entry: &str,
    value: &[u8],
) -> Result<(), CredentialError> {
    if value.is_empty() {
        return Err(CredentialError::Store(StoreError::Empty));
    }
    match backend {
        Backend::Keychain { store, .. } => {
            fits(value, store.limit().min(MAX_BYTES), StoreKind::Keychain)?;
            store
                .create(entry, value)
                .map(drop)
                .map_err(CredentialError::Store)
        }
        Backend::Files { root } => {
            fits(value, MAX_BYTES, StoreKind::Files)?;
            files::write_entry(root, entry, value)
        }
    }
}

/// The exact bytes saved as `entry`, refused over [`MAX_BYTES`].
pub(crate) fn read_secret(
    backend: Backend<'_>,
    entry: &str,
) -> Result<WipedBytes, CredentialError> {
    match backend {
        Backend::Keychain { read, .. } => read_keychain(read, entry),
        Backend::Files { root } => files::read_entry(root, entry).map(WipedBytes::new),
    }
}

/// The exact bytes the keychain holds as `entry`, refused over [`MAX_BYTES`].
fn read_keychain(read: &dyn KeychainRead, entry: &str) -> Result<WipedBytes, CredentialError> {
    match read.read(entry) {
        Ok(bytes) if bytes.expose_bytes().len() > MAX_BYTES => {
            Err(CredentialError::Refused("over the size bound"))
        }
        Ok(bytes) => Ok(bytes),
        Err(KeychainError::Missing) => Err(CredentialError::Missing),
        Err(error) => Err(CredentialError::Keychain(error)),
    }
}

/// Removes `entry`; an entry already absent counts as removed.
pub(crate) fn delete_secret(backend: Backend<'_>, entry: &str) -> Result<(), CredentialError> {
    match backend {
        Backend::Keychain { store, .. } => store.delete(entry).map_err(CredentialError::Store),
        Backend::Files { root } => files::delete_entry(root, entry),
    }
}

/// A profile as its file holds it: exactly these three fields.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    origin: String,
    entry: String,
    backend: String,
}

/// Replaces the profile `name` under `root`, durably. A profile too long to
/// read back is refused before anything is written.
pub(crate) fn write_profile(
    root: &Path,
    name: &str,
    profile: &Profile,
) -> Result<(), CredentialError> {
    let stored = Stored {
        origin: profile.origin.clone(),
        entry: profile.entry.clone(),
        backend: profile.backend.as_str().to_owned(),
    };
    let bytes = serde_json::to_vec(&stored)
        .map_err(|e| CredentialError::Failed(format!("encode the profile: {e}")))?;
    if bytes.len() > MAX_BYTES {
        return Err(CredentialError::Refused("profile over the size bound"));
    }
    files::write_profile(root, name, &bytes)
}

/// The profile `name` under `root`; `None` only when there is none. A file
/// that cannot be read as a profile is an error, never `None`.
pub(crate) fn read_profile(root: &Path, name: &str) -> Result<Option<Profile>, CredentialError> {
    let Some(bytes) = files::read_profile(root, name)? else {
        return Ok(None);
    };
    let stored: Stored =
        serde_json::from_slice(&bytes).map_err(|_| CredentialError::Refused("not a profile"))?;
    let backend = match stored.backend.as_str() {
        "keychain" => StoreKind::Keychain,
        "files" => StoreKind::Files,
        _ => return Err(CredentialError::Refused("not a profile")),
    };
    Ok(Some(Profile {
        origin: stored.origin,
        entry: stored.entry,
        backend,
    }))
}

/// What profile `name` under `root` offers a request to `origin`.
#[cfg(feature = "webui")]
pub(crate) enum Saved {
    /// No such profile (nor a root holding one).
    None,
    /// The profile records something that is not a scheme, host and port.
    NotAnOrigin,
    /// The profile is for this other origin; its key was not read.
    OtherOrigin(String),
    /// The profile is for `origin`: its key, exactly as saved.
    Secret(WipedBytes),
}

/// Profile `name`'s key, only when the profile was saved for `origin` (a tuple
/// origin): any other origin, or a stored value that is none, is answered
/// before the key is read. `keychain` reads a keychain profile's key.
#[cfg(feature = "webui")]
pub(crate) fn saved_secret(
    root: &Path,
    name: &str,
    origin: &url::Origin,
    keychain: &dyn KeychainRead,
) -> Result<Saved, CredentialError> {
    let Some(profile) = read_profile(root, name)? else {
        return Ok(Saved::None);
    };
    let stored = match url::Url::parse(&profile.origin).map(|url| url.origin()) {
        Ok(stored) if stored.is_tuple() => stored,
        _ => return Ok(Saved::NotAnOrigin),
    };
    if &stored != origin {
        return Ok(Saved::OtherOrigin(stored.ascii_serialization()));
    }
    let secret = match profile.backend {
        StoreKind::Keychain => read_keychain(keychain, &profile.entry)?,
        StoreKind::Files => read_secret(Backend::Files { root }, &profile.entry)?,
    };
    Ok(Saved::Secret(secret))
}

#[cfg(all(test, unix))]
thread_local! {
    static FOREIGN_FOR_TEST: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
thread_local! {
    static AFTER_ROOT_JUDGED_FOR_TEST: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

// Test-only: a path the owner check reads as root's (a real root-owned folder
// needs root to make), and the folders a save synced, in order.
#[cfg(all(test, unix))]
thread_local! {
    static ROOT_OWNED_FOR_TEST: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static SYNCED_FOR_TEST: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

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
mod custody_tests;

#[cfg(tp1)]
#[cfg(test)]
mod select_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_proof_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_overlap_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_replace_fail_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_replace_tests;

#[cfg(tp1)]
#[cfg(test)]
mod login_sweep_tests;

#[cfg(tp1)]
#[cfg(test)]
mod logout_tests;

// Test-only: a login or a recovery calls this at each step it reaches; when
// the hook answers true the call returns there, as if the process had died.
#[cfg(test)]
type StepHook = Option<Box<dyn Fn(login::Step) -> bool>>;

#[cfg(test)]
thread_local! {
    static AT_STEP_FOR_TEST: std::cell::RefCell<StepHook> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(tp1)]
#[cfg(all(test, windows))]
mod windows_tests;

// Test-only hook for fold 2: a write that found no root calls it just before
// making one, so a row can put a link (or anything else) at that path inside
// the gap and prove the exclusive create refuses it without touching its target.
#[cfg(all(test, unix))]
thread_local! {
    static BEFORE_ROOT_CREATE_FOR_TEST: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}
