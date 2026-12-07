// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login that a crash at any step leaves whole or as it was: the next login
//! finds the complete new profile with exactly the key it names, or the
//! profile from before the login. Nothing is ever deleted that this protocol
//! cannot prove it created for this profile; anything it cannot prove stays
//! and is reported. A leftover is acceptable, a wrong delete is not.
//!
//! Every login picks a fresh entry name with 128 random bits, never reused, so
//! a late call from an earlier login can only touch that login's own entry.
//! Every login and recovery of a profile holds that profile's lock from before
//! its intent is written until after it is cleared. The order: intent, key,
//! `created` mark, profile (activation), scratch removed, intent cleared. The
//! previous key stays: retiring it is not this protocol's job.
//!
//! Stated residuals, none of them a wrong delete: a keychain create that timed
//! out, or that returned before its `created` mark was written, may leave an
//! entry no profile names, reported for cleanup; an ownership check that cannot
//! decide keeps the intent (and the scratch) until a later run decides it.

use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    Backend, CredentialError, MAX_BYTES, Profile, delete_secret, files, read_profile, read_secret,
    write_profile, write_secret,
};
use crate::fs_lock::ExclusiveFileLock;
use crate::secret_store::{StoreError, StoreKind};

/// The points a login or a recovery passes, in order; a row stops a call at
/// one to stand for a crash there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Locked,
    Intended,
    ScratchWritten,
    SecretWritten,
    Marked,
    Activated,
    ScratchRemoved,
    Cleared,
    RecoveryDeletedEntry,
}

/// How often a login waiting for a lock tries again.
const POLL: Duration = Duration::from_millis(25);

/// The longest profile name: a keychain entry `<id>.<name>.<r>` (two 32-hex
/// parts and two dots) must stay within the store's 200-byte name rule.
pub(crate) const MAX_PROFILE_NAME: usize = 200 - 32 - 1 - 32 - 1;

/// A login in flight, as its intent file holds it: the new profile, the
/// entry the profile named before it (kept, never deleted), and whether the
/// key's create returned Ok (`created`), the only proof a keychain rollback
/// deletes on.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    origin: String,
    entry: String,
    backend: String,
    previous: Option<String>,
    created: bool,
}

/// The store id record: which root first used the keychain, so a copied root
/// (another path) never acts on the original's entries.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreId {
    id: String,
    root: String,
}

/// 128 random bits from the OS source, as 32 lowercase hex characters.
fn random_hex() -> Result<String, CredentialError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0_u8; 16];
    #[allow(clippy::disallowed_methods, reason = "id: a login's entry name")]
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CredentialError::Failed("no OS randomness".to_owned()))?;
    Ok(hex::encode(bytes))
}

fn is_hex32(part: &str) -> bool {
    part.len() == 32
        && part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Saves `secret` under a fresh entry of profile `name` at `origin` and makes
/// that profile the live one, all or nothing across a crash; returns the
/// profile. Waits for the profile's lock until `deadline`, then fails `Busy`
/// with nothing written. A leftover intent is recovered first; one recovery
/// cannot decide stops the login before it writes.
pub(crate) fn login(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    origin: &str,
    secret: &[u8],
    deadline: Instant,
) -> Result<Profile, CredentialError> {
    same_root(root, backend)?;
    if name.len() > MAX_PROFILE_NAME {
        return Err(CredentialError::NameTooLong {
            limit: MAX_PROFILE_NAME,
            got: name.len(),
        });
    }
    let (lock_path, _pin) = files::lock_path(root, name)?;
    let lock = take(&lock_path, deadline)?;
    reached(Step::Locked)?;
    recover(root, backend, name, &lock)?;
    let previous = match read_profile(root, name)? {
        Some(live) if live.backend != kind(backend) => {
            return Err(CredentialError::Refused(
                "the live profile names another store",
            ));
        }
        live => live.map(|live| live.entry),
    };
    let entry = match backend {
        Backend::Keychain { .. } => {
            format!("{}.{name}.{}", store_id(root, deadline)?, random_hex()?)
        }
        Backend::Files { .. } => format!("{name}.{}", random_hex()?),
    };
    files::check_name(&entry)?;
    let mut intent = Intent {
        origin: origin.to_owned(),
        entry,
        backend: kind(backend).as_str().to_owned(),
        previous,
        created: true,
    };
    // Bound the marked form, so the rewrite below always fits too.
    encode(&intent)?;
    intent.created = false;
    write_intent(root, name, &intent)?;
    reached(Step::Intended)?;
    match stage(backend, &intent.entry, secret) {
        // A scratch already at the name is not this login's: nothing of this
        // login was written, so only the intent goes, and nothing is deleted.
        Err(CredentialError::Store(StoreError::Exists)) => {
            files::clear_intent(root, name)?;
            return Err(CredentialError::Store(StoreError::Exists));
        }
        Err(error) => {
            undo(root, backend, name, &intent)?;
            return Err(error);
        }
        Ok(()) => {}
    }
    if let Backend::Files { .. } = backend {
        reached(Step::ScratchWritten)?;
    }
    if let Err(error) = publish(backend, &intent.entry, secret) {
        // Undone under the same rules as a crash; an undo that cannot decide
        // keeps the intent and reports that instead.
        undo(root, backend, name, &intent)?;
        return Err(error);
    }
    reached(Step::SecretWritten)?;
    intent.created = true;
    write_intent(root, name, &intent)?;
    reached(Step::Marked)?;
    let profile = Profile {
        origin: intent.origin.clone(),
        entry: intent.entry.clone(),
        backend: kind(backend),
    };
    write_profile(root, name, &profile)?;
    reached(Step::Activated)?;
    finish(root, backend, name, &intent)?;
    reached(Step::Cleared)?;
    Ok(profile)
}

/// The lock at `path`, waited for until `deadline`, then `Busy`.
fn take(path: &Path, deadline: Instant) -> Result<ExclusiveFileLock, CredentialError> {
    ExclusiveFileLock::acquire_until(path, POLL, deadline).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            CredentialError::Store(StoreError::Busy)
        } else {
            CredentialError::Failed(format!("take the login lock: {e}"))
        }
    })
}

/// On files, writes `secret` to `entry`'s scratch, a new owner-only file; one
/// already there is `Exists`. The keychain has no scratch.
fn stage(backend: Backend<'_>, entry: &str, secret: &[u8]) -> Result<(), CredentialError> {
    let Backend::Files { root } = backend else {
        return Ok(());
    };
    if secret.is_empty() {
        return Err(CredentialError::Store(StoreError::Empty));
    }
    super::fits(secret, MAX_BYTES, StoreKind::Files)?;
    files::write_scratch(root, entry, secret)
}

/// Creates `entry`, never replacing: the keychain's create, or on files the
/// staged scratch hard-linked to the entry.
fn publish(backend: Backend<'_>, entry: &str, secret: &[u8]) -> Result<(), CredentialError> {
    match backend {
        Backend::Keychain { .. } => write_secret(backend, entry, secret),
        Backend::Files { root } => files::link_scratch(root, entry),
    }
}

/// Finishes or undoes a login that died under the lock; `_held` is the
/// profile's lock, which the caller holds. No intent: nothing to do. The
/// profile names the intent's entry (activated): the activation is synced and
/// the intent cleaned up. Otherwise the new entry is undone, and the old
/// profile and its key stay. Refused, keeping the intent, when it names
/// another store or another root; an ownership check that cannot decide keeps
/// it too, so running this again after any failure is safe.
pub(crate) fn recover(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    _held: &ExclusiveFileLock,
) -> Result<(), CredentialError> {
    same_root(root, backend)?;
    let Some(bytes) = files::read_intent(root, name)? else {
        return Ok(());
    };
    let intent: Intent = serde_json::from_slice(&bytes)
        .map_err(|_| CredentialError::Refused("not a login intent"))?;
    if intent.backend != kind(backend).as_str() {
        return Err(CredentialError::Refused(
            "the login intent names another store",
        ));
    }
    if read_profile(root, name)?.is_some_and(|live| live.entry == intent.entry) {
        files::sync_profiles(root, name)?;
        finish(root, backend, name, &intent)
    } else {
        undo(root, backend, name, &intent)
    }
}

/// Rolls back the intent's entry, deleting it only with proof this login
/// created it: on the keychain the `created` mark and the entry in this
/// root's namespace for `name`; on files the entry being the very file of its
/// scratch. An entry without proof stays and is reported. Then [`finish`].
fn undo(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    intent: &Intent,
) -> Result<(), CredentialError> {
    let entry = intent.entry.as_str();
    let proven = match backend {
        Backend::Keychain { .. } => intent.created && ours_on_keychain(root, name, entry)?,
        Backend::Files { root: keys } => files::take_back(keys, entry)? == files::TakeBack::Removed,
    };
    if proven {
        if let Backend::Keychain { .. } = backend {
            delete_secret(backend, entry)?;
        }
        reached(Step::RecoveryDeletedEntry)?;
    } else if read_secret(backend, entry).is_ok() {
        tracing::warn!(
            entry,
            "a login's entry no profile names is kept, listed for cleanup"
        );
    }
    finish(root, backend, name, intent)
}

/// The cleanup order: the scratch first, the intent last, so a crash between
/// them leaves an intent whose cleanup simply runs again.
fn finish(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    intent: &Intent,
) -> Result<(), CredentialError> {
    if let Backend::Files { root: keys } = backend {
        files::remove_scratch(keys, &intent.entry)?;
        reached(Step::ScratchRemoved)?;
    }
    files::clear_intent(root, name)
}

/// `entry` is `<id>.<name>.<r>` for this root's store id and exactly 32
/// lowercase hex characters of `<r>`, so profile `a` never claims an entry of
/// profile `a.b`.
fn ours_on_keychain(root: &Path, name: &str, entry: &str) -> Result<bool, CredentialError> {
    let Some(id) = read_store_id(root)? else {
        return Ok(false);
    };
    Ok(entry
        .strip_prefix(&format!("{id}.{name}."))
        .is_some_and(is_hex32))
}

/// This root's store id, made on first use: under the root lock a fresh id is
/// published without ever replacing one, so two first uses agree on one id.
/// An id read without the lock may have been linked a moment ago by another
/// process that has not synced it yet, so its folder is synced before the id
/// names any entry: an id this login uses survives a power cut.
fn store_id(root: &Path, deadline: Instant) -> Result<String, CredentialError> {
    if let Some(id) = read_store_id(root)? {
        files::sync_store_id(root)?;
        return Ok(id);
    }
    let (path, _pin) = files::root_lock_path(root)?;
    let _held = take(&path, deadline)?;
    if let Some(id) = read_store_id(root)? {
        files::sync_store_id(root)?;
        return Ok(id);
    }
    let record = StoreId {
        id: random_hex()?,
        root: canonical(root)?,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|e| CredentialError::Failed(format!("encode the store id: {e}")))?;
    // Bounded as its reader is, so a published id can always be read back.
    if bytes.len() > MAX_BYTES {
        return Err(CredentialError::Refused("store id over the size bound"));
    }
    files::publish_store_id(root, &bytes)?;
    read_store_id(root)?.ok_or(CredentialError::Missing)
}

/// The store id, refused when the record names another root (a copy).
fn read_store_id(root: &Path) -> Result<Option<String>, CredentialError> {
    let Some(bytes) = files::read_store_id(root)? else {
        return Ok(None);
    };
    let record: StoreId =
        serde_json::from_slice(&bytes).map_err(|_| CredentialError::Refused("not a store id"))?;
    if !is_hex32(&record.id) {
        return Err(CredentialError::Refused("not a store id"));
    }
    if record.root != canonical(root)? {
        return Err(CredentialError::Refused(
            "a copied store root refuses keychain logins",
        ));
    }
    Ok(Some(record.id))
}

/// The root's resolved path, encoded losslessly as hex of its OS bytes (unix)
/// or UTF-16 units (Windows), so two distinct roots never share a record.
fn canonical(root: &Path) -> Result<String, CredentialError> {
    let path = std::fs::canonicalize(root)
        .map_err(|e| CredentialError::Failed(format!("resolve the store root: {e}")))?;
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    #[cfg(windows)]
    let bytes: Vec<u8> = std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str())
        .flat_map(u16::to_le_bytes)
        .collect();
    Ok(hex::encode(bytes))
}

/// A files store must sit at the root that holds the lock, intent and profile.
fn same_root(root: &Path, backend: Backend<'_>) -> Result<(), CredentialError> {
    match backend {
        Backend::Files { root: keys } if keys != root => Err(CredentialError::Refused(
            "the files store is not at the profile's root",
        )),
        _ => Ok(()),
    }
}

/// The intent's bytes, refused over [`MAX_BYTES`], the bound its reader keeps.
fn encode(intent: &Intent) -> Result<Vec<u8>, CredentialError> {
    let bytes = serde_json::to_vec(intent)
        .map_err(|e| CredentialError::Failed(format!("encode the login intent: {e}")))?;
    if bytes.len() > MAX_BYTES {
        return Err(CredentialError::Refused("login intent over the size bound"));
    }
    Ok(bytes)
}

fn write_intent(root: &Path, name: &str, intent: &Intent) -> Result<(), CredentialError> {
    files::write_intent(root, name, &encode(intent)?)
}

fn kind(backend: Backend<'_>) -> StoreKind {
    match backend {
        Backend::Keychain { .. } => StoreKind::Keychain,
        Backend::Files { .. } => StoreKind::Files,
    }
}

/// Test-only: the step hook may stop the call here, as a crash would. The
/// `Result` is the seam the rows stop a call through; outside tests it is
/// always `Ok`.
#[cfg_attr(
    not(test),
    expect(
        clippy::unnecessary_wraps,
        reason = "the test hook returns its stop through it"
    )
)]
fn reached(step: Step) -> Result<(), CredentialError> {
    #[cfg(test)]
    if super::AT_STEP_FOR_TEST.with_borrow(|hook| hook.as_ref().is_some_and(|stop| stop(step))) {
        return Err(CredentialError::Failed(format!("stopped at {step:?}")));
    }
    #[cfg(not(test))]
    let _ = step;
    Ok(())
}
