// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login that a crash at any step leaves whole or as it was: the next login
//! finds the complete new profile with exactly the key it names, or the state
//! before the login. One exception: a key write that timed out may still land,
//! so its intent and entry are kept and that profile refuses logins until a
//! later sweep resolves them.
//!
//! Every login holds the profile's lock from before its intent is written
//! until after it is cleared, so an intent found under the lock belongs to a
//! login that died, and is finished or undone before anything else is
//! written. The order: intent, secret, profile (activation), previous key
//! deleted, intent cleared.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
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
    SecretTimedOut,
    SecretWritten,
    Activated,
    PreviousDeleted,
    Cleared,
    RecoveryDeletedEntry,
    RecoveryDeletedPrevious,
}

/// How often a login waiting for the profile's lock, or retrying its intent,
/// tries again.
const POLL: Duration = Duration::from_millis(25);

/// The most entry numbers a login steps past when a name is taken.
const MAX_STEPS: u64 = 64;

/// Entries whose key write timed out in this process, by root: the abandoned
/// call lives as long as the process, so recovery here never deletes them,
/// even when the intent could not be marked `timed_out`.
static TIMED_OUT: Mutex<BTreeSet<(PathBuf, String)>> = Mutex::new(BTreeSet::new());

/// A login in flight, as its intent file holds it: the new profile, and the
/// entry the profile named before it (`None` for a first login).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    origin: String,
    entry: String,
    backend: String,
    previous: Option<String>,
    /// The secret write ended in `TimedOut`: the abandoned call may still
    /// create the entry, so nothing here deletes it; a later sweep resolves it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    timed_out: bool,
}

/// The entry a profile's `n`th key is saved under: `<name>.<n>`. Profile
/// names may hold `.`, but `n` is a `u64` written in digits only, so cutting
/// an entry at its last `.` gives back exactly one profile name: no two
/// profiles can ever name the same entry, and a login only ever deletes or
/// replaces entries its own profile made.
fn entry_for(name: &str, n: u64) -> String {
    format!("{name}.{n}")
}

/// The `n` of `entry` when it is one of `name`'s entries.
fn number_of(name: &str, entry: &str) -> Option<u64> {
    let digits = entry.strip_prefix(name)?.strip_prefix('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The first free entry after `previous`: a name some other item already
/// holds is stepped past, never touched, at most [`MAX_STEPS`] times.
fn free_entry(
    backend: Backend<'_>,
    name: &str,
    previous: Option<&str>,
) -> Result<String, CredentialError> {
    let start = previous
        .and_then(|entry| number_of(name, entry))
        .unwrap_or(0);
    for n in start.saturating_add(1)..=start.saturating_add(MAX_STEPS) {
        let entry = entry_for(name, n);
        files::check_name(&entry)?;
        match read_secret(backend, &entry) {
            Err(CredentialError::Missing) => return Ok(entry),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
    Err(CredentialError::Refused("no free entry within 64 steps"))
}

/// Saves `secret` as the next key of profile `name` at `origin` and makes that
/// profile the live one, all or nothing across a crash; returns the profile.
/// Waits for the profile's lock until `deadline`, then fails `Busy` with
/// nothing written. A leftover intent is recovered first; one recovery must
/// keep stops the login before it writes.
pub(crate) fn login(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    origin: &str,
    secret: &[u8],
    deadline: Instant,
) -> Result<Profile, CredentialError> {
    same_root(root, backend)?;
    let (lock_path, _pin) = files::lock_path(root, name)?;
    let lock = ExclusiveFileLock::acquire_until(&lock_path, POLL, deadline).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            CredentialError::Store(StoreError::Busy)
        } else {
            CredentialError::Failed(format!("take the login lock: {e}"))
        }
    })?;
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
    if let (Some(previous), Backend::Files { .. }) = (&previous, backend) {
        // The files store deletes only names it accepts; one it would refuse
        // must not reach an intent nothing could then clear.
        files::check_name(previous)?;
    }
    let profile = Profile {
        origin: origin.to_owned(),
        entry: free_entry(backend, name, previous.as_deref())?,
        backend: kind(backend),
    };
    let mut intent = Intent {
        origin: profile.origin.clone(),
        entry: profile.entry.clone(),
        backend: profile.backend.as_str().to_owned(),
        previous: previous.clone(),
        timed_out: true,
    };
    // Bound the larger, marked form, so the rewrite below always fits too.
    encode(&intent)?;
    intent.timed_out = false;
    write_intent(root, name, &intent)?;
    reached(Step::Intended)?;
    // Direct to the store, so a timed-out create is not in the vault index;
    // the kept intent records it until a later sweep reconciles it.
    match write_secret(backend, &profile.entry, secret) {
        Ok(()) => {}
        Err(CredentialError::Store(StoreError::TimedOut)) => {
            TIMED_OUT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((root.to_path_buf(), profile.entry.clone()));
            reached(Step::SecretTimedOut)?;
            intent.timed_out = true;
            mark_until(root, name, &intent, deadline)?;
            return Err(CredentialError::Store(StoreError::TimedOut));
        }
        Err(CredentialError::Store(StoreError::Exists)) => {
            // Nothing written: the name appeared after the check above.
            files::clear_intent(root, name)?;
            return Err(CredentialError::Store(StoreError::Exists));
        }
        Err(error) => return Err(error),
    }
    reached(Step::SecretWritten)?;
    write_profile(root, name, &profile)?;
    reached(Step::Activated)?;
    if let Some(previous) = &previous {
        read_secret(backend, &profile.entry)?;
        delete_secret(backend, previous)?;
    }
    reached(Step::PreviousDeleted)?;
    files::clear_intent(root, name)?;
    reached(Step::Cleared)?;
    Ok(profile)
}

/// Writes the `timed_out` intent, retrying until `deadline` (at least once):
/// left unmarked, a later process would treat the entry as never written and
/// delete it while the abandoned call might still create it.
fn mark_until(
    root: &Path,
    name: &str,
    intent: &Intent,
    deadline: Instant,
) -> Result<(), CredentialError> {
    loop {
        match write_intent(root, name, intent) {
            Err(error) if Instant::now() >= deadline => return Err(error),
            Err(_) => std::thread::sleep(POLL),
            Ok(()) => return Ok(()),
        }
    }
}

/// Finishes or undoes a login that died under the lock; `_held` is the
/// profile's lock, which the caller holds. No intent: nothing to do. The
/// profile names the intent's entry (activated): the activation is synced,
/// the new key read back, then the previous key deleted. Otherwise the new
/// entry is deleted and the old profile and key stay. The intent is cleared
/// only after its delete succeeded, so running this again after any failure
/// is safe. Refused, keeping the intent, when it names another store or
/// another root, or its key write timed out.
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
    let timed_out_here = TIMED_OUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(root.to_path_buf(), intent.entry.clone()));
    if intent.timed_out || timed_out_here {
        return Err(CredentialError::Refused(
            "an earlier login's key write timed out and may still land; it is kept",
        ));
    }
    let activated = read_profile(root, name)?.is_some_and(|live| live.entry == intent.entry);
    if activated {
        files::sync_profiles(root, name)?;
        if let Some(previous) = &intent.previous {
            read_secret(backend, &intent.entry)?;
            delete_secret(backend, previous)?;
        }
        reached(Step::RecoveryDeletedPrevious)?;
    } else {
        delete_secret(backend, &intent.entry)?;
        reached(Step::RecoveryDeletedEntry)?;
    }
    files::clear_intent(root, name)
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
