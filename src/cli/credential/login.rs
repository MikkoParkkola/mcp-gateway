// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login that a crash at any step leaves whole or absent: the next login
//! finds the complete profile with exactly the key it names, or nothing new.
//!
//! Every login holds the profile's lock from before its intent is written
//! until after it is cleared, so an intent found under the lock belongs to a
//! login that died, and is finished or undone before anything else is
//! written. The order: intent, secret, profile (activation), previous key
//! deleted, intent cleared.

use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    Backend, CredentialError, Profile, delete_secret, files, read_profile, write_profile,
    write_secret,
};
use crate::fs_lock::ExclusiveFileLock;
use crate::secret_store::{StoreError, StoreKind};

/// The points a login or a recovery passes, in order; a row stops a call at
/// one to stand for a crash there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Locked,
    Intended,
    SecretWritten,
    Activated,
    PreviousDeleted,
    Cleared,
    RecoveryDeletedEntry,
    RecoveryDeletedPrevious,
}

/// How often a login waiting for the profile's lock tries it again.
const POLL: Duration = Duration::from_millis(25);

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

/// Saves `secret` under `profile.entry` and makes `profile` the profile
/// `name`, all or nothing across a crash. Waits for the profile's lock until
/// `deadline`, then fails `Busy` with nothing written. A leftover intent is
/// recovered first; one recovery must keep stops the login before it writes.
///
/// A re-login must name a new entry: writing the live key's entry would
/// overwrite that key before the new profile is active, and a crash between
/// the two would leave the old profile naming the new key.
pub(crate) fn login(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    profile: &Profile,
    secret: &[u8],
    deadline: Instant,
) -> Result<(), CredentialError> {
    if profile.backend != kind(backend) {
        return Err(CredentialError::Refused("the profile names another store"));
    }
    let (lock_path, _pin) = files::lock_path(root, name)?;
    let _lock = ExclusiveFileLock::acquire_until(&lock_path, POLL, deadline).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            CredentialError::Store(StoreError::Busy)
        } else {
            CredentialError::Failed(format!("take the login lock: {e}"))
        }
    })?;
    reached(Step::Locked)?;
    recover(root, backend, name)?;
    let previous = match read_profile(root, name)? {
        Some(live) if live.backend != profile.backend => {
            return Err(CredentialError::Refused("the live profile names another store"));
        }
        Some(live) if live.entry == profile.entry => {
            return Err(CredentialError::Refused("a re-login needs a new entry"));
        }
        live => live.map(|live| live.entry),
    };
    let mut intent = Intent {
        origin: profile.origin.clone(),
        entry: profile.entry.clone(),
        backend: profile.backend.as_str().to_owned(),
        previous: previous.clone(),
        timed_out: false,
    };
    write_intent(root, name, &intent)?;
    reached(Step::Intended)?;
    if let Err(error) = write_secret(backend, &profile.entry, secret) {
        if error == CredentialError::Store(StoreError::TimedOut) {
            intent.timed_out = true;
            write_intent(root, name, &intent)?;
        }
        return Err(error);
    }
    reached(Step::SecretWritten)?;
    write_profile(root, name, profile)?;
    reached(Step::Activated)?;
    if let Some(previous) = &previous {
        delete_secret(backend, previous)?;
    }
    reached(Step::PreviousDeleted)?;
    files::clear_intent(root, name)?;
    reached(Step::Cleared)
}

/// Finishes or undoes a login that died under the lock; the caller holds the
/// profile's lock. No intent: nothing to do. The profile names the intent's
/// entry (activated): the previous key is deleted. Otherwise the new entry is
/// deleted and the old profile and key stay. The intent is cleared only after
/// its delete succeeded, so running this again after any failure is safe.
/// Refused, keeping the intent, when it names another store or its secret
/// write timed out.
pub(crate) fn recover(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
) -> Result<(), CredentialError> {
    let Some(bytes) = files::read_intent(root, name)? else {
        return Ok(());
    };
    let intent: Intent = serde_json::from_slice(&bytes)
        .map_err(|_| CredentialError::Refused("not a login intent"))?;
    if intent.backend != kind(backend).as_str() {
        return Err(CredentialError::Refused("the login intent names another store"));
    }
    if intent.timed_out {
        return Err(CredentialError::Refused(
            "an earlier login's key write timed out and may still land; it is kept",
        ));
    }
    let activated = read_profile(root, name)?.is_some_and(|live| live.entry == intent.entry);
    if activated {
        if let Some(previous) = &intent.previous {
            delete_secret(backend, previous)?;
        }
        reached(Step::RecoveryDeletedPrevious)?;
    } else {
        delete_secret(backend, &intent.entry)?;
        reached(Step::RecoveryDeletedEntry)?;
    }
    files::clear_intent(root, name)
}

fn write_intent(root: &Path, name: &str, intent: &Intent) -> Result<(), CredentialError> {
    let bytes = serde_json::to_vec(intent)
        .map_err(|e| CredentialError::Failed(format!("encode the login intent: {e}")))?;
    files::write_intent(root, name, &bytes)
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
    expect(clippy::unnecessary_wraps, reason = "the test hook returns its stop through it")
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
