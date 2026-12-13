// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A local logout: under the profile's lock, the profile's key entry is
//! deleted first and its metadata after. It sends no request to any gateway.
//!
//! A leftover login intent is reconciled first, as a login does. A stop
//! between the two deletes leaves a profile whose key is gone; the next logout
//! finds the key already absent and removes the profile.

use std::path::Path;
use std::time::Instant;

use super::login::{Step, intent_kind, reached, recover, take};
use super::{Backend, CredentialError, delete_secret, files, read_profile};
use crate::secret_store::{StoreError, StoreKind};

/// What a logout found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Logged {
    /// The profile was there and is gone, with its entry.
    Removed,
    /// No such profile: nothing was changed.
    NoProfile,
}

/// Logs profile `name` out of `root`. `keychain` is the keychain store for a
/// profile that names one; the files store is built from `root`. Waits for
/// the profile's lock until `deadline`, then fails `Busy` with nothing
/// changed. A keychain profile with no `keychain` is unavailable, never
/// absent.
pub(crate) fn logout(
    root: &Path,
    keychain: Option<Backend<'_>>,
    name: &str,
    deadline: Instant,
) -> Result<Logged, CredentialError> {
    files::check_name(name)?;
    // Nothing stored: say so without making a lock folder.
    if read_profile(root, name)?.is_none() && files::read_intent(root, name)?.is_none() {
        return Ok(Logged::NoProfile);
    }
    let (lock_path, _pin) = files::lock_path(root, name)?;
    let lock = take(&lock_path, deadline)?;
    let kind = match read_profile(root, name)? {
        Some(profile) => Some(profile.backend),
        None => intent_kind(root, name)?,
    };
    let Some(kind) = kind else {
        return Ok(Logged::NoProfile);
    };
    let backend = match (kind, keychain) {
        (StoreKind::Files, _) => Backend::Files { root },
        (StoreKind::Keychain, Some(chain)) => chain,
        (StoreKind::Keychain, None) => {
            return Err(CredentialError::Store(StoreError::Unavailable(
                "no keychain is available to delete the saved key from".to_owned(),
            )));
        }
    };
    recover(root, backend, name, &lock)?;
    let Some(profile) = read_profile(root, name)? else {
        // The removal is synced even when the file is gone: an earlier call
        // may have unlinked it and died before its sync.
        files::delete_profile(root, name)?;
        return Ok(Logged::NoProfile);
    };
    delete_secret(backend, &profile.entry)?;
    reached(Step::EntryDeleted)?;
    files::delete_profile(root, name)?;
    reached(Step::ProfileDeleted)?;
    Ok(Logged::Removed)
}
