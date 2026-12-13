// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A local logout: under the profile's lock, the profile's key entry is
//! deleted first and its metadata after. It sends no request to any gateway.

use std::path::Path;
use std::time::Instant;

use super::{Backend, CredentialError};

/// What a logout found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Logged {
    /// The profile was there and is gone, with its entry.
    Removed,
    /// No such profile: nothing was changed.
    NoProfile,
}

/// Logs profile `name` out of `root`. `keychain` is the keychain store for a
/// profile that names one; the files store is built from `root`.
pub(crate) fn logout(
    root: &Path,
    keychain: Option<Backend<'_>>,
    name: &str,
    deadline: Instant,
) -> Result<Logged, CredentialError> {
    let _ = (root, keychain, name, deadline);
    Err(CredentialError::Failed("logout is not built yet".to_owned()))
}
