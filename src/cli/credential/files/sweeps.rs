// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Sweep records: one per entry under `<root>/sweeps`, written and removed as
//! durably as an intent; a removal that fails leaves the record in place.

use std::path::Path;

use super::{
    CredentialError, failed, one_name, read_named, readable_dir, remove_synced, sync_dir_of,
    write_named,
};

const SWEEPS: &str = "sweeps";

/// Replaces the sweep record for `entry` with `bytes`, as durably as an
/// intent is written.
pub(in crate::cli::credential) fn write_sweep(
    root: &Path,
    entry: &str,
    bytes: &[u8],
) -> Result<(), CredentialError> {
    write_named(root, SWEEPS, entry, bytes)
}

/// The sweep record for `entry`; `None` when there is none.
pub(in crate::cli::credential) fn read_sweep(
    root: &Path,
    entry: &str,
) -> Result<Option<Vec<u8>>, CredentialError> {
    read_named(root, SWEEPS, entry)
}

/// The entries that have a sweep record and start with `prefix`, sorted;
/// none when the folder was never made.
pub(in crate::cli::credential) fn list_sweeps(
    root: &Path,
    prefix: &str,
) -> Result<Vec<String>, CredentialError> {
    let (dir, _pin) = match readable_dir(root, SWEEPS) {
        Err(CredentialError::Missing) => return Ok(Vec::new()),
        judged => judged?,
    };
    let listing = std::fs::read_dir(&dir).map_err(|e| failed("list the sweep records", &e))?;
    let mut entries = Vec::new();
    for item in listing {
        let item = item.map_err(|e| failed("list the sweep records", &e))?;
        let name = item.file_name();
        let Some(entry) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        if entry.starts_with(prefix) && one_name(entry).is_ok() {
            entries.push(entry.to_owned());
        }
    }
    entries.sort();
    Ok(entries)
}

/// Syncs the sweep records' folder, so a record a stopped write left visible
/// but unsynced is durable before an intent that relies on it is cleared.
pub(in crate::cli::credential) fn sync_sweeps(
    root: &Path,
    entry: &str,
) -> Result<(), CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = readable_dir(root, SWEEPS)?;
    sync_dir_of(&dir.join(format!("{entry}.json")))
        .map_err(|e| failed("sync the sweep directory", &e))
}

/// Removes the sweep record for `entry`, durably; one already absent is done.
pub(in crate::cli::credential) fn remove_sweep(
    root: &Path,
    entry: &str,
) -> Result<(), CredentialError> {
    one_name(entry)?;
    remove_synced(
        root,
        SWEEPS,
        &format!("{entry}.json"),
        ("remove the sweep record", "sync the sweep directory"),
    )
}
