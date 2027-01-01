// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The files that record which sign-in server a configured client id is for,
//! and which host a sign-in's token requests go to.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::{SAVE_LOCK_BOUND, TokenStorage, lease, save_error, there, write_locked};
use crate::config::{CheckedFile, read_checked_bytes};

impl TokenStorage {
    /// Where the record for `client_id` lives, beside the backend's tokens.
    pub(crate) fn issuer_path(
        &self,
        backend_name: &str,
        resource_url: &str,
        client_id: &str,
    ) -> PathBuf {
        let owner = format!("{backend_name}\u{0}{client_id}");
        let key = Self::storage_key(&owner, resource_url);
        self.base_dir.join(format!("{key}_issuer.json"))
    }

    /// Where the token host of `owner`'s sign-in is recorded: beside its token
    /// file, under the same key.
    pub(crate) fn token_host_path(&self, owner: &str, resource_url: &str) -> PathBuf {
        let key = Self::storage_key(owner, resource_url);
        self.base_dir.join(format!("{key}_token_host.json"))
    }

    /// Read a record; `Ok(None)` alone means that there is no such file.
    ///
    /// # Errors
    ///
    /// One that others can change, or that this account may not read:
    /// `PermissionDenied`, whose text names the file and the repair. One that
    /// cannot be read for another reason keeps that error's kind: a link that
    /// leads nowhere is `NotFound`. No record is repaired as a `client_id` file
    /// is: a repair would record whichever server asks next.
    pub(crate) fn load_record(path: &Path) -> std::io::Result<Option<String>> {
        let content = match read_checked_bytes(path, CheckedFile::SignInRecord) {
            Err(e) if e.kind() == ErrorKind::NotFound && !there(path) => return Ok(None),
            read => read?,
        };
        Ok(Some(serde_json::from_slice(&content)?))
    }

    /// Write `value` as the record of the `what`, unless a file is there
    /// already, readable or not. Guarded as [`TokenStorage::save_client_id`] is.
    ///
    /// # Errors
    ///
    /// The lock is still held after [`SAVE_LOCK_BOUND`], or the file cannot be
    /// written.
    pub(crate) async fn save_first(path: &Path, value: &str, what: &str) -> crate::Result<()> {
        let what = format!("record of the {what}");
        let held = lease(&path.with_extension("lock"), &what, SAVE_LOCK_BOUND).await?;
        if matches!(Self::load_record(path), Ok(None)) {
            write_locked(path, value, &held).map_err(|e| save_error(&what, &e))?;
        }
        Ok(())
    }
}
