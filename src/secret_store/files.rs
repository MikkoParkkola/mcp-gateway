// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `files` store: one new owner-only file per secret under
//! `<config dir>/secrets/`, referenced as `file:<absolute path>` (ADR-028
//! rule 4).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::{SecretStore, StoreError, StoreKind, failed};

/// The `file:` reader's limit, 64 KiB, less the one newline a file may get.
const LIMIT: usize = 64 * 1024 - 1;

/// Owner-only secret files in one directory.
pub(crate) struct FilesStore {
    dir: PathBuf,
}

impl FilesStore {
    /// The store for a config in `config_dir`: `<config_dir>/secrets/`.
    pub(crate) fn new(config_dir: &Path) -> Self {
        Self {
            dir: config_dir.join("secrets"),
        }
    }

    /// The directory holding this store's entries.
    pub(crate) fn entries_dir(&self) -> &Path {
        &self.dir
    }

    /// `name`'s file in `secrets/`: one plain file name, never a path. Every
    /// store call that names an entry joins through here, so a caller that
    /// skipped the name check cannot reach outside the directory: not with a
    /// separator, a `.` or `..`, nor (on Windows) a drive prefix such as `C:x`,
    /// which `join` would follow; `:` is refused everywhere so the rule is one
    /// rule. (`settle_absent` names no entry; it checks the directory alone.)
    fn path(&self, name: &str) -> Result<PathBuf, StoreError> {
        let mut parts = Path::new(name).components();
        let plain = matches!(
            (parts.next(), parts.next()),
            (Some(std::path::Component::Normal(part)), None) if part == name
        );
        if !plain || name.contains([':', '\\', '\0']) {
            return Err(StoreError::Failed(
                "a secret entry name is not a file name".into(),
            ));
        }
        owned_dir(&self.dir)?;
        Ok(self.dir.join(name))
    }
}

/// Unix: `dir`, if there is one, is a real directory (not a link, which every
/// later call would follow somewhere the owner check never looked) and belongs
/// to this account, checked before every store call that touches it (the probe
/// alone is not enough: a delete or a settle can come without one). A missing
/// directory holds nothing to protect. Elsewhere the probe's own check stands.
#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "the check can fail on Unix only")
)]
fn owned_dir(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if !meta.is_dir() => {
                return Err(StoreError::Failed(
                    "the secrets directory is not a directory".into(),
                ));
            }
            Ok(meta) => super::inflight::judge_owner(
                meta.uid(),
                super::inflight::expected_owner(),
                "the secrets directory",
            )
            .map_err(StoreError::Failed)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed("cannot inspect the secrets directory", &e)),
        }
        crate::held_dir::after_dir_judged(dir);
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

impl SecretStore for FilesStore {
    crate::secret_store::sync_delete_holding!();
    fn kind(&self) -> StoreKind {
        StoreKind::Files
    }

    fn limit(&self) -> usize {
        LIMIT
    }

    fn probe(&self) -> Result<(), StoreError> {
        // Owner and type first: making the directory private below changes
        // its mode, which must never happen to another account's directory.
        owned_dir(&self.dir)?;
        crate::events::create_private_dir(&self.dir)
            .map_err(|e| failed("cannot create the secrets directory", &e))?;
        // An existing directory is reused only if it is owner-only: unix
        // forces 0700 above, Windows judges the DACL here.
        // Unix also needs it to be this account's own: 0700 on another
        // account's directory keeps nothing from that account.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = std::fs::symlink_metadata(&self.dir)
                .map_err(|e| failed("cannot inspect the secrets directory", &e))?;
            super::inflight::judge_owner_only(
                meta.mode(),
                meta.uid(),
                super::inflight::expected_owner(),
                "the secrets directory",
            )
            .map_err(StoreError::Failed)?;
        }
        #[cfg(windows)]
        {
            let handle = crate::private_fs::open_dir(&self.dir)
                .map_err(|e| failed("cannot open the secrets directory", &e))?;
            crate::private_fs::judge_dir(&handle, &self.dir).map_err(|reason| {
                StoreError::Failed(format!(
                    "the secrets directory {} is not owner-only: {reason:?}",
                    self.dir.display()
                ))
            })?;
        }
        Ok(())
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        match std::fs::symlink_metadata(self.path(name)?) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(failed("cannot inspect a secret file", &e)),
        }
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        let path = std::path::absolute(self.path(name)?)
            .map_err(|e| failed("cannot resolve the secrets directory", &e))?;
        // The reference is text: a path that is not UTF-8 could not reopen.
        let shown = path.to_str().map(str::to_owned).ok_or_else(|| {
            StoreError::Failed("the secrets directory path is not UTF-8".to_owned())
        })?;
        let mut file = match crate::config_persistence::create_new_private(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::Exists);
            }
            Err(e) => return Err(failed("cannot create a secret file", &e)),
        };
        // The `file:` reader drops one trailing `\n` or `\r\n`, so one `\n` is
        // added and the value reads back byte for byte. A value ending in CR
        // gets none: `CR` plus the added `\n` would read as one newline.
        let pad: &[u8] = if value.ends_with(b"\r") { b"" } else { b"\n" };
        file.write_all(value)
            .and_then(|()| file.write_all(pad))
            .and_then(|()| file.sync_all())
            .map_err(|e| failed("cannot write a secret file", &e))?;
        crate::events::sync_dir(&self.dir)
            .map_err(|e| failed("cannot sync the secrets directory", &e))?;
        Ok(format!("file:{shown}"))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        match std::fs::remove_file(self.path(name)?) {
            // Gone already (a delete that landed first): the same absence.
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed("cannot remove a secret file", &e)),
        }
        // Durable before the index marks it removed, or a crash could bring
        // the entry back with its index line already gone. The unlink has
        // happened, so a failed sync leaves the outcome open: a timeout, which
        // keeps the mark for the listing's probe to settle.
        crate::events::sync_dir(&self.dir).map_err(|_| StoreError::TimedOut)
    }

    // An unlink seen before its folder sync is not durable yet: a crash could
    // bring the file back after the index marks it removed.
    fn settle_absent(&self, _name: &str) -> Result<(), StoreError> {
        owned_dir(&self.dir)?;
        crate::events::sync_dir(&self.dir)
            .map_err(|e| failed("cannot sync the secrets directory", &e))
    }
}
