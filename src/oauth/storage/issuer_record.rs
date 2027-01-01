// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The files that record which sign-in server a backend's sign-in belongs to,
//! and which host its token requests go to. The 4.0 line reads the same files.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Once;

use tracing::warn;

use super::TokenStorage;
use crate::fs_lock::ExclusiveFileLock;
use crate::{Error, Result};

/// The warning about a disk without file locks was given.
static WARNED: Once = Once::new();

impl TokenStorage {
    /// The sign-in server record for `client_id`; an empty one guards the
    /// saved token, whose own file does not name a client.
    pub(crate) fn issuer_path(
        &self,
        backend: &str,
        resource_url: &str,
        client_id: &str,
    ) -> PathBuf {
        self.record_path(backend, client_id, resource_url, "issuer")
    }

    /// The record of the token host of the sign-in at `server`.
    pub(crate) fn token_host_path(
        &self,
        backend: &str,
        resource_url: &str,
        server: &str,
    ) -> PathBuf {
        self.record_path(backend, server, resource_url, "token_host")
    }

    fn record_path(&self, backend: &str, owner: &str, resource_url: &str, kind: &str) -> PathBuf {
        let key = Self::storage_key(&format!("{backend}\u{0}{owner}"), resource_url);
        self.base_dir.join(format!("{key}_{kind}.json"))
    }

    /// Read a record; `None` only when there is no such file. A damaged one is
    /// an error: repairing it would record whichever server asks next.
    pub(crate) fn load_record(path: &Path) -> std::io::Result<Option<String>> {
        let content = match fs::read(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            read => read?,
        };
        Ok(Some(serde_json::from_slice(&content)?))
    }

    /// Write `value` as the record at `path`, unless a file is there already,
    /// readable or not.
    pub(crate) fn save_first(&self, path: &Path, value: &str) -> Result<()> {
        let lock = ExclusiveFileLock::acquire(&path.with_extension("lock"));
        self.save_first_under(lock, path, value)
    }

    /// [`save_first`](Self::save_first) with what taking the lock gave. A user
    /// cannot add locks to a disk, so one without them is used without.
    fn save_first_under(
        &self,
        lock: std::io::Result<ExclusiveFileLock>,
        path: &Path,
        value: &str,
    ) -> Result<()> {
        let failed = |e: &dyn std::fmt::Display| {
            Error::OAuth(format!(
                "cannot record which server this sign-in belongs to in {}: {e}. The gateway sent \
                 no token, secret or sign-in code. Make the folder writable and start the gateway \
                 once. After that it can be read-only again, until the saved token has to be \
                 renewed",
                path.display()
            ))
        };
        let _lock = match lock {
            Ok(lock) => Some(lock),
            Err(e) if locks_unsupported(&e) => {
                // A start writes up to three records, all in one folder.
                WARNED.call_once(|| {
                    warn!(
                        folder = %self.base_dir.display(),
                        "This folder's disk does not support file locks. Two gateways that share \
                         it must not make their first start at the same moment"
                    );
                });
                None
            }
            Err(e) => return Err(failed(&e)),
        };
        if !matches!(Self::load_record(path), Ok(None)) {
            return Ok(());
        }
        let content = serde_json::to_string(value).map_err(|e| failed(&e))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record");
        let tmp = self.create_secret_tmp(name).map_err(|e| failed(&e))?;
        let tmp = Self::write_secret_tmp(tmp, &content).map_err(|e| failed(&e))?;
        publish_first(&tmp, path).map_err(|e| failed(&e))
    }
}

/// Put the written scratch file at `path`, unless another gateway's record got
/// there first: without a lock it can. The caller reads back which one counts.
/// A disk without hard links gets a rename, which would replace that record.
fn publish_first(tmp: &Path, path: &Path) -> std::io::Result<()> {
    let published = match fs::hard_link(tmp, path) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(_) => fs::rename(tmp, path),
        linked => linked,
    };
    let _ = fs::remove_file(tmp);
    published
}

/// Whether `error` says that the disk has no file locks. `NOLCK` is what an NFS
/// folder without its lock service answers.
#[cfg(unix)]
fn locks_unsupported(error: &std::io::Error) -> bool {
    use rustix::io::Errno;
    let unsupported = [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS, Errno::NOLCK];
    Errno::from_io_error(error).is_some_and(|e| unsupported.contains(&e))
}

/// Off Unix no lock is asked for, so none is refused.
#[cfg(not(unix))]
fn locks_unsupported(_error: &std::io::Error) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two gateways without a lock can both find no record and write a scratch
    /// file. The second to publish keeps the first one's record.
    #[test]
    fn a_record_that_appears_after_the_scratch_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        for value in ["first", "second"] {
            let tmp = dir.path().join(value);
            fs::write(&tmp, format!("\"{value}\"")).unwrap();
            publish_first(&tmp, &path).unwrap();
            assert!(!tmp.exists(), "a scratch file was left");
            let kept = TokenStorage::load_record(&path).unwrap();
            assert_eq!(kept.as_deref(), Some("first"));
        }
    }

    /// Any other failure to lock is one the user can look into, so it refuses
    /// and says how to go on.
    #[cfg(unix)]
    #[test]
    fn only_a_disk_without_locks_is_used_without_one() {
        use rustix::io::Errno;

        let value = "https://a.example";
        let save = |error: Errno| {
            let dir = tempfile::tempdir().unwrap();
            let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
            let path = storage.issuer_path("shop", "https://shop.example", "");
            let saved = storage
                .save_first_under(Err(error.into()), &path, value)
                .map_err(|e| e.to_string().contains("start the gateway once"));
            let files = fs::read_dir(dir.path()).unwrap().count();
            (saved, TokenStorage::load_record(&path).unwrap(), files)
        };
        for error in [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS, Errno::NOLCK] {
            assert_eq!(save(error), (Ok(()), Some(value.to_string()), 1));
        }
        for error in [Errno::ACCESS, Errno::ROFS, Errno::IO] {
            assert_eq!(save(error), (Err(true), None, 0));
        }
    }
}
