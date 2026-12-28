// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a start or a reload may do when the config lock cannot be taken: go on only where this
//! account cannot write the config folder, sharing the lock file with the writers when it can
//! read it. The caller still has to prove that no journal or other leftover is there.

use std::path::Path;
use std::time::Instant;

use super::reader::no_writer_possible;

/// Held while a config is read from a folder this account cannot write. It shuts out every
/// writer, and it never permits a repair or a write.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use crate::fs_lock::SharedFileLock as SharedLock;
/// Never held: the shared lock is for Linux and macOS.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) type SharedLock = std::convert::Infallible;

/// Whether the config may be read without the config lock.
pub(crate) enum NoWriter {
    /// This account cannot write the folder. `shared` is `None` when there is no lock file, or
    /// one this account cannot read: a writer at work is then not seen, but it replaces the
    /// config by one rename.
    Proven {
        why: &'static str,
        shared: Option<SharedLock>,
    },
    /// A writer holds the lock past the wait.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        expect(dead_code, reason = "only the shared lock waits")
    )]
    Busy,
    /// Not shown, so the lock is needed.
    Unproven,
}

/// Decide for the resolved config `target`. Waits for a writer until `deadline`, or until
/// `waiting` turns false; blocks, so call it off the async workers.
pub(crate) fn no_writer(target: &Path, deadline: Instant, waiting: &dyn Fn() -> bool) -> NoWriter {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(found) = lock_file::shared(&super::lock_path(target), deadline, waiting) {
        return found;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (deadline, waiting);
    no_writer_possible(target).map_or(NoWriter::Unproven, |why| NoWriter::Proven {
        why,
        shared: None,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lock_file {
    use std::io;
    use std::path::Path;
    use std::time::Instant;

    use rustix::fs::{Access, access};
    use rustix::io::Errno;

    use super::super::{NotLocked, wait_for};
    use super::{NoWriter, SharedLock};

    /// The answer when there is a lock file; `None` when there is none.
    pub(super) fn shared(
        lock: &Path,
        deadline: Instant,
        waiting: &dyn Fn() -> bool,
    ) -> Option<NoWriter> {
        if super::super::absent(lock) {
            return None;
        }
        let Some(why) = folder_refuses_writes(lock) else {
            return Some(NoWriter::Unproven);
        };
        let taken = wait_for(lock, deadline, waiting, |_| {}, || share_once(lock));
        Some(match taken {
            Ok(Attempt::Shared(lock)) => NoWriter::Proven {
                why,
                shared: Some(lock),
            },
            Ok(Attempt::Unreadable) => NoWriter::Proven { why, shared: None },
            Err(NotLocked::Busy) => NoWriter::Busy,
            Err(NotLocked::Failed(_) | NotLocked::Refused(_)) => NoWriter::Unproven,
        })
    }

    /// Why this account cannot create or replace a file beside `lock`. Asked, not tried: with the
    /// lock file there, creating it answers "exists" before "read-only". Only these two errors
    /// say so; a container's filter answers `EPERM`, which shows nothing about the folder.
    fn folder_refuses_writes(lock: &Path) -> Option<&'static str> {
        let folder = lock
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match access(folder, Access::WRITE_OK) {
            Err(Errno::ROFS) => Some("read-only filesystem"),
            Err(Errno::ACCESS) => Some("this account cannot write the config directory"),
            _ => None,
        }
    }

    enum Attempt {
        Shared(SharedLock),
        /// This account cannot read the lock file.
        Unreadable,
    }

    /// One attempt. `Ok(None)` means a writer holds the lock.
    fn share_once(lock: &Path) -> Result<Option<Attempt>, NotLocked> {
        let failed = |error: io::Error| NotLocked::Failed(error.to_string());
        let file = match SharedLock::open_to_share(lock) {
            Ok(file) => file,
            // No handle to judge, so the path is, without following a link.
            Err(error)
                if error.raw_os_error() == Some(Errno::ACCESS.raw_os_error())
                    && std::fs::symlink_metadata(lock).is_ok_and(|meta| meta.is_file()) =>
            {
                return Ok(Some(Attempt::Unreadable));
            }
            Err(error) => return Err(failed(error)),
        };
        let shared = SharedLock::try_share(file).map_err(failed)?;
        Ok(shared.map(Attempt::Shared))
    }
}
