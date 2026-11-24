// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Owner-only file reads shared by every store that keeps a private file: the
//! open never follows a link, a file another account can reach is refused, and
//! a read stops at its bound. Moved here from the personal-account store so the
//! CLI credential store uses the same code instead of a copy.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// Why [`read_bounded`] returned no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The bound does not fit a file length.
    Limit,
    /// The file could not be opened, is not private, or is over the bound.
    Storage,
}

/// A FIFO must reach the regular-file check instead of blocking inside open.
#[cfg(unix)]
pub(crate) fn open_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
}

/// Not a regular file, or reachable by group or other.
#[cfg(unix)]
pub(crate) fn not_private(_file: &File, metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0
}

/// R5/R6: open without following a reparse point.
#[cfg(windows)]
pub(crate) fn open_nofollow(path: &Path) -> std::io::Result<File> {
    crate::private_fs::open_file_read(path)
}

/// R5/R6: not a regular file, or not private by its DACL, judged on the open
/// handle.
#[cfg(windows)]
pub(crate) fn not_private(file: &File, metadata: &std::fs::Metadata) -> bool {
    !metadata.is_file() || crate::private_fs::judge_file(file).is_err()
}

/// The bounded private-file reader: at most `limit` bytes of an owner-only
/// regular file, opened without following a link. `None` is reserved for a
/// missing file; every other refusal is an error.
pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, Refused> {
    let bound = u64::try_from(limit).map_err(|_| Refused::Limit)?;
    let opened = open_nofollow(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Refused::Storage),
    };
    let metadata = file.metadata().map_err(|_| Refused::Storage)?;
    if not_private(&file, &metadata) || metadata.len() > bound {
        return Err(Refused::Storage);
    }
    let mut encoded = Vec::new();
    file.take(bound + 1)
        .read_to_end(&mut encoded)
        .map_err(|_| Refused::Storage)?;
    if encoded.len() > limit {
        return Err(Refused::Storage);
    }
    Ok(Some(encoded))
}
