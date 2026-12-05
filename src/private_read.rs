// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Owner-only file reads shared by every store that keeps a private file: the
//! open never follows a link, a file another account can reach is refused, and
//! a read stops at its bound. Moved here from the personal-account store so the
//! CLI credential store uses the same code instead of a copy.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// Why [`read_bounded`] returned no bytes: the file could not be opened, is
/// not private, or is over the bound. A bound or length that does not fit the
/// arithmetic is refused the same way; every release target is 64-bit, where
/// that cannot happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refused;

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
    let bound = u64::try_from(limit).map_err(|_| Refused)?;
    let opened = open_nofollow(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Refused),
    };
    let metadata = file.metadata().map_err(|_| Refused)?;
    if not_private(&file, &metadata) || metadata.len() > bound {
        return Err(Refused);
    }
    // Allocated once at the checked length plus one byte to see a file that
    // grew since, and filled in place: the buffer is never regrown, so no
    // abandoned copy is left, and every refusal below wipes it. A file that
    // filled all of it grew past its checked length and is refused.
    let checked = usize::try_from(metadata.len()).map_err(|_| Refused)?;
    let size = checked.checked_add(1).ok_or(Refused)?;
    let mut bytes = zeroize::Zeroizing::new(vec![0_u8; size]);
    let mut file = file;
    let mut filled = 0;
    while filled < size {
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Refused),
        }
    }
    if filled == size {
        return Err(Refused);
    }
    // Shrinking never reallocates, and the bytes past `filled` are still zero.
    bytes.truncate(filled);
    Ok(Some(std::mem::take(&mut *bytes)))
}
