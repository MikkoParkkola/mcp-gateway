// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unix opens for the capability reader: a file is judged a regular file
//! before any open that could reach a device's open routine, and the handle
//! read is the very file judged.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

use super::super::Why;

/// A failed step whose error was not kept.
pub(super) const LOST: Why = Why::Failed(std::io::ErrorKind::Other);

/// A failed step, by its error's kind.
pub(super) fn failed(error: impl Into<std::io::Error>) -> Why {
    Why::Failed(error.into().kind())
}

/// Whether the final name of an open may be a link.
#[derive(Clone, Copy)]
pub(super) enum Last {
    /// The walk's opens: a link is resolved by the walker, never the kernel.
    NoFollow,
    /// A single file given on its own: its own path may be a link.
    Follow,
}

/// Open `name` in `dir` for reading only if it is a regular file. On Linux
/// the first open is `O_PATH` (no device code runs), judged by `fstat`, then
/// reopened through `/proc/self/fd`; elsewhere, and without `/proc`, a `statat`
/// judges the name first. Either way the handle returned must be the very
/// file judged, so one swapped in between is refused.
pub(super) fn open_regular(dir: impl AsFd, name: &OsStr, last: Last) -> Result<OwnedFd, Why> {
    let nofollow = match last {
        Last::NoFollow => OFlags::NOFOLLOW,
        Last::Follow => OFlags::empty(),
    };
    let read = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    {
        let path = OFlags::PATH | OFlags::CLOEXEC | nofollow;
        let held = rustix::fs::openat(&dir, name, path, Mode::empty()).map_err(failed)?;
        let seen = regular(&rustix::fs::fstat(&held).map_err(failed)?)?;
        let proc = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&held));
        if let Ok(fd) = rustix::fs::open(proc.as_str(), read, Mode::empty()) {
            return same(&seen, fd);
        }
        // No /proc (a minimal sandbox): the portable form below.
    }
    let at = match last {
        Last::NoFollow => AtFlags::SYMLINK_NOFOLLOW,
        Last::Follow => AtFlags::empty(),
    };
    let seen = regular(&rustix::fs::statat(&dir, name, at).map_err(failed)?)?;
    let fd = rustix::fs::openat(&dir, name, read | nofollow, Mode::empty()).map_err(failed)?;
    same(&seen, fd)
}

/// `stat` if it describes a regular file.
fn regular(stat: &Stat) -> Result<Stat, Why> {
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(*stat)
    } else {
        Err(Why::NotRegular)
    }
}

/// `fd` if it is the very file `seen` described.
fn same(seen: &Stat, fd: OwnedFd) -> Result<OwnedFd, Why> {
    let now = rustix::fs::fstat(&fd).map_err(failed)?;
    if now.st_dev == seen.st_dev && now.st_ino == seen.st_ino {
        Ok(fd)
    } else {
        Err(LOST)
    }
}

/// The size of a held file.
pub(super) fn size_of(fd: &OwnedFd) -> Result<u64, Why> {
    let stat = rustix::fs::fstat(fd).map_err(failed)?;
    Ok(u64::try_from(stat.st_size).unwrap_or(u64::MAX))
}

/// Read a held regular file whole, at most `limit` bytes. One byte past the
/// limit is read, so a file that grew since its size was taken is caught.
pub(super) fn read_held(fd: OwnedFd, limit: u64) -> Result<Vec<u8>, Why> {
    if size_of(&fd)? > limit {
        return Err(Why::TooLarge);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > limit {
        return Err(Why::TooLarge);
    }
    Ok(bytes)
}
