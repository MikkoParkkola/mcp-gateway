// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a process's start-time environment holds one exact entry, decoded
//! from the bytes `KERN_PROCARGS2` returns (ADR-030's amendment for the macOS
//! preview's escapee scan), and the scan's view of a process. Plain safe code
//! over a byte slice, so its rows run on every host; the system calls behind
//! it live in the macOS process-table module.
//!
//! The layout: `argc` as a native-endian `i32`, the executable path and its
//! NUL, NUL padding, `argc` NUL-terminated arguments, then the environment
//! entries, each NUL-terminated, up to an empty entry or the end. The padding
//! and empty leading arguments look alike, so every split of the NULs after
//! the path into padding and up to `argc` empty arguments is read; when two
//! splits disagree, the answer is `Unreadable`, never a guess.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the macOS flip wires the escapee scan to start_preview"
    )
)]

/// Whether the marker entry is in a process's environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Present,
    Absent,
    /// The environment could not be read, or not read unambiguously.
    Unreadable,
}

/// One process's identity, as the escapee scan reads it from the macOS
/// process table (`proc_pidinfo`, flavour `PROC_PIDT_BSDINFOWITHUNIQID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ident {
    Known {
        /// Grows with every process the kernel makes; exec keeps it.
        uniqueid: u64,
        /// Changes on every exec; with the pid it names one program image.
        idversion: u32,
        ruid: u32,
        euid: u32,
        zombie: bool,
    },
    /// No such process.
    Gone,
    /// Not ours to read (EPERM): another user's process, or a set-uid one.
    Denied,
    /// The read failed or returned the wrong size; says nothing.
    Failed,
}

/// What a kill bound to one identity did. ESRCH never means "gone": the
/// process may have exec'd and taken a new idversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Killed {
    Sent,
    /// No process with that pid and idversion: nothing was sent.
    NoSuchIdentity,
    /// Refused, failed, or the call is missing on this macOS.
    Failed,
}

/// The escapee scan's pid list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Listed {
    /// The fill left a slot free: every process was listed.
    Whole(Vec<u32>),
    /// The fill used every slot: pids may be missing.
    MaybeCut(Vec<u32>),
}

/// The most empty leading arguments a reading may assume; a record that
/// allows more is unreadable, which the scan reports rather than guesses.
const SPLITS: usize = 64;

/// Whether `bytes`, a `KERN_PROCARGS2` record, holds an environment entry
/// equal to `marker` (the whole `NAME=value` entry).
pub(crate) fn decode(bytes: &[u8], marker: &[u8]) -> Mark {
    let Some((head, rest)) = bytes.split_first_chunk::<4>() else {
        return Mark::Unreadable;
    };
    let Ok(argc) = usize::try_from(i32::from_ne_bytes(*head)) else {
        return Mark::Unreadable;
    };
    let Some(path_end) = rest.iter().position(|&b| b == 0) else {
        return Mark::Unreadable;
    };
    let after = &rest[path_end + 1..];
    let nuls = after.iter().take_while(|&&b| b == 0).count();
    // The last `empty` NULs of the run may be empty leading arguments, at
    // most `argc` of them; the rest is padding.
    let most = nuls.min(argc);
    if most > SPLITS {
        return Mark::Unreadable;
    }
    let mut seen = None;
    for empty in 0..=most {
        let reading = read_split(&after[nuls - empty..], argc, marker);
        match seen {
            None => seen = Some(reading),
            Some(earlier) if earlier != reading => return Mark::Unreadable,
            Some(_) => {}
        }
    }
    seen.unwrap_or(Mark::Unreadable)
}

/// One reading: `argc` arguments skipped from the start of `strings`, then
/// the environment searched for `marker`.
fn read_split(strings: &[u8], argc: usize, marker: &[u8]) -> Mark {
    let mut at = strings;
    for _ in 0..argc {
        let Some(end) = at.iter().position(|&b| b == 0) else {
            return Mark::Unreadable;
        };
        at = &at[end + 1..];
    }
    loop {
        if at.is_empty() {
            return Mark::Absent;
        }
        let Some(end) = at.iter().position(|&b| b == 0) else {
            // An entry the record cut off: it may be the marker.
            return Mark::Unreadable;
        };
        let entry = &at[..end];
        if entry.is_empty() {
            // The environment ends here, but more data follows: if the
            // marker is in it, which part it belongs to is not certain.
            let later = at[end + 1..].split(|&b| b == 0).any(|e| e == marker);
            return if later {
                Mark::Unreadable
            } else {
                Mark::Absent
            };
        }
        if entry == marker {
            return Mark::Present;
        }
        at = &at[end + 1..];
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "procargs_tests.rs"]
mod tests;
