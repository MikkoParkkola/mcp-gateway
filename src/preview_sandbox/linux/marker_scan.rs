// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The host's view of a preview's processes, read from `/proc`, for rows that
//! look for an escapee by its marker: the live processes that are exactly
//! `sleep <marker>`, and a process's state, parent and session. Standard
//! library only, so the lib rows and the integration crates share this one
//! file (`#[path]`), and no row keeps a scanner of its own.
#![allow(
    dead_code,
    reason = "each crate that includes this file uses part of it"
)]

/// What `/proc/<pid>/stat` says about one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    /// The state letter (`S`, `R`, `Z`, ...).
    pub(crate) state: char,
    /// The parent's pid.
    pub(crate) parent: u32,
    /// The session id.
    pub(crate) session: u32,
}

impl Stat {
    /// Running or sleeping, not a zombie or a dead entry.
    pub(crate) fn live(self) -> bool {
        !matches!(self.state, 'Z' | 'X' | 'x')
    }
}

/// `pid`'s state, parent and session; `None` once it is gone. The command
/// name in parentheses may hold spaces, so the fields are read after its
/// last closing parenthesis.
pub(crate) fn stat(pid: u32) -> Option<Stat> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_name) = text.rsplit_once(')')?;
    let mut fields = after_name.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let parent = fields.next()?.parse().ok()?;
    let _group = fields.next()?;
    let session = fields.next()?.parse().ok()?;
    Some(Stat {
        state,
        parent,
        session,
    })
}

/// `pid`'s argument vector; empty once it is gone (or for a kernel thread).
pub(crate) fn argv(pid: u32) -> Vec<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

/// Every pid `/proc` lists now. A `/proc` that cannot be read fails the row:
/// an empty answer would read as "every process is gone".
pub(crate) fn pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .expect("/proc lists the processes")
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

/// The live processes whose argument vector is exactly `sleep <marker>`,
/// matched on the program's file name and the one argument. `unshare` and
/// the helper carry the marker inside their own longer command lines, so
/// they never count.
pub(crate) fn sleeping(marker: &str) -> Vec<u32> {
    sleeping_each(&[marker]).swap_remove(0)
}

/// [`sleeping`] for each marker, from one pass over `/proc` (one listing,
/// then each pid read in turn).
///
/// No read error may count as "gone". A pid whose `cmdline` or `stat` cannot
/// be read counts as gone only when `/proc` no longer lists it, the normal
/// race with a process that exited between the listing and the read; any
/// other failed read fails the row, naming the pid and the error.
pub(crate) fn sleeping_each(markers: &[&str]) -> Vec<Vec<u32>> {
    let mut found = vec![Vec::new(); markers.len()];
    for pid in pids() {
        let raw = match std::fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(raw) => raw,
            Err(err) => {
                exited_or_fail(pid, "cmdline", &err);
                continue;
            }
        };
        let args: Vec<&[u8]> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).collect();
        let program = args
            .first()
            .map(|p| p.rsplit(|b| *b == b'/').next().unwrap_or(*p));
        if program != Some(b"sleep".as_slice()) || args.len() != 2 {
            continue;
        }
        let Some(at) = markers.iter().position(|m| args[1] == m.as_bytes()) else {
            continue;
        };
        match stat(pid) {
            Some(s) if s.live() => found[at].push(pid),
            Some(_) => {}
            None => exited_or_fail(
                pid,
                "stat",
                &std::io::Error::other("unreadable or unparsable"),
            ),
        }
    }
    found
}

/// A read of `pid`'s `what` failed: fine when the pid is gone from `/proc`
/// (it exited after the listing), a failed row otherwise.
fn exited_or_fail(pid: u32, what: &str, err: &std::io::Error) {
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "/proc/{pid}/{what} could not be read while the pid is still listed: {err}"
    );
}
