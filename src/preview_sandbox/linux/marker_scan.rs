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

/// [`sleeping`] for each marker, from one pass over `/proc`, so the answers
/// describe the same moment.
pub(crate) fn sleeping_each(markers: &[&str]) -> Vec<Vec<u32>> {
    let mut found = vec![Vec::new(); markers.len()];
    for pid in pids() {
        let args = argv(pid);
        let program = args.first().map(|p| p.rsplit('/').next().unwrap_or(p));
        if program != Some("sleep") || args.len() != 2 {
            continue;
        }
        let Some(at) = markers.iter().position(|m| args[1] == *m) else {
            continue;
        };
        if stat(pid).is_some_and(Stat::live) {
            found[at].push(pid);
        }
    }
    found
}
