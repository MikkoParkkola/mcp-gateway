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
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Whether a `/proc/<pid>/stat` text names a program other than `sleep`;
/// `false` unless the whole record parses, so the caller stays fail-closed.
fn names_other_than_sleep(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    let name = text
        .split_once('(')
        .and_then(|(_, rest)| rest.rsplit_once(')'))
        .map(|(name, _)| name);
    parse_stat(&text).is_some() && name.is_some_and(|name| name != "sleep")
}

/// The state, parent and session in one `/proc/<pid>/stat` text.
fn parse_stat(text: &str) -> Option<Stat> {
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

/// Every pid `/proc` lists now. A listing that cannot be read, or an entry
/// it cannot return, fails the row: a short answer would read as "those
/// processes are gone".
pub(crate) fn pids() -> Vec<u32> {
    let entries = std::fs::read_dir("/proc").expect("/proc lists the processes");
    let names = entries.map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()));
    listed(names.map(|n| n.map_err(|e| e.to_string()))).unwrap_or_else(|why| panic!("{why}"))
}

/// The pids among `/proc`'s entry names; any entry that failed to read
/// fails the whole listing.
fn listed(names: impl Iterator<Item = Result<String, String>>) -> Result<Vec<u32>, String> {
    let mut pids = Vec::new();
    for name in names {
        let name = name.map_err(|e| format!("a /proc entry could not be read: {e}"))?;
        pids.extend(name.parse::<u32>().ok());
    }
    Ok(pids)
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
/// race with a process that exited between the listing and the read. An
/// unreadable `cmdline` beside a `stat` that parses and names a program
/// other than `sleep` is not counted: that pid is never a marked sleeper.
/// Any other failed read fails the row, naming the pid and the error.
pub(crate) fn sleeping_each(markers: &[&str]) -> Vec<Vec<u32>> {
    let mut found = vec![Vec::new(); markers.len()];
    for pid in pids() {
        let read =
            |what: &str| std::fs::read(format!("/proc/{pid}/{what}")).map_err(|e| e.to_string());
        let cmdline = read("cmdline");
        // `stat` only for a marked sleeper, or a command line not read.
        if cmdline
            .as_ref()
            .is_ok_and(|raw| marked_at(markers, raw).is_none())
        {
            continue;
        }
        let stat = read("stat");
        let probe = (cmdline.is_err() || stat.is_err()).then(|| {
            match std::fs::symlink_metadata(format!("/proc/{pid}")) {
                Ok(_) => Probe::Found,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::NotFound,
                Err(e) => Probe::OtherError(e.to_string()),
            }
        });
        match judge(markers, &cmdline, &stat, probe.as_ref()) {
            Judged::Counted(at) => found[at].push(pid),
            Judged::NotCounted | Judged::Exited => {}
            Judged::Fail(why) => panic!("/proc/{pid}: {why}"),
        }
    }
    found
}

/// Waits until no live `sleep <marker>` is left, scanning every `poll`, else
/// fails naming each one left with its state and parent. Only a scan started
/// within `within` can pass.
pub(crate) fn wait_gone(
    marker: &str,
    within: std::time::Duration,
    poll: std::time::Duration,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + within;
    let mut left = None;
    while std::time::Instant::now() < deadline {
        let found = sleeping(marker);
        if found.is_empty() {
            return Ok(());
        }
        left = Some(found);
        std::thread::sleep(poll);
    }
    let Some(left) = left else {
        return Err(format!("no scan for sleep {marker} ran within {within:?}"));
    };
    let each: Vec<String> = left
        .into_iter()
        .map(|pid| match stat(pid) {
            Some(s) => format!("pid {pid} in state {} under parent {}", s.state, s.parent),
            None => format!("pid {pid}, gone since the last scan"),
        })
        .collect();
    Err(format!(
        "sleep {marker} left after {within:?}: {}",
        each.join("; ")
    ))
}

/// What the existence probe of `/proc/<pid>` answered after a failed read.
#[derive(Debug)]
enum Probe {
    Found,
    NotFound,
    OtherError(String),
}

/// What one pid's reads mean for the scan.
#[derive(Debug, PartialEq, Eq)]
enum Judged {
    /// A live `sleep <markers[i]>`.
    Counted(usize),
    /// Some other process, or a zombie.
    NotCounted,
    /// A read failed because the process exited after the listing.
    Exited,
    /// Nothing can be said safely; the row fails.
    Fail(String),
}

/// Which of `markers` a raw `cmdline` runs as exactly `sleep <marker>`, matched
/// on the program's file name and the one argument. Only the closing NUL is
/// dropped, so an empty argument still counts as one.
fn marked_at(markers: &[&str], raw: &[u8]) -> Option<usize> {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    let args: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    let program = args
        .first()
        .map(|p| p.rsplit(|b| *b == b'/').next().unwrap_or(*p));
    (program == Some(b"sleep".as_slice()) && args.len() == 2)
        .then(|| markers.iter().position(|m| args[1] == m.as_bytes()))
        .flatten()
}

/// The decision, with no I/O: a failed read is an exit only when the probe
/// answered `NotFound`, and an unreadable `cmdline` is not counted when the
/// parsed `stat` names another program; any other answer fails the row.
fn judge(
    markers: &[&str],
    cmdline: &Result<Vec<u8>, String>,
    stat: &Result<Vec<u8>, String>,
    probe: Option<&Probe>,
) -> Judged {
    let after_failed = |what: &str, err: &str| match probe {
        Some(Probe::NotFound) => Judged::Exited,
        Some(Probe::Found) => Judged::Fail(format!("{what} unreadable while listed: {err}")),
        Some(Probe::OtherError(p)) => {
            Judged::Fail(format!("{what} unreadable ({err}), probe: {p}"))
        }
        None => Judged::Fail(format!("{what} unreadable ({err}), not probed")),
    };
    let raw = match cmdline {
        Ok(raw) => raw,
        // `stat` is world-readable: a pid it names as another program is
        // never a marked sleeper, whatever keeps its command line from us.
        Err(_) if stat.as_ref().is_ok_and(|t| names_other_than_sleep(t)) => {
            return Judged::NotCounted;
        }
        Err(err) => return after_failed("cmdline", err),
    };
    let Some(at) = marked_at(markers, raw) else {
        return Judged::NotCounted;
    };
    let text = match stat {
        Ok(text) => String::from_utf8_lossy(text),
        Err(err) => return after_failed("stat", err),
    };
    match parse_stat(&text) {
        Some(s) if s.live() => Judged::Counted(at),
        Some(_) => Judged::NotCounted,
        None => Judged::Fail(format!("stat does not parse: {text:?}")),
    }
}

// The decision's rows: one per case a review raised, with no `/proc`.
#[cfg(tp4)]
#[cfg(test)]
mod judged {
    use super::{Judged, Probe, judge, listed, wait_gone};

    const MARK: &str = "120.42";

    /// An empty answer counts only from a scan that started in time.
    #[test]
    fn a_scan_that_would_start_past_the_bound_fails() {
        let zero = std::time::Duration::ZERO;
        assert!(wait_gone("120.00000000000", zero, zero).is_err());
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "judge takes each read as a Result; the wrapper spares Ok(...) at every row"
    )]
    fn ok(bytes: &str) -> Result<Vec<u8>, String> {
        Ok(bytes.as_bytes().to_vec())
    }

    fn sleeper() -> Result<Vec<u8>, String> {
        ok(&format!("/bin/sleep\0{MARK}\0"))
    }

    fn stat_in(state: char) -> Result<Vec<u8>, String> {
        ok(&format!("77 (sleep) {state} 1 77 77 0 -1"))
    }

    #[test]
    fn a_healthy_sleeper_is_counted() {
        assert_eq!(
            judge(&[MARK], &sleeper(), &stat_in('S'), None),
            Judged::Counted(0)
        );
        // An empty argument before the marker makes it no marked sleeper.
        let padded = ok(&format!("/bin/sleep\0\0{MARK}\0"));
        assert_eq!(
            judge(&[MARK], &padded, &stat_in('S'), None),
            Judged::NotCounted
        );
    }

    #[test]
    fn a_zombie_is_not_counted() {
        assert_eq!(
            judge(&[MARK], &sleeper(), &stat_in('Z'), None),
            Judged::NotCounted
        );
    }

    #[test]
    fn a_cmdline_read_failure_with_the_pid_still_found_fails() {
        let failed = Err("EIO".to_owned());
        let judged = judge(&[MARK], &failed, &stat_in('S'), Some(&Probe::Found));
        assert!(matches!(judged, Judged::Fail(_)), "{judged:?}");
    }

    #[test]
    fn another_program_with_an_unreadable_cmdline_is_not_counted() {
        let failed = Err("EACCES".to_owned());
        let other = ok("88 (sshd) S 1 88 88 0 -1");
        let judged = judge(&[MARK], &failed, &other, Some(&Probe::Found));
        assert_eq!(judged, Judged::NotCounted);
    }

    #[test]
    fn an_unreadable_cmdline_beside_an_unparseable_stat_fails() {
        let failed = Err("EACCES".to_owned());
        let judged = judge(&[MARK], &failed, &ok("88 (sshd)"), Some(&Probe::Found));
        assert!(matches!(judged, Judged::Fail(_)), "{judged:?}");
    }

    #[test]
    fn a_cmdline_read_failure_with_the_pid_not_found_is_an_exit() {
        let failed = Err("ESRCH".to_owned());
        let judged = judge(
            &[MARK],
            &failed,
            &Err("ESRCH".to_owned()),
            Some(&Probe::NotFound),
        );
        assert_eq!(judged, Judged::Exited);
    }

    #[test]
    fn a_probe_that_errors_fails() {
        let probe = Probe::OtherError("EACCES".to_owned());
        let judged = judge(&[MARK], &sleeper(), &Err("EACCES".to_owned()), Some(&probe));
        assert!(matches!(judged, Judged::Fail(_)), "{judged:?}");
    }

    #[test]
    fn an_unreadable_listing_entry_fails_the_listing() {
        let names = vec![
            Ok("1".to_owned()),
            Err("EIO".to_owned()),
            Ok("2".to_owned()),
        ];
        assert!(listed(names.into_iter()).is_err());
        let names = vec![
            Ok("1".to_owned()),
            Ok("self".to_owned()),
            Ok("2".to_owned()),
        ];
        assert_eq!(listed(names.into_iter()), Ok(vec![1, 2]));
    }
}
