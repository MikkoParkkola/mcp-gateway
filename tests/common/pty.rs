// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A pseudo-terminal for rows that need a real terminal on a child's standard streams. Linux only, like every row
//! that uses it: the rule and piped rows cover the same decision on every OS, because the product asks std's
//! `IsTerminal` (lead ruling 2026-11-28).
#![cfg(target_os = "linux")]
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// How long any child started here may run before the row fails (the spec's deadline for every child).
pub const DEADLINE: Duration = Duration::from_secs(10);

/// A new pseudo-terminal: the leader the row keeps, and the follower a child gets as its terminal.
pub fn open() -> (OwnedFd, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let leader = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("open a pseudo-terminal");
    grantpt(&leader).expect("grant");
    unlockpt(&leader).expect("unlock");
    let name = ptsname(&leader, Vec::new()).expect("follower name");
    let follower = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().expect("utf-8"))
        .expect("open the follower");
    (leader, follower)
}

/// A child's run on a terminal: how it exited, and everything the terminal showed (its output and the echoed input).
pub struct Ran {
    pub status: ExitStatus,
    pub screen: String,
}

/// Run `command` with one terminal as its stdin, stdout and stderr. `typed` is put on the terminal before the child
/// starts (each answer ends with a newline), so a question finds its answer waiting. The leader is read until the
/// child and every copy of the follower are gone (EIO on Linux is the end of output). Past `DEADLINE` the child is
/// killed and reaped, and the row fails with what it showed.
pub fn run(mut command: Command, typed: &str) -> Ran {
    let (leader, follower) = open();
    let mut leader = std::fs::File::from(leader);
    leader
        .write_all(typed.as_bytes())
        .expect("type on the terminal");
    command
        .stdin(Stdio::from(
            follower.try_clone().expect("follower for stdin"),
        ))
        .stdout(Stdio::from(
            follower.try_clone().expect("follower for stdout"),
        ))
        .stderr(Stdio::from(follower));
    let mut child = command.spawn().expect("start the child on the terminal");
    drop(command); // the follower copies held by the command go, so the leader reaches its end with the child
    let mut reader = leader.try_clone().expect("leader for reading");
    let (sent, screen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break, // end of output: EOF, or EIO once the follower is closed
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = sent.send(String::from_utf8_lossy(&bytes).into_owned());
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            drop(leader);
            let shown = screen
                .recv_timeout(Duration::from_secs(1))
                .unwrap_or_default();
            panic!("the child ran past {DEADLINE:?} on the terminal; it showed:\n{shown}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(leader);
    // A reader that never sees the end (a leftover copy of the follower) fails the row instead of hanging the suite.
    let left = DEADLINE
        .saturating_sub(started.elapsed())
        .max(Duration::from_secs(1));
    let screen = screen
        .recv_timeout(left)
        .expect("the terminal's output ended within the deadline");
    Ran { status, screen }
}
