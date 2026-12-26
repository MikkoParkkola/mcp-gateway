// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the home image's tool runner reads from a tool: which stream, how
//! long, and whether that is all of it.

use std::time::Instant;

/// Which of a tool's streams a step keeps, and how long its last drain
/// waits once the tool has exited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Output {
    /// Standard output, until the pipe runs empty: enough for output that
    /// names something (the attach's disk), and a helper that keeps the
    /// pipe open never holds the step.
    Exit,
    /// Standard output, until the pipe reaches its end within the deadline:
    /// output used as evidence (a listing) must be all there is.
    End,
    /// The error stream, until it runs empty: the tool's own words for a
    /// failure that is reported to the user.
    Errors,
}

/// What a tool printed, and whether that is all of it.
#[derive(Debug, Default)]
pub(crate) struct Printed {
    pub(crate) bytes: Vec<u8>,
    /// The pipe could be read and nothing past [`OUTPUT_MAX`] was printed.
    pub(crate) complete: bool,
    /// The pipe reached its end within the deadline. An empty pipe is not
    /// an end: another process may still hold its write side and print
    /// more, so output used as evidence needs this.
    pub(crate) closed: bool,
}

impl Printed {
    /// Read what `out` holds now, without blocking: at most [`DRAIN_PASS`]
    /// chunks in one pass, and nothing once `until` has passed, so a tool
    /// that keeps printing cannot hold the caller past its deadline. True
    /// when the pipe had nothing more to give (empty or closed). Past
    /// [`OUTPUT_MAX`] the rest is read and dropped (so the tool is never
    /// stalled) and the output is marked incomplete; a read error also
    /// marks it incomplete.
    pub(crate) fn drain(&mut self, out: &mut std::fs::File, until: Instant) -> bool {
        use std::io::Read as _;
        let mut chunk = [0u8; 4096];
        for _ in 0..DRAIN_PASS {
            if Instant::now() >= until {
                return false;
            }
            match out.read(&mut chunk) {
                Ok(0) => {
                    self.closed = true;
                    return true;
                }
                Ok(n) => {
                    let room = usize::try_from(OUTPUT_MAX)
                        .map_or(0, |max| max.saturating_sub(self.bytes.len()));
                    if n > room {
                        self.complete = false;
                    }
                    self.bytes.extend_from_slice(&chunk[..n.min(room)]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.complete = false;
                    return true;
                }
            }
        }
        false
    }

    /// The tool's last line, disk names taken out, as a refusal adds it to
    /// its step: ` (<words>)`, or nothing when it printed none. The last one
    /// alone, because newer systems print a warning first.
    pub(crate) fn reason(&self) -> String {
        let text = String::from_utf8_lossy(&self.bytes);
        let last = text.lines().map(without_disk_names);
        let last = last.filter(|line| !line.is_empty()).next_back();
        last.map(|line| format!(" ({line})")).unwrap_or_default()
    }
}

/// `text` with every word that names a disk (`/dev/disk4s1`, `/dev/rdisk4`,
/// `"disk4"`) replaced by "a disk", trimmed.
pub(crate) fn without_disk_names(text: &str) -> String {
    // A word names a disk when any piece of it does (`"disk4"`,
    // `device=/dev/disk4`, `/dev/disk4s1:`).
    let names_disk = |word: &str| {
        word.split(|c: char| !c.is_ascii_alphanumeric() && c != '/')
            .any(|piece| {
                let name = piece.strip_prefix("/dev/").unwrap_or(piece);
                let name = name.strip_prefix('r').unwrap_or(name);
                name.strip_prefix("disk")
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            })
    };
    text.split_whitespace()
        .map(|word| if names_disk(word) { "a disk" } else { word })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The most 4 KiB chunks one drain pass reads before the caller checks the
/// tool and its deadline again.
const DRAIN_PASS: usize = 64;

/// The most of a tool's output kept. The attach prints a few lines; the
/// listing grows with every image attached on the machine (simulator
/// runtimes and disk images on a developer's Mac), so the cap is generous:
/// a listing past it is unknown, and previews would refuse.
pub(crate) const OUTPUT_MAX: u64 = 1 << 20;
