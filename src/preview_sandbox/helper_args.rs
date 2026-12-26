// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What every OS's sandbox helper shares (ADR-027): its subcommand name, its
//! refusal exit status and line, the plan argument's decoding, the open
//! descriptor check, and the resource limits that are the same everywhere.

use std::ffi::OsString;
use std::os::fd::AsRawFd as _;
use std::process::ExitCode;

/// The helper subcommand, dispatched before the CLI parser and any runtime.
pub(crate) const SANDBOX: &str = "__preview-sandbox";
/// The refusal's exit status and line prefix: one definition the preview
/// route reads too.
pub(crate) use super::{REFUSED, REFUSED_AT};

/// The largest file a preview process may write: 512 MiB.
pub(crate) const FILE_SIZE: u64 = 512 << 20;
/// The most descriptors a preview process may hold.
pub(crate) const OPEN_FILES: u64 = 1024;
/// How many processes a preview may add to the user's current count.
pub(crate) const PROCESS_HEADROOM: u64 = 256;

/// The one refusal every helper stage gives: `step` on stderr, exit
/// [`REFUSED`]. Control characters in `step` (a path, an OS error, a plan
/// field) are written as `\u{..}` escapes, so the refusal is always one
/// line the gateway can read and nothing in it can steer a terminal.
pub(crate) fn refuse(step: &str) -> ExitCode {
    let step = escape_controls(step);
    eprintln!("{REFUSED_AT}{step}");
    ExitCode::from(REFUSED)
}

/// `text` with every control character escaped as `\u{..}`, and with them
/// the line and paragraph separators and the bidirectional controls, which
/// are not `Cc` but can still break a line or reorder what a reader sees.
pub(crate) fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let steering = matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || steering {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// The JSON plan argument `arg`, or the refusal text ([`decode_text`]).
pub(crate) fn decode<T: serde::de::DeserializeOwned>(arg: Option<&OsString>) -> Result<T, String> {
    let arg = arg
        .and_then(|a| a.to_str())
        .ok_or("a missing plan argument")?;
    decode_text(arg)
}

/// The JSON plan in `text`, or the refusal text. Paths and environment values
/// in a plan can be secret, and serde's own messages quote what they reject,
/// so an error says only what kind it is and where.
pub(crate) fn decode_text<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    use serde_json::error::Category;
    serde_json::from_str(text).map_err(|e| {
        let kind = match e.classify() {
            Category::Syntax => "malformed JSON",
            Category::Data => "a field missing, unknown or of the wrong type or value",
            Category::Eof => "JSON that ends too early",
            Category::Io => "an argument that could not be read",
        };
        format!(
            "reading the plan ({kind} at line {} column {})",
            e.line(),
            e.column()
        )
    })
}

/// The descriptors above 2 in `open` other than `exempt`, sorted: what the
/// descriptor check refuses (D13: before the status, the Linux helper's own
/// control descriptor is exempt; after the close, nothing is).
pub(crate) fn extra_descriptors(open: &[u32], exempt: Option<u32>) -> Vec<u32> {
    let mut extra: Vec<u32> = open
        .iter()
        .copied()
        .filter(|fd| *fd > 2 && Some(*fd) != exempt)
        .collect();
    extra.sort_unstable();
    extra
}

/// Refuse if any descriptor other than 0 to 2 and `exempt` is open, as
/// `listing` (`/proc/self/fd` or `/dev/fd`) shows them. The Linux helper
/// closes inherited ones first, so there this is the second defence; on
/// macOS a descriptor inherited without close-on-exec fails the preview
/// closed instead of leaking into it, which matters twice there, since
/// Seatbelt keeps access through descriptors opened before the profile
/// applies.
pub(crate) fn check_descriptors(listing: &str, exempt: Option<u32>) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags};
    let listed = |e: rustix::io::Errno| format!("listing descriptors ({e})");
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let fd = rustix::fs::open(listing, flags, Mode::empty()).map_err(listed)?;
    // The listing's own descriptor is the one this call opened: known by
    // number, so it is left out by number, never by what it points at.
    let own = u32::try_from(fd.as_raw_fd()).ok();
    let mut open = Vec::new();
    for entry in rustix::fs::Dir::new(fd).map_err(listed)? {
        let entry = entry.map_err(listed)?;
        let number = entry.file_name().to_str().ok().and_then(|n| n.parse().ok());
        if let Some(number) = number
            && Some(number) != own
        {
            open.push(number);
        }
    }
    let extra = extra_descriptors(&open, exempt);
    if extra.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "checking descriptors (inherited: {extra:?}; the gateway was started with extra open files)"
        ))
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "helper_args_tests.rs"]
mod tests;
