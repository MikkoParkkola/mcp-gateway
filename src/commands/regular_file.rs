// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Read a config file the way the gateway's own reader opens it, for the
//! commands that read it a second time (`doctor`, `upgrade`).

use crate::wiped_bytes::{ReadFault, WipedBytes, WipedText};
use std::path::Path;

/// The text of the regular file at `path`.
///
/// Opens on Unix with `O_NONBLOCK | O_NOCTTY`, following a symlink (a
/// Kubernetes `ConfigMap` mount is one), and refuses anything the opened
/// handle does not report as a regular file, so a FIFO or a device is refused
/// at once instead of blocking or reading without end. Like the gateway's
/// reader, it sets no size limit on a regular file.
///
/// # Errors
///
/// The open or read error, or `InvalidInput` for a path that is not a
/// regular file.
pub(super) fn read_regular_text(path: &Path) -> std::io::Result<WipedText> {
    let file = crate::open_nonblocking::open_nonblocking(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // Read from the handle opened and checked above into a wiping owner, so
    // the text, and any buffer it outgrows, is zeroed when it is dropped.
    let bytes = WipedBytes::read(&file, None, None).map_err(|fault| match fault {
        ReadFault::Io(e) => e,
        ReadFault::OverLimit(_) => std::io::Error::other("no limit was set"),
    })?;
    WipedText::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// Row W8 (v-a), D5b PR 3a: what this reader returns is a wiping owner, so
/// the file's text is zeroed when the caller lets it go. The row never looks
/// inside the value, only at the owners' test probe once it has dropped.
#[cfg(tp2)]
#[cfg(test)]
mod wipe_tests {
    use std::io::Write as _;

    use crate::wiped_bytes::{probe_allocations, probe_any_holds, probe_reset, probe_wipes};

    #[test]
    fn w8_v_a_the_text_read_is_zeroed_when_it_drops() {
        let body = "backends:\n  va:\n    command: W8-VA-MARKER-0123456789abc\n";
        let mut source = tempfile::NamedTempFile::new().expect("temp file");
        source.write_all(body.as_bytes()).expect("fill it");
        probe_reset();
        let text = super::read_regular_text(source.path()).expect("a regular file reads");
        drop(text);
        assert!(
            !probe_allocations().is_empty(),
            "the read made no owner: it filled a plain buffer"
        );
        assert!(
            probe_wipes()
                .iter()
                .any(|w| w.bytes.len() == body.len() && w.bytes.iter().all(|b| *b == 0)),
            "no zeroed record of the file's length once the text dropped"
        );
        assert!(!probe_any_holds(b"W8-VA-MARKER"));
    }
}
