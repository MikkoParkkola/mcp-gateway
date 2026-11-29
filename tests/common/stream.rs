// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a child's output stream to its end under a deadline: the one shape the piped helper and the terminal
//! helper share. Each chunk goes over a channel as soon as it is read, so a row that fails still shows what was read;
//! a stream still open at the deadline (a grandchild holding it) fails the row instead of hanging it; and a read
//! error fails the row instead of passing a cut-off stream as whole.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Instant;

/// A stream being read on its own thread.
pub struct Reading(Receiver<io::Result<Vec<u8>>>);

/// Start reading `source` to its end. `is_end` says which read error is the normal end (EIO on a Linux terminal
/// leader once every follower copy is closed); every other error fails the row.
pub fn start<R: Read + Send + 'static>(mut source: R, is_end: fn(&io::Error) -> bool) -> Reading {
    let (sent, chunks) = mpsc::channel();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match source.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if sent.send(Ok(chunk[..n].to_vec())).is_err() {
                        break; // nobody waits any more
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !is_end(&e) {
                        let _ = sent.send(Err(e));
                    }
                    break;
                }
            }
        }
    });
    Reading(chunks)
}

/// For a pipe: no read error is its end.
pub fn no_error_ends(_: &io::Error) -> bool {
    false
}

impl Reading {
    /// Everything the stream carried, once it has ended by `until`. `Err` says why not (a read error, or the stream
    /// still open at `until`) and keeps what was read before.
    pub fn wait(self, until: Instant) -> Result<Vec<u8>, (String, Vec<u8>)> {
        let mut bytes = Vec::new();
        loop {
            // The deadline is checked on every pass: a zero-length wait still hands over queued chunks, so a stream
            // that never stops writing would otherwise keep this loop going past it.
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return Err((
                    "the stream was still open at the deadline".to_owned(),
                    bytes,
                ));
            };
            match self.0.recv_timeout(left) {
                Ok(Ok(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(Err(e)) => return Err((format!("a read failed: {e}"), bytes)),
                Err(RecvTimeoutError::Disconnected) => return Ok(bytes),
                Err(RecvTimeoutError::Timeout) => {
                    return Err((
                        "the stream was still open at the deadline".to_owned(),
                        bytes,
                    ));
                }
            }
        }
    }

    /// What the stream carried by `until`, whether or not it ended: for a failure message.
    pub fn shown(self, until: Instant) -> String {
        let bytes = match self.wait(until) {
            Ok(bytes) | Err((_, bytes)) => bytes,
        };
        String::from_utf8_lossy(&bytes).into_owned()
    }
}
