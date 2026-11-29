// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a child's output stream to its end under a deadline: the one shape the piped helper and the terminal
//! helper share. Each chunk goes over a channel as soon as it is read, so a row that fails still shows what was read;
//! a stream still open at the deadline (a grandchild holding it) fails the row instead of hanging it; and a read
//! error fails the row instead of passing a cut-off stream as whole.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::io::{self, Read};
use std::process::Child;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// A stream being read on its own thread.
pub struct Reading(Receiver<io::Result<Vec<u8>>>);

/// How many read chunks may wait in the channel. Bounded: when nobody drains the channel, the reader thread blocks
/// on the full channel instead of queuing a flooding stream without limit. This rests on the std contract for
/// `sync_channel(bound)`: "`send` ... will block if the buffer is full" (std::sync::mpsc::SyncSender::send), so at
/// most `QUEUED_CHUNKS` chunks are ever queued.
pub const QUEUED_CHUNKS: usize = 16;

/// How many bytes `wait` keeps. A stream that carries more fails the row with its first `KEPT_BYTES`: the queue bound
/// alone cannot stop a reader that `wait` keeps draining from growing the row's buffer without limit.
pub const KEPT_BYTES: usize = 4 * 1024 * 1024;

/// Start reading `source` to its end. `is_end` says which read error is the normal end (EIO on a Linux terminal
/// leader once every follower copy is closed); every other error fails the row.
pub fn start<R: Read + Send + 'static>(mut source: R, is_end: fn(&io::Error) -> bool) -> Reading {
    let (sent, chunks) = mpsc::sync_channel(QUEUED_CHUNKS);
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

/// Kill `child` and reap it, giving up at `until`: a child that does not die must not hang the row past the bound the
/// readers already keep (it is left behind, and the row fails anyway).
pub fn kill_within(child: &mut Child, until: Instant) {
    let _ = child.kill();
    while Instant::now() < until {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Reading {
    /// Everything the stream carried, once it has ended by `until`. `Err` says why not (a read error, the stream still
    /// open at `until`, or more than `KEPT_BYTES`) and keeps what was read before (at most `KEPT_BYTES`).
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
                Ok(Ok(chunk)) => {
                    let room = KEPT_BYTES - bytes.len();
                    if chunk.len() > room {
                        bytes.extend_from_slice(&chunk[..room]);
                        return Err((
                            format!("the stream carried more than {KEPT_BYTES} bytes"),
                            bytes,
                        ));
                    }
                    bytes.extend_from_slice(&chunk);
                }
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
