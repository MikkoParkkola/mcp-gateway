// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a child's output stream to its end under a deadline: the one shape the piped helper and the terminal
//! helper share. Each chunk goes over a channel as soon as it is read, so a row that fails still shows what was read;
//! a stream still open at the deadline (a grandchild holding it) fails the row instead of hanging it; and a read
//! error fails the row instead of passing a cut-off stream as whole.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::io::{self, Read};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// What the reader thread hands over.
pub enum Piece {
    /// Bytes read, in order.
    Bytes(Vec<u8>),
    /// A read failed with an error `is_end` does not name.
    Failed(io::Error),
    /// The stream carried more than `KEPT_BYTES`: the first `KEPT_BYTES` were handed over; the reader keeps reading
    /// and discarding the rest until the stream ends.
    OverCap,
}

/// A stream being read on its own thread. Dropping it tells the reader thread that nobody waits any more.
pub struct Reading {
    pieces: Receiver<Piece>,
    waited_on: Arc<AtomicBool>,
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.waited_on.store(false, Ordering::Relaxed);
    }
}

/// How many bytes a stream may carry. The reader thread enforces it: it hands over at most `KEPT_BYTES`, then
/// `OverCap`, and from then on reads and discards, sending nothing. The channel is unbounded on purpose: a bounded one
/// blocked the reader while the caller was still waiting for the child to exit, so a child whose output filled it and
/// its pipe never exited (a false timeout). The cap bounds the memory instead: at most `KEPT_BYTES` and one `OverCap`
/// are ever queued or kept.
pub const KEPT_BYTES: usize = 4 * 1024 * 1024;

/// Start reading `source` to its end. `is_end` says which read error is the normal end (EIO on a Linux terminal
/// leader once every follower copy is closed); every other error fails the row.
pub fn start<R: Read + Send + 'static>(mut source: R, is_end: fn(&io::Error) -> bool) -> Reading {
    let (sent, pieces) = mpsc::channel();
    let waited_on = Arc::new(AtomicBool::new(true));
    let still_waited_on = Arc::clone(&waited_on);
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        let mut handed = 0;
        let mut over = false;
        loop {
            match source.read(&mut chunk) {
                Ok(0) => break,
                Ok(_) if over => {
                    // Past the cap: keep reading and discarding, so a writer is never left blocked on a full pipe
                    // (a child that cannot exit would turn the cap into a false timeout), and queue nothing. The
                    // thread still ends with its caller: once the `Reading` is dropped, the flag says so. The flag is
                    // seen only after a read returns, so it cannot interrupt a read that blocks: a stream that goes
                    // quiet but stays open keeps this thread until it ends (the row's own wait is bounded regardless).
                    if !still_waited_on.load(Ordering::Relaxed) {
                        break;
                    }
                }
                Ok(n) => {
                    let room = KEPT_BYTES - handed;
                    let take = n.min(room);
                    handed += take;
                    let gone = sent.send(Piece::Bytes(chunk[..take].to_vec())).is_err();
                    if take < n {
                        over = true;
                        if sent.send(Piece::OverCap).is_err() {
                            break;
                        }
                    } else if gone {
                        break; // nobody waits any more
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !is_end(&e) {
                        let _ = sent.send(Piece::Failed(e));
                    }
                    break;
                }
            }
        }
    });
    Reading { pieces, waited_on }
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
    /// A reading over pieces the caller sends itself: for the reader's own rows, which need a queue already holding
    /// pieces before `wait` starts.
    pub fn of(pieces: Receiver<Piece>) -> Self {
        Self {
            pieces,
            waited_on: Arc::new(AtomicBool::new(true)),
        }
    }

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
            match self.pieces.recv_timeout(left) {
                Ok(Piece::Bytes(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(Piece::OverCap) => {
                    return Err((
                        format!("the stream carried more than {KEPT_BYTES} bytes"),
                        bytes,
                    ));
                }
                Ok(Piece::Failed(e)) => return Err((format!("a read failed: {e}"), bytes)),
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
