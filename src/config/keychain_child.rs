// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One run of a keychain's command-line tool, bounded in time.

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::keychain::{KeychainError, WipedBytes};

/// What a finished child produced; stdout is wiped on drop.
pub(super) struct Finished {
    /// The exit code. None when a signal ended it: whatever it had asked of
    /// the service may still happen.
    pub(super) code: Option<i32>,
    pub(super) stdout: WipedBytes,
}

/// Runs `program` with `args`, writing `stdin` to it if given, waiting at
/// most `bound` for the write and the exit together. A child past the bound
/// is killed and reaped before this returns. Stderr is dropped: it can carry
/// nothing an operator needs that the reason lacks.
pub(super) fn run(
    program: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    bound: Duration,
) -> Result<Finished, KeychainError> {
    // A write or delete must not begin once the caller's time is up.
    if bound.is_zero() {
        return Err(KeychainError::Timeout);
    }
    let deadline = Instant::now() + bound;
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let spawned = crate::transport::spawn_alone(|| command.spawn());
    // Any spawn error is final: a missing or unusable tool is unavailable.
    let mut child = spawned
        .map_err(|_| KeychainError::Unavailable(format!("{} could not start", display(program))))?;
    // The value is written on its own thread, so a child that never reads
    // cannot stall past the bound; killing it breaks the pipe and ends the
    // write. The thread owns a wiped copy, and closes stdin when done.
    let writer = match (stdin, child.stdin.take()) {
        (Some(value), Some(mut pipe)) => {
            let value = WipedBytes::new(value.to_vec());
            let spawned = std::thread::Builder::new()
                .name("keychain-stdin".into())
                .spawn(move || {
                    let _ = pipe.write_all(value.expose_bytes());
                });
            let Ok(handle) = spawned else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(KeychainError::Unavailable(
                    "no thread to write the keychain value".into(),
                ));
            };
            Some(handle)
        }
        _ => None,
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(writer) = writer {
                    let _ = writer.join();
                }
                return Err(KeychainError::Timeout);
            }
        }
    };
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    // ponytail: stdout is read after exit, so a child that writes more than
    // the pipe buffer (64 KiB) blocks until the bound. Replies here are a few
    // hundred bytes and secrets at most 8 KiB; read on a thread if that changes.
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_end(&mut stdout);
    }
    Ok(Finished {
        code: status.code(),
        stdout: WipedBytes::new(stdout),
    })
}

fn display(program: &Path) -> String {
    program.file_name().map_or_else(
        || program.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}
