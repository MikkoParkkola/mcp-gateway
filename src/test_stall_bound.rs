// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test support for rows on a paused tokio clock: the runtime they run on,
//! a real-time bound that turns a stalled row into a failure.

/// A current-thread runtime with time on, NOT yet paused: each row calls
/// `tokio::time::pause()` first, inside its own fn, where the timing check
/// (scripts/dev/check-timing-asserts.py) sees the pause. A runtime built
/// already paused would make that call panic.
pub(crate) fn clock_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// `row`'s value, run on its own thread. The paused-clock rows rely on tokio
/// moving an idle paused clock to its next timer; if that ever fails, a row
/// would stall instead of failing, and this bound makes it fail.
pub(crate) fn within_thirty_real_seconds<T: Send + 'static>(
    row: impl FnOnce() -> T + Send + 'static,
) -> T {
    use std::sync::mpsc::RecvTimeoutError;
    let (done, answered) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let _ = done.send(row());
    });
    // limit-under-test (fires-only): the bound fires only when a row has already stalled
    match answered.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(value) => value,
        Err(RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().expect_err("the row panicked"))
        }
        Err(RecvTimeoutError::Timeout) => panic!("the row stalled for 30 s of real time"),
    }
}
