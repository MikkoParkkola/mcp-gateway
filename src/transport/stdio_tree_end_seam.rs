// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! Test-only parking places inside a handover, the reap and the first kill, so a row opens a race window by
//! parking a thread there, never by timing. Each is armed for one leader pid, so rows running at once never
//! share one; a parked thread waits until its gate is released (its drop releases it too), bounded so a hang
//! fails by name.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Where a thread parks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum At {
    /// A handover, before it publishes its tree's ending.
    BeforePublish,
    /// A handover, inside its snapshot (after it published).
    InSnapshot,
    /// A handover, after its first step and before it stops counting as in flight.
    BeforeInflightDrop,
    /// The reap, holding the ending's lock, before it collects the leader.
    BeforeReap,
    /// The first kill, holding the ending's lock, after its check and before its send.
    StartKillBeforeSend,
    /// The stop's return, right before its final copy of the list (keyed by that list, not a pid).
    BeforeFinalCopy,
    /// The stop's return, after its final pass and wait, right before it assembles R (keyed by the list).
    BeforeReport,
}

/// One armed place: reached by the parked thread, released by the row.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    reached: AtomicBool,
    released: AtomicBool,
}

/// Releases its gate when dropped, so a failed row never leaves a thread parked.
#[derive(Debug)]
pub(crate) struct Armed(Arc<Gate>);

static ARMED: Mutex<Vec<(At, usize, Arc<Gate>)>> = Mutex::new(Vec::new());

/// The longest any parked thread or waiting row waits: only a hang reaches it.
const HANG: Duration = Duration::from_secs(60);

/// The key a place is armed by for a leader pid.
fn pid_key(pid: rustix::process::Pid) -> usize {
    usize::try_from(pid.as_raw_nonzero().get()).unwrap_or(usize::MAX)
}

/// The key a return's own place is armed by: its published list's address.
pub(crate) fn key_of<T>(published: &T) -> usize {
    std::ptr::from_ref(published) as usize
}

/// Arm `at` for the leader `pid`: the next thread to reach it there parks.
pub(crate) fn arm(at: At, pid: rustix::process::Pid) -> Armed {
    arm_keyed(at, pid_key(pid))
}

/// Arm `at` under `key`.
pub(crate) fn arm_keyed(at: At, key: usize) -> Armed {
    let gate = Arc::new(Gate::default());
    ARMED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((at, key, Arc::clone(&gate)));
    Armed(gate)
}

/// Park here if a row armed `at` for `pid`: once, until released.
pub(crate) fn here(at: At, pid: Option<rustix::process::Pid>) {
    if let Some(pid) = pid {
        here_keyed(at, pid_key(pid));
    }
}

/// Park here if a row armed `at` under `key`: once, until released.
pub(crate) fn here_keyed(at: At, key: usize) {
    let gate = {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = armed
            .iter()
            .position(|(place, armed_key, _)| *place == at && *armed_key == key)
        else {
            return;
        };
        armed.swap_remove(index).2
    };
    gate.reached.store(true, Ordering::SeqCst);
    let by = Instant::now() + HANG;
    while !gate.released.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < by,
            "a thread parked at {at:?} was never released"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl Armed {
    /// Whether a thread has parked here, waiting for it up to the hang bound.
    pub(crate) fn wait_reached(&self) -> bool {
        let by = Instant::now() + HANG;
        while !self.0.reached.load(Ordering::SeqCst) {
            if Instant::now() >= by {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// Let the parked thread go on.
    pub(crate) fn release(&self) {
        self.0.released.store(true, Ordering::SeqCst);
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        self.release();
    }
}
