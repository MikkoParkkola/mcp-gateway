// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Programs waiting for a person: what each had been told, in memory only,
//! for a short time, for the caller who ran it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{Value, json};

use super::runner::Told;

/// How long an answer is waited for.
const KEPT: Duration = Duration::from_mins(10);
/// Programs held, all callers together.
const MAX_HELD: usize = 64;
/// Bytes of answers one held program may carry.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// A program stopped at a question.
pub(super) struct Paused {
    /// The question's `requestState`: only its answer resumes the program.
    pub(super) state: String,
    /// Every call before the question, and what it answered.
    pub(super) told: Vec<Told>,
    /// The time the program saw, so its second run sees the same.
    pub(super) now: i64,
}

#[derive(Default)]
pub(super) struct PausedPrograms(Mutex<HashMap<String, (Instant, Paused)>>);

impl PausedPrograms {
    /// The key a paused program is held under: its caller, text and inputs.
    pub(super) fn owner(caller: &str, program: &str, arguments: &Value) -> String {
        crate::hashing::canonical_json_sha256(&json!([caller, program, arguments]))
    }

    /// Hold `paused`; `false` when it is too large or the store is full.
    pub(super) fn hold(&self, owner: String, paused: Paused) -> bool {
        let bytes: usize = paused.told.iter().map(Told::bytes).sum();
        if bytes > MAX_BYTES {
            return false;
        }
        let mut held = self.0.lock();
        held.retain(|_, (since, _)| since.elapsed() < KEPT);
        if held.len() >= MAX_HELD && !held.contains_key(&owner) {
            return false;
        }
        held.insert(owner, (Instant::now(), paused));
        true
    }

    /// Take the program `owner` left waiting on `state`, once.
    pub(super) fn take(&self, owner: &str, state: &str) -> Option<Paused> {
        let mut held = self.0.lock();
        held.retain(|_, (since, _)| since.elapsed() < KEPT);
        if held.get(owner)?.1.state != state {
            return None;
        }
        held.remove(owner).map(|(_, paused)| paused)
    }
}
