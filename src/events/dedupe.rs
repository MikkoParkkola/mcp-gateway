// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Inbound dedupe (design §3.6): one 24 h seen-set per webhook route, keyed
//! on the route's delivery id or, when the route opts in, the signed body's
//! hash. Persisted under `seen/`, one owner-only file per route, so a
//! restart does not reopen the window.

use std::collections::HashMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::records::{Deferred, load_records_strict, write_record};

/// How long an id is remembered.
const WINDOW: chrono::Duration = crate::duration_bound::delta!(hours, 24);

#[derive(Serialize, Deserialize, Default)]
struct SeenFile {
    v: u32,
    route: String,
    seen: HashMap<String, DateTime<Utc>>,
}

/// Every route's seen-set.
pub(crate) struct Seen {
    dir: PathBuf,
    max_per_route: usize,
    state: Mutex<SeenState>,
}

/// The seen-sets in memory and how they stand against `dir`, under one lock.
#[derive(Default)]
struct SeenState {
    routes: HashMap<String, SeenFile>,
    /// Whether `dir`'s records have been merged in, from a load that fully
    /// succeeded. Nothing is written before.
    loaded: bool,
    /// Whether the last check of `dir` failed (the warn is not repeated).
    failing: bool,
}

impl Seen {
    pub(crate) fn new(dir: PathBuf, max_per_route: usize) -> Self {
        Self {
            dir,
            max_per_route,
            state: Mutex::new(SeenState::default()),
        }
    }

    /// Whether this call may write `dir`: checked anew, and with `dir`'s
    /// records merged into memory first if they are not yet. Warnings go
    /// into `later`, logged once the caller has released the lock.
    fn ready(&self, state: &mut SeenState, later: &mut Vec<Deferred>) -> bool {
        let lost = "inbound ids are kept in memory only";
        if !super::records::usable_dir(&self.dir, &mut state.failing, lost, later) {
            return false;
        }
        if state.loaded {
            return true;
        }
        match load_records_strict::<SeenFile>(&self.dir) {
            Ok(stored) => {
                merge_stored(&mut state.routes, stored, self.max_per_route);
                state.loaded = true;
                true
            }
            Err(error) => {
                later.push(Deferred {
                    what: "events: seen records not loaded; tried again on the next id",
                    lost,
                    error,
                    path: self.dir.clone(),
                });
                false
            }
        }
    }

    /// Record `key` for `route` at `now`; `false` when it was already seen
    /// inside the window (the occurrence is a repeat and is dropped).
    ///
    /// ponytail: the route's whole set is rewritten per new id (up to
    /// `seen_max_per_route` ids); an append log with periodic compaction is
    /// the upgrade if a busy route makes this measurable.
    pub(crate) fn first_sighting(&self, route: &str, key: &str, now: DateTime<Utc>) -> bool {
        let mut later = Vec::new();
        let first = self.sight(route, key, now, &mut later);
        for warning in later {
            warning.log("seen");
        }
        first
    }

    /// [`Self::first_sighting`] under the lock, its warnings left in `later`.
    fn sight(&self, route: &str, key: &str, now: DateTime<Utc>, later: &mut Vec<Deferred>) -> bool {
        let mut guard = self.state.lock();
        let persist = self.ready(&mut guard, later);
        let file = guard
            .routes
            .entry(route.to_owned())
            .or_insert_with(|| SeenFile {
                v: 1,
                route: route.to_owned(),
                seen: HashMap::new(),
            });
        file.seen.retain(|_, at| now - *at < WINDOW);
        if file.seen.contains_key(key) {
            return false;
        }
        file.seen.insert(key.to_owned(), now);
        hold_to(&mut file.seen, self.max_per_route);
        if !persist {
            return true;
        }
        let persisted = write_record(&self.dir, &file_name(route), &*file)
            .and_then(super::records::Placed::durable);
        drop(guard);
        if let Err(error) = persisted {
            // The id is still remembered in memory; only a restart could
            // reopen the window for it.
            tracing::warn!(%error, "events: inbound seen-set not persisted");
        }
        true
    }
}

/// Adds the `stored` seen-sets under what `routes` already holds (an id seen
/// in memory keeps its time), then holds every route to `max` ids.
fn merge_stored(
    routes: &mut HashMap<String, SeenFile>,
    stored: Vec<(PathBuf, SeenFile)>,
    max: usize,
) {
    use std::collections::hash_map::Entry;
    for (_, file) in stored {
        match routes.entry(file.route.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(file);
            }
            Entry::Occupied(mut held) => {
                for (id, at) in file.seen {
                    held.get_mut().seen.entry(id).or_insert(at);
                }
            }
        }
    }
    for file in routes.values_mut() {
        hold_to(&mut file.seen, max);
    }
}

/// Drops the oldest ids (ties by id) until at most `max` remain, sorting the
/// route once per call.
fn hold_to(seen: &mut HashMap<String, DateTime<Utc>>, max: usize) {
    let Some(excess) = seen.len().checked_sub(max).filter(|n| *n > 0) else {
        return;
    };
    let mut oldest_first: Vec<(DateTime<Utc>, String)> =
        seen.iter().map(|(id, at)| (*at, id.clone())).collect();
    oldest_first.sort_unstable();
    for (_, id) in oldest_first.into_iter().take(excess) {
        seen.remove(&id);
    }
}

fn file_name(route: &str) -> String {
    format!("{}.json", crate::hashing::sha256_hex(route.as_bytes()))
}

/// Merge-before-write and capacity after the merge.
#[cfg(tp5)]
#[cfg(all(test, unix))]
#[path = "dedupe_merge_tests.rs"]
mod merge_tests;

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )]
    use super::*;

    #[test]
    fn repeats_drop_inside_the_window_and_survive_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        let now = Utc::now();
        let seen = Seen::new(dir.path().join("seen"), 2);
        assert!(seen.first_sighting("r", "a", now));
        assert!(!seen.first_sighting("r", "a", now), "repeat");
        assert!(seen.first_sighting("other", "a", now), "per route");
        let seen = Seen::new(dir.path().join("seen"), 2);
        assert!(!seen.first_sighting("r", "a", now), "persisted");
        assert!(seen.first_sighting("r", "a", now + WINDOW), "window passed");
        assert!(seen.first_sighting("r", "b", now + WINDOW));
        assert!(
            seen.first_sighting("r", "c", now + WINDOW),
            "cap evicts oldest"
        );
    }

    /// MIK-8668 X-SHA golden, computed independently (Python hashlib).
    #[test]
    fn a_route_file_is_named_by_the_hex_sha256_of_the_route() {
        assert_eq!(
            file_name("route-1"),
            "84fa41f7398a43079ab3a5a3e0ca80ab8286e363e28e85707f39b5c4e08622c6.json"
        );
    }
}
