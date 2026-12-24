// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rug-pull detection for the capability backend (split from `backend.rs`).

use tracing::warn;

use super::super::lock::Lock;
use super::super::verify::{Finding, Verdict, judge};
#[cfg(feature = "webui")]
use super::owner_part::{Action, Answer, answer, decide};
use super::{CapabilityBackend, RugPullReason, RugPullRecord, compute_capability_hash};

impl CapabilityBackend {
    /// Scan every watched directory for capability YAMLs whose embedded
    /// `sha256:` pin no longer matches the on-disk content, and quarantine
    /// any mismatches as rug-pull events.
    ///
    /// Called by the file watcher on every debounced change event (before
    /// the normal `reload()`) so a tampered capability is unloaded loudly
    /// instead of silently skipped by the loader.
    ///
    /// Returns the list of newly-detected rug-pull records.
    pub async fn detect_rug_pulls(&self) -> Vec<RugPullRecord> {
        // Judged against the lock as it is now, not as the last reload saw it.
        // Read, not written: the lock state moves only with a reload's commit,
        // so a reload that is discarded leaves it as the catalogue still is.
        let dirs: Vec<String> = self.directories.read().clone();
        let lock = match self.snapshot_lock(&dirs).await {
            Some(snapshot) => snapshot.in_force(),
            None => self.lock_in_force(),
        };
        let mut detected = Vec::new();

        for dir in &dirs {
            detect_rug_pulls_in_dir(dir, Path::new(dir), lock.as_deref(), &mut detected).await;
        }

        // The name each file was trusted as comes from its path, which the
        // changed bytes cannot choose: never from the pin they still declare.
        // A reload drops a refused file from the map, so a later change to
        // it keeps the name its earlier record took from the same path, for
        // display only: another file may have been admitted under it since.
        let mut admitted = Vec::with_capacity(detected.len());
        for record in &mut detected {
            // Only an admitted file is recorded: its path, not a name some
            // other file may also hold, is what is trusted.
            let loaded = self.loaded_from.read().get(&record.file).cloned();
            admitted.push(loaded.clone());
            record.loaded_as = loaded.or_else(|| self.earlier_name(&record.file));
        }
        for (record, admitted) in detected.iter().zip(&admitted) {
            // With a lock in force the scan only records: nothing is unloaded
            // here. The reload that follows omits the refused path, and only
            // that path.
            if lock.is_some() {
                warn!(
                    backend = %self.name,
                    file = ?record.file,
                    reason = ?record.reason,
                    "capability file differs from the lock; it is held",
                );
                self.mark_rug_pull(record.clone());
                continue;
            }
            // The changed bytes chose `capability` and `expected`, so neither
            // is logged. The trusted name passed the loader's name rule; the
            // path is escaped; `actual` is the gateway's own hash.
            warn!(
                backend = %self.name,
                trusted = ?record.loaded_as,
                file = ?record.file,
                actual = %record.actual,
                "RUG-PULL DETECTED: capability YAML sha256 pin mismatch — unloading",
            );
            // Only the capability this file is admitted as now is unloaded: a
            // file not admitted holds nothing, and its declared name, or the
            // name an earlier record kept, could be another file's now.
            if let Some(trusted) = admitted.as_deref() {
                self.unload_capability(trusted);
            }
            self.mark_rug_pull(record.clone());
        }

        detected
    }

    /// The name an earlier record of `file` kept it under, for display only.
    fn earlier_name(&self, file: &str) -> Option<String> {
        let state = self.rug_pull_state.read();
        state.get(file).and_then(|(_, old)| old.loaded_as.clone())
    }

    /// Record the mismatches a load found, from its own findings: no file is
    /// read and no scan runs, so a file edited before anything scanned it is
    /// listed. Each record carries the digest of the entry that judged it, not
    /// the lock in force now. The trusted name is the one the file was admitted
    /// under, else an earlier record's; a file never admitted has none, as in
    /// a scan. The admitted names are copied once for the whole load; earlier
    /// records are consulted per file that has no admitted name.
    pub(super) fn mark_load_mismatches(&self, mismatches: &[Finding]) {
        if mismatches.is_empty() {
            return;
        }
        let admitted = self.loaded_from.read().clone();
        // The findings were judged under the lock in force: a full reload
        // marks after its commit, a per-root load under the lock it read.
        #[cfg(feature = "webui")]
        let judged_by = self
            .lock_in_force()
            .map(|lock| lock.digest().to_owned())
            .unwrap_or_default();
        for finding in mismatches {
            let Some(mut record) = record_of(finding) else {
                continue;
            };
            #[cfg(feature = "webui")]
            record.lock_digest.clone_from(&judged_by);
            record.loaded_as = admitted
                .get(&record.file)
                .cloned()
                .or_else(|| self.earlier_name(&record.file));
            self.mark_rug_pull(record);
        }
    }

    /// Whether the catalogue serves a capability loaded from `file`. By the
    /// file, not the name: another file may serve the same name.
    #[cfg(feature = "webui")]
    pub(crate) fn serves_file(&self, file: &str) -> bool {
        let served = |wanted: Option<(u64, u128)>| {
            let caps = self.capabilities.read();
            caps.sources.iter().flatten().any(|source| match wanted {
                None => source.path == file,
                Some(wanted) => source.id == Some(wanted),
            })
        };
        if served(None) {
            return true;
        }
        // No text match: maybe a root reached by a link. Compared with the
        // file each served definition's bytes came from, so retargeting a
        // link later cannot pass for it. Only `file` is looked up, with no
        // catalogue lock held.
        let Some(wanted) = super::super::lock_place::identity(Path::new(file)) else {
            return false;
        };
        served(Some(wanted))
    }

    /// Store `record` for `file` under a fresh mark, in one step and only
    /// while the stored record is the one under `mark`: a pass that judged
    /// the older mark then changes nothing. Says which of the three it was.
    #[cfg(feature = "webui")]
    fn replace_rug_pull_mark(&self, file: &str, mark: u64, record: RugPullRecord) -> Replaced {
        let mut state = self.rug_pull_state.write();
        match state.get_mut(file) {
            Some(stored) if stored.0 == mark => {
                *stored = (super::next_mark(), record);
                Replaced::Stored
            }
            Some(_) => Replaced::Overtaken,
            None => Replaced::Cleared,
        }
    }

    /// Clear the record for `file` only if its observed hash is still
    /// `actual`, so a newer mismatch found meanwhile is never dropped.
    /// Returns whether a record was cleared.
    pub fn clear_rug_pull_if(&self, file: &str, actual: &str) -> bool {
        let mut state = self.rug_pull_state.write();
        let current = state
            .get(file)
            .is_some_and(|(_, record)| record.actual == actual);
        if current {
            state.remove(file);
        }
        current
    }

    /// Clear the record for `file` only if it is still the one stored under
    /// `mark`: a newer mark, even of the same bytes, is never dropped.
    #[cfg(feature = "webui")]
    fn clear_rug_pull_mark(&self, file: &str, mark: u64) {
        let mut state = self.rug_pull_state.write();
        if state.get(file).is_some_and(|(stored, _)| *stored == mark) {
            state.remove(file);
        }
    }

    /// Each pin mismatch still on disk, with its bytes read once and their
    /// hash. A file that is gone, or whose bytes match their pin again, has
    /// its record cleared (only while that record is the one read) and is
    /// left out. Blocking: call it off the async workers.
    #[cfg(feature = "webui")]
    pub(crate) fn current_mismatches(&self) -> Mismatches {
        let mut mismatches = Mismatches::default();
        // The records first, then the locks: a mark made under a newer lock
        // meanwhile is judged by locks at least as new.
        let records = self.rug_pull_marks();
        #[cfg(test)]
        super::super::op_gate::reach(super::super::op_gate::Step::TickRecords);
        let in_force = self.lock_in_force();
        let on_disk = self.lock_on_disk_raw();
        for (mark, record) in records {
            // A record made against a lock is judged by both locks again.
            if !record.root.is_empty() {
                let locks = (in_force.as_deref(), &on_disk);
                self.reconcile_locked(locks, mark, record, &mut mismatches);
                continue;
            }
            // Re-read under the configured root it was found in, with the
            // walk's confinement: a recorded path that now leads out of its
            // root is never followed. A record under no configured root is
            // not judged.
            let roots = self.directories.read().clone();
            let reader = super::super::reader::Bounds::DEFAULT;
            let read = super::super::reader::split_root(&roots, &record.file)
                .ok_or(super::super::reader::Why::OutsideRoot)
                .and_then(|(root, rest)| {
                    super::super::reader::read_in(Path::new(root), Path::new(rest), &reader)
                })
                .map(String::from_utf8);
            let content = match read {
                Ok(Ok(content)) => content,
                // Gone: nothing is left to decide about. A root that did not
                // open is not this; it is unjudged, below.
                Err(super::super::reader::Why::Failed(std::io::ErrorKind::NotFound)) => {
                    self.clear_rug_pull_mark(&record.file, mark);
                    continue;
                }
                // Not UTF-8: read, but not judgeable as text.
                Ok(Err(_)) => {
                    mismatches.unreadable.push((record, ReadFault::Unreadable));
                    continue;
                }
                // Unreadable is not resolved: the record stays, and the file
                // is reported as one the pass could not judge.
                Err(why) => {
                    let fault = if why
                        == super::super::reader::Why::Failed(std::io::ErrorKind::PermissionDenied)
                    {
                        ReadFault::NoPermission
                    } else {
                        ReadFault::Unreadable
                    };
                    mismatches.unreadable.push((record, fault));
                    continue;
                }
            };
            let actual = compute_capability_hash(&content);
            // Matching the pin these bytes declare (restored, or re-pinned
            // by an admin) or declaring none resolves it; the pin recorded
            // at detection is the changed bytes' own and decides nothing.
            match declared_pin(&content) {
                Ok(pin)
                    if pin
                        .as_deref()
                        .is_none_or(|p| p.eq_ignore_ascii_case(&actual)) =>
                {
                    self.clear_rug_pull_mark(&record.file, mark);
                    continue;
                }
                Ok(_) => {}
                // Garbled bytes resolve nothing: the record stays, and its
                // summary cannot be built, so it is reported as unjudged.
                Err(()) => {
                    mismatches.unreadable.push((record, ReadFault::Garbled));
                    continue;
                }
            }
            mismatches.changes.push((record, content, actual));
        }
        mismatches
    }

    /// One record made against a lock, judged again from a confined re-read of
    /// its file under the lock in force and the lock on disk now (`Ok(None)`:
    /// no lock file; `Err`: one that cannot be used). Gone clears it, an
    /// unreadable file leaves it unjudged; otherwise [`decide`] says whether
    /// it is cleared, kept as last judged, or rebuilt under the disk lock.
    #[cfg(feature = "webui")]
    fn reconcile_locked(
        &self,
        (in_force, on_disk): (Option<&Lock>, &Result<Option<Lock>, ()>),
        mark: u64,
        record: RugPullRecord,
        out: &mut Mismatches,
    ) {
        use super::super::reader::{Bounds, Why, read_in};
        let read = read_in(
            Path::new(&record.root),
            Path::new(&record.relative),
            &Bounds::DEFAULT,
        );
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(Why::Failed(std::io::ErrorKind::NotFound)) => {
                self.clear_rug_pull_mark(&record.file, mark);
                return;
            }
            Err(why) => {
                let fault = if why == Why::Failed(std::io::ErrorKind::PermissionDenied) {
                    ReadFault::NoPermission
                } else {
                    ReadFault::Unreadable
                };
                out.unreadable.push((record, fault));
                return;
            }
        };
        let (root, relative, file) = (&record.root, &record.relative, &record.file);
        let in_force_says = in_force.map_or(Answer::Unavailable, |lock| {
            answer(lock, root, relative, file, &bytes).0
        });
        // The disk lock with its answer and the entry it judged against.
        let disk = on_disk.as_ref().map(|lock| {
            lock.as_ref()
                .map(|lock| (lock, answer(lock, root, relative, file, &bytes)))
        });
        let disk_says = match &disk {
            Ok(Some((_, (says, _)))) => *says,
            Ok(None) => Answer::NoEntry,
            Err(()) => Answer::Unavailable,
        };
        let actual = crate::hashing::sha256_hex(&bytes);
        let content = String::from_utf8_lossy(&bytes).into_owned();
        match decide(in_force_says, disk_says) {
            Action::Clear => {
                #[cfg(test)]
                super::super::op_gate::reach(super::super::op_gate::Step::TickClear);
                self.clear_rug_pull_mark(&record.file, mark);
            }
            Action::Keep => out.changes.push((record, content, actual)),
            Action::Rebuild => {
                // Both locks refuse, so the disk lock is present. What an
                // accept is checked against comes from this same pass: the
                // entry that judged the bytes, the lock it sits in, and the
                // verdict now.
                let rebuilt = disk
                    .ok()
                    .flatten()
                    .and_then(|(lock, (_, (root, relative)))| {
                        lock_record(lock, root, relative, &record.file, &bytes)
                    });
                let rebuilt = rebuilt.map(|found| RugPullRecord {
                    loaded_as: record.loaded_as.clone(),
                    ..found
                });
                // Stored too, so a later pass that keeps the item shows this
                // judgement, not the older mark; only while that mark stands.
                // A newer mark made meanwhile was not judged by this pass: it
                // is listed as unjudged, and the next pass reads it.
                let Some(rebuilt) = rebuilt else {
                    out.changes.push((record, content, actual));
                    return;
                };
                #[cfg(test)]
                super::super::op_gate::reach(super::super::op_gate::Step::TickClear);
                match self.replace_rug_pull_mark(&record.file, mark, rebuilt.clone()) {
                    Replaced::Stored => out.changes.push((rebuilt, content, actual)),
                    Replaced::Overtaken => out.unreadable.push((record, ReadFault::Overtaken)),
                    Replaced::Cleared => {}
                }
            }
        }
    }

    /// Admit `capability`, loaded from `file`, and on success record the
    /// file as the one it was loaded from: only an admitted file is trusted.
    pub(super) fn admit_from(
        &self,
        file: String,
        capability: super::CapabilityDefinition,
        source: Option<super::ServedSource>,
    ) -> crate::Result<()> {
        let name = capability.name.clone();
        self.register_capability(capability)?;
        // `register_capability` records no file. Stamp the one this admission
        // trusted, under the catalogue lock, before the name is looked up.
        if let Some(source) = source {
            let mut caps = self.capabilities.write();
            if let Some(&pos) = caps.index.get(&name) {
                caps.sources[pos] = Some(source);
            }
        }
        self.loaded_from.write().insert(file, name);
        Ok(())
    }

    /// Record a reload's admitted files. A full reload replaces the map; a
    /// partial one only adds, keeping what it did not read.
    pub(super) fn note_admitted(&self, admitted: Vec<(String, String)>, replace: bool) {
        let mut names = self.loaded_from.write();
        if replace {
            names.clear();
        }
        names.extend(admitted);
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_rug_pull_tests.rs"]
mod tests;

use std::path::Path;

/// What an accept of a changed item is checked against, from the record the
/// reconcile handed the list; none for a pin mismatch, which has no lock key.
#[cfg(feature = "webui")]
impl RugPullRecord {
    pub(crate) fn change_key(&self) -> Option<crate::decisions::ChangeKey> {
        use crate::decisions::{ChangeKey, ChangeReason};
        let reason = match self.reason {
            RugPullReason::Mismatch => ChangeReason::Mismatch,
            RugPullReason::Shadowing => ChangeReason::Shadowing,
            RugPullReason::PinMismatch => return None,
        };
        Some(ChangeKey {
            root: self.root.clone(),
            relative: self.relative.clone(),
            expected: self.expected.clone(),
            lock_digest: self.lock_digest.clone(),
            reason,
        })
    }
}

/// What reconciling the pin mismatches found.
#[cfg(feature = "webui")]
#[derive(Debug, Default)]
pub(crate) struct Mismatches {
    /// Each mismatch still on disk: its record, the bytes read and their hash.
    pub(crate) changes: Vec<(RugPullRecord, String, String)>,
    /// Each recorded file this pass could not judge, and why: never left out,
    /// so a list built from both parts names every recorded file.
    pub(crate) unreadable: Vec<(RugPullRecord, ReadFault)>,
}

#[cfg(feature = "webui")]
impl ReadFault {
    /// The reason class a To do item shows, shared with an unreadable client
    /// config file's item.
    pub(crate) const fn reason(self) -> crate::decisions::UnreadableReason {
        match self {
            Self::NoPermission => crate::decisions::UnreadableReason::NoPermission,
            Self::Unreadable => crate::decisions::UnreadableReason::NotAReadableFile,
            Self::Garbled => crate::decisions::UnreadableReason::DidNotParse,
            Self::Overtaken => crate::decisions::UnreadableReason::ChangedWhileChecked,
        }
    }
}

/// Why a recorded changed file could not be judged on one pass.
#[cfg(feature = "webui")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadFault {
    /// The gateway may not read it.
    NoPermission,
    /// It could not be read for another reason (it is a directory, say).
    Unreadable,
    /// It was read, but its pin line does not parse.
    Garbled,
    /// A newer record of it was made while this pass judged the older one.
    Overtaken,
}

/// What a rebuild's conditional store found.
#[cfg(feature = "webui")]
enum Replaced {
    /// The judged record was still stored, and is now the rebuilt one.
    Stored,
    /// A newer record stands; nothing was written.
    Overtaken,
    /// The record is gone; nothing was written.
    Cleared,
}

/// The `sha256:` pin a capability file declares: `Ok(None)` for none,
/// `Err(())` when the bytes do not parse or the pin is not a string, which
/// says nothing either way.
fn declared_pin(content: &str) -> Result<Option<String>, ()> {
    let parsed = crate::yaml::from_str::<crate::yaml::Value>(content).map_err(|_| ())?;
    match parsed.get("sha256") {
        // A pin spelled so the key reads differently (a tag, say) is not "no
        // pin": none only when the text never names one.
        None if !content.contains("sha256") => Ok(None),
        None => Err(()),
        Some(pin) => pin.as_str().map(|pin| Some(pin.to_string())).ok_or(()),
    }
}

/// The record for a file the lock refuses, judged by the same verifier the
/// loader uses; `None` for a file the lock approves, or leaves to the loader.
fn lock_record(
    lock: &Lock,
    root: &str,
    relative: &str,
    source: &str,
    bytes: &[u8],
) -> Option<RugPullRecord> {
    let finding = judge(lock, root, relative, source, bytes).finding?;
    let record = record_of(&finding)?;
    // The lock that judged it, so an accept is checked against that lock.
    #[cfg(feature = "webui")]
    let record = RugPullRecord {
        lock_digest: lock.digest().to_owned(),
        ..record
    };
    Some(record)
}

/// The record for a finding the lock refuses: the one constructor a scan and a
/// load both use. `None` for a finding that is neither mismatch nor shadowing.
fn record_of(finding: &Finding) -> Option<RugPullRecord> {
    let reason = match finding.verdict {
        Verdict::Mismatch => RugPullReason::Mismatch,
        Verdict::Shadowing => RugPullReason::Shadowing,
        Verdict::Approved | Verdict::Unapproved => return None,
    };
    Some(RugPullRecord {
        capability: finding.name.clone(),
        file: finding.path.clone(),
        expected: finding.expected.clone(),
        actual: finding.digest.clone(),
        loaded_as: None,
        reason,
        root: finding.root.clone(),
        relative: finding.relative.clone(),
        lock_digest: String::new(),
    })
}

/// Walk a directory through the capability reader (confined to it, bounded,
/// never blocking on a FIFO) and report any YAML file whose embedded
/// `sha256:` pin does not match the file's current content, or, with a lock
/// in force, any file the lock refuses.
async fn detect_rug_pulls_in_dir(
    root: &str,
    dir: &Path,
    lock: Option<&Lock>,
    out: &mut Vec<RugPullRecord>,
) {
    let owned = dir.to_path_buf();
    let walked = tokio::task::spawn_blocking(move || {
        super::super::reader::walk(&owned, &super::super::reader::Bounds::DEFAULT)
    })
    .await;
    let Ok(Ok(walk)) = walked else {
        return;
    };
    if !walk.coverage.complete() {
        warn!(
            path = %dir.display(),
            bounds = ?walk.coverage.bounds,
            not_examined_at_least = walk.coverage.not_examined_at_least,
            "Rug-pull scan stopped at a bound; this directory was not fully checked",
        );
    }
    for read in walk.files {
        let path = read.path;
        if let Some(lock) = lock {
            let relative = super::super::loader::relative_of(root, &path);
            let source = super::super::loader::source_path(root, &path);
            out.extend(lock_record(lock, root, &relative, &source, &read.bytes));
            continue;
        }
        let Ok(content) = String::from_utf8(read.bytes) else {
            continue;
        };
        // Extract embedded pin via lightweight deserialisation. A parse error
        // here is not a rug-pull (the loader will surface it); we only care
        // about files that self-declare a pin that no longer matches.
        let Ok(Some(expected)) = declared_pin(&content) else {
            continue;
        };
        let actual = compute_capability_hash(&content);
        if !expected.eq_ignore_ascii_case(&actual) {
            // Recover the capability name the same way parse_capability_file does.
            let name = crate::yaml::from_str::<crate::yaml::Value>(&content)
                .ok()
                .and_then(|v| {
                    v.get("name")
                        .and_then(crate::yaml::Value::as_str)
                        .map(str::to_string)
                })
                .or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_default();
            out.push(RugPullRecord {
                capability: name,
                // The same string the loader stored in `loaded_from`: a display
                // path and a joined configured path must not be two keys.
                file: super::super::loader::source_path(root, &path),
                expected,
                actual,
                loaded_as: None,
                reason: super::RugPullReason::PinMismatch,
                root: String::new(),
                relative: String::new(),
                lock_digest: String::new(),
            });
        }
    }
}
