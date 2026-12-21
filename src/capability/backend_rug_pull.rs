// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rug-pull detection for the capability backend (split from `backend.rs`).

use tracing::warn;

use super::super::lock::Lock;
use super::super::verify::{Verdict, judge};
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
        self.refresh_lock().await;
        let lock = self.lock_in_force();
        let dirs: Vec<String> = self.directories.read().clone();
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
            record.loaded_as = loaded.or_else(|| {
                let state = self.rug_pull_state.read();
                state
                    .get(&record.file)
                    .and_then(|old| old.loaded_as.clone())
            });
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

    /// Clear the record for `file` only if its observed hash is still
    /// `actual`, so a newer mismatch found meanwhile is never dropped.
    /// Returns whether a record was cleared.
    pub fn clear_rug_pull_if(&self, file: &str, actual: &str) -> bool {
        let mut state = self.rug_pull_state.write();
        let current = state
            .get(file)
            .is_some_and(|record| record.actual == actual);
        if current {
            state.remove(file);
        }
        current
    }

    /// Each pin mismatch still on disk, with its bytes read once and their
    /// hash. A file that is gone, or whose bytes match their pin again, has
    /// its record cleared (only while that record is the one read) and is
    /// left out. Blocking: call it off the async workers.
    #[cfg(feature = "webui")]
    pub(crate) fn current_mismatches(&self) -> Mismatches {
        let mut mismatches = Mismatches::default();
        let lock = self.lock_in_force();
        let records = self.rug_pull_records();
        let recorded: std::collections::HashSet<String> =
            records.iter().map(|record| record.file.clone()).collect();
        for record in records {
            // A record made against the lock is judged by the lock again.
            if let Some(lock) = lock.as_deref()
                && !record.root.is_empty()
            {
                Self::reconcile_locked(self, lock, record, &mut mismatches);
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
                // Gone: nothing is left to decide about.
                Err(super::super::reader::Why::Failed(std::io::ErrorKind::NotFound)) => {
                    self.clear_rug_pull_if(&record.file, &record.actual);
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
                    self.clear_rug_pull_if(&record.file, &record.actual);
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
        if let Some(lock) = lock.as_deref() {
            self.reconcile_unrecorded(lock, &recorded, &mut mismatches);
        }
        mismatches
    }

    /// A held file (not loadable, shadowing or unapproved) that is confirmed
    /// gone has nothing left to list. The next reload would drop its finding,
    /// but none comes where the file watcher never started, so the pass drops
    /// it. A finding is dropped only while it is still the one that was
    /// looked at (same path and bytes), so a newer load's is never lost.
    #[cfg(feature = "webui")]
    fn drop_findings_of_gone_files(&self, found: &[super::super::verify::Finding]) {
        use super::super::verify::Admission;
        let gone: Vec<(&str, &str)> = found
            .iter()
            .filter(|f| {
                f.verdict != Verdict::Mismatch
                    && !(f.verdict == Verdict::Approved && f.admission == Admission::Admitted)
            })
            .filter(|f| {
                matches!(
                    std::fs::symlink_metadata(&f.path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
            })
            .map(|f| (f.path.as_str(), f.digest.as_str()))
            .collect();
        if !gone.is_empty() {
            self.findings
                .lock()
                .retain(|f| !gone.contains(&(f.path.as_str(), f.digest.as_str())));
        }
    }

    /// The files the loader judged against the lock that no scan recorded: a
    /// listed file whose bytes differ, and a listed file the loads never saw
    /// (unreadable at the first load, or gone). Each is judged again from a
    /// confined re-read, as a record of it would be: still refused is a
    /// change, unreadable is an unjudged file, gone or approved again lists
    /// nothing. Reads at most [`UNSEEN_READS`] listed files the loads never
    /// saw per call, the window moving on each call; none in the normal case,
    /// where every entry has a finding.
    #[cfg(feature = "webui")]
    fn reconcile_unrecorded(
        &self,
        lock: &Lock,
        recorded: &std::collections::HashSet<String>,
        out: &mut Mismatches,
    ) {
        let found = self.lock_findings();
        self.drop_findings_of_gone_files(&found);
        let skeleton = |root: &str, relative: &str, file: String, name: String| RugPullRecord {
            capability: name,
            loaded_as: self.loaded_from.read().get(&file).cloned(),
            file,
            expected: lock
                .get(root, relative)
                .map(|entry| entry.sha256.clone())
                .unwrap_or_default(),
            actual: String::new(),
            reason: RugPullReason::Mismatch,
            root: root.to_owned(),
            relative: relative.to_owned(),
        };
        let mut unrecorded: Vec<RugPullRecord> = found
            .iter()
            .filter(|f| f.verdict == Verdict::Mismatch && !recorded.contains(&f.path))
            .map(|f| skeleton(&f.root, &f.relative, f.path.clone(), f.name.clone()))
            .collect();
        let seen: std::collections::HashSet<(&str, &str)> = found
            .iter()
            .map(|f| (f.root.as_str(), f.relative.as_str()))
            .collect();
        let unseen: Vec<(&str, &str)> = lock
            .listed()
            .filter(|key| !seen.contains(key))
            .filter(|(root, relative)| {
                let file = super::super::loader::source_path(root, &Path::new(root).join(relative));
                !recorded.contains(&file)
            })
            .collect();
        // At most UNSEEN_READS per pass, the window moving on each pass so no
        // entry is left unread by the ones before it.
        let window = unseen.len().min(UNSEEN_READS);
        let start = self
            .unseen_cursor
            .fetch_add(window, std::sync::atomic::Ordering::Relaxed)
            % unseen.len().max(1);
        for at in 0..window {
            let (root, relative) = unseen[(start + at) % unseen.len()];
            let file = super::super::loader::source_path(root, &Path::new(root).join(relative));
            let name = lock
                .get(root, relative)
                .map(|entry| entry.name.clone())
                .unwrap_or_default();
            unrecorded.push(skeleton(root, relative, file, name));
        }
        for record in unrecorded {
            self.reconcile_locked(lock, record, out);
        }
    }

    /// One record made against the lock, judged again from a confined re-read
    /// of its file: still refused keeps it (with its bytes), approved,
    /// unapproved or gone clears it, an unreadable file leaves it unjudged.
    #[cfg(feature = "webui")]
    fn reconcile_locked(&self, lock: &Lock, record: RugPullRecord, out: &mut Mismatches) {
        use super::super::reader::{Bounds, Why, read_in};
        let read = read_in(
            Path::new(&record.root),
            Path::new(&record.relative),
            &Bounds::DEFAULT,
        );
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(Why::Failed(std::io::ErrorKind::NotFound)) => {
                self.clear_rug_pull_if(&record.file, &record.actual);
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
        let judged = judge(lock, &record.root, &record.relative, &record.file, &bytes);
        match judged.finding.map(|finding| finding.verdict) {
            Some(verdict @ (Verdict::Mismatch | Verdict::Shadowing)) => {
                let actual = crate::hashing::sha256_hex(&bytes);
                let content = String::from_utf8_lossy(&bytes).into_owned();
                // The reason is the current verdict's, not the one the record
                // was made under: the lock may have changed since.
                let reason = if verdict == Verdict::Shadowing {
                    RugPullReason::Shadowing
                } else {
                    RugPullReason::Mismatch
                };
                out.changes
                    .push((RugPullRecord { reason, ..record }, content, actual));
            }
            _ => {
                self.clear_rug_pull_if(&record.file, &record.actual);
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

/// The most listed files the loads never saw that one pass reads again:
/// every entry has a finding unless its file was unreadable or is gone, so
/// the normal pass reads none.
#[cfg(feature = "webui")]
const UNSEEN_READS: usize = 256;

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
    let reason = match finding.verdict {
        Verdict::Mismatch => RugPullReason::Mismatch,
        Verdict::Shadowing => RugPullReason::Shadowing,
        Verdict::Approved | Verdict::Unapproved => return None,
    };
    Some(RugPullRecord {
        capability: finding.name,
        file: source.to_owned(),
        expected: lock
            .get(root, relative)
            .map(|entry| entry.sha256.clone())
            .unwrap_or_default(),
        actual: crate::hashing::sha256_hex(bytes),
        loaded_as: None,
        reason,
        root: root.to_owned(),
        relative: relative.to_owned(),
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
            });
        }
    }
}
