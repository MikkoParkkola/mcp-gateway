// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Loading capability definitions from directories, and reloading them all.

use std::collections::BTreeMap;

use super::{
    CapabilityBackend, CapabilityDefinition, CapabilityLoader, CapabilityPart, DirectoryLoad,
    HashMap, PartDigest, Result, StartupLoad, debug, definition_changed, info, part_from,
    validate_capability_account_binding, warn,
};

impl CapabilityBackend {
    /// Pre-register watched directories without loading any capability YAMLs.
    ///
    /// Used at startup so the file watcher (`CapabilityWatcher::start`) can
    /// see the configured directory list synchronously, before the async
    /// `load_from_directory` task has had a chance to push paths via
    /// the loader path. Without this, the watcher races the loader and
    /// logs "No capability directories to watch" because the spawned
    /// loader has not yet populated `self.directories`.
    ///
    /// Duplicates are skipped; safe to call repeatedly.
    pub fn register_directories(&self, paths: &[String]) {
        let mut dirs = self.directories.write();
        for path in paths {
            if !dirs.contains(path) {
                dirs.push(path.clone());
            }
        }
    }

    /// Load capabilities from a directory
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be loaded.
    pub async fn load_from_directory(&self, path: &str) -> Result<usize> {
        Ok(self.load_from_directory_reporting(path).await?.admitted)
    }

    /// Load a directory and REPORT, rather than only log, every capability the
    /// account admission gate refused.
    ///
    /// `load_from_directory` keeps its log-and-drop behaviour for the hot-reload
    /// and account-less paths. This variant is for a caller that must turn a
    /// refusal into a failure (the staged startup, [`Self::load_startup`],
    /// reads the same gates for every root at once).
    ///
    /// # Errors
    ///
    /// Returns an error if the directory itself cannot be loaded. A refused
    /// capability is not an error here — it is reported in
    /// [`DirectoryLoad::rejected`] so the caller decides.
    pub async fn load_from_directory_reporting(&self, path: &str) -> Result<DirectoryLoad> {
        self.refresh_lock().await;
        let lock = self.lock_in_force();
        let mut loaded = CapabilityLoader::load_directory_judged(path, lock.as_deref()).await?;
        let mut findings = std::mem::take(&mut loaded.findings);
        let mut served = std::collections::HashSet::new();
        Self::drop_alias_routes(lock.as_deref(), &mut findings, &mut loaded.files);
        let mut report = DirectoryLoad {
            admitted: loaded.files.len(),
            rejected: Vec::new(),
            unreadable: loaded
                .failures
                .iter()
                .map(|failure| failure.path.clone())
                .collect(),
        };

        // Register directory for future hot-reloads.
        {
            let mut dirs = self.directories.write();
            if !dirs.contains(&path.to_string()) {
                dirs.push(path.to_string());
            }
        }

        // Upsert each capability into the indexed store, through the account
        // admission gate. A refused capability is LOGGED and dropped rather
        // than published: the operator gets a named error, and no caller gets a
        // tool whose account reference cannot resolve.
        // A GraphQL or JSON-RPC provider on a paced host fails loading, like a
        // file the loader refuses: judged on the whole catalogue these files
        // join, so the order they are read in decides nothing.
        let intervals = {
            let caps = self.capabilities.read();
            crate::capability::pacing::declared_intervals(
                caps.entries
                    .iter()
                    .chain(loaded.files.iter().map(|file| &file.definition)),
            )
        };
        for file in loaded.files {
            let capability = file.definition.name.clone();
            if let Some(reason) =
                crate::capability::pacing::unpaced_protocol_refusal(&file.definition, &intervals)
            {
                warn!(backend = %self.name, capability = %capability, error = %reason, "Failed to load capability");
                report.admitted -= 1;
                report.unreadable.push(file.path.clone());
                continue;
            }
            // Digest outside the catalogue lock. The bytes are not stored.
            let source = self.source_of(&file.path, &file.bytes, file.folder);
            let at = file.path.clone();
            if let Err(error) = self.admit_from(file.path, file.definition, Some(source)) {
                warn!(
                    backend = %self.name,
                    capability = %capability,
                    error = %error,
                    "Capability refused: its account binding does not resolve"
                );
                report.admitted -= 1;
                self.note_refused(&capability);
                report.rejected.push(format!("{capability}: {error}"));
            } else {
                served.insert(at);
            }
            tokio::task::yield_now().await;
        }
        // A directory loaded earlier may hold a GraphQL or JSON-RPC provider
        // on a host this one paces: the end state must not depend on order.
        self.unload_unpaced_protocols();

        if lock.is_some() {
            let served: std::collections::HashSet<&str> =
                served.iter().map(String::as_str).collect();
            self.settle_and_store(Some(path), &mut findings, &served);
            self.log_summary(&findings);
        }
        info!(backend = %self.name, count = report.admitted, path = path, "Loaded capabilities");
        Ok(report)
    }

    /// Reload all capabilities from registered directories
    ///
    /// This is the hot-reload entry point. It re-reads all capability
    /// files from the registered directories and updates the registry.
    ///
    /// # Errors
    ///
    /// Returns an error when the capability lock changed while the catalogue
    /// was built: nothing is installed or written. The watcher reads it as a
    /// failed reload and retries on its next stale tick when stale checking is
    /// on, and the lock's own file event reloads it either way; a direct
    /// caller is told and reloads again. A directory that cannot be read does
    /// not fail the reload; it leaves the catalogue partial.
    pub async fn reload(&self) -> Result<usize> {
        // Held through the publish; this reload's log lines are written after
        // it is released, so a blocked log write never holds up the next
        // catalogue operation.
        let operation = self.lock_operation().await;
        // Read, not written: the lock state is committed with the catalogue
        // built under it, or not at all. The roots are taken once: the build
        // and both looks at the lock use this list.
        let dirs: Vec<String> = self.directories.read().clone();
        let lock_snapshot = self.snapshot_lock(&dirs).await;
        let mut failed_dirs: Vec<(String, String)> = Vec::new();

        // Before any note, so this reload's set is not the one still stored
        // on the catalogue. Install below is what stores it. An empty
        // directory list still installs: the fresh set replaces a partial
        // one left by an earlier operation.
        self.begin_reload_coverage();

        let mut loaded_files = Vec::new();
        let mut total = 0;
        // A directory that could not be read leaves the catalogue partial:
        // its capabilities are missing from this load, not deleted.
        // A file that could not be read does not: the directory was listed,
        // and that file is simply not served. Coverage hears both.
        let mut partial = false;

        let lock = match &lock_snapshot {
            Some(snapshot) => snapshot.in_force(),
            None => self.lock_in_force(),
        };
        let mut findings = Vec::new();

        let reads = self.read_roots(&dirs, lock.as_deref()).await;
        for (dir, read) in dirs.iter().zip(reads) {
            match read {
                Ok(loaded) => {
                    total += loaded.files.len();
                    findings.extend(loaded.findings);
                    for failure in &loaded.failures {
                        self.note_unreadable(&failure.path);
                    }
                    // A walk stopped at a bound leaves the catalogue partial,
                    // as a directory that could not be read does.
                    if loaded.partial {
                        partial = true;
                        self.note_unreadable(dir);
                    }
                    loaded_files.extend(loaded.files);
                }
                Err(e) => {
                    partial = true;
                    self.note_unreadable(dir);
                    failed_dirs.push((dir.clone(), e.to_string()));
                }
            }
        }

        // The same admission gate the initial load applies. With no lock there
        // are no findings, and the two steps around it do nothing.
        total -= Self::drop_alias_routes(lock.as_deref(), &mut findings, &mut loaded_files);
        let Admission {
            admitted,
            trusted,
            refused,
            refused_logs,
        } = self.admit_reloaded(loaded_files, &mut total);
        let served: std::collections::HashSet<&str> =
            trusted.iter().map(|(path, _)| path.as_str()).collect();
        // Settled here, kept only if the install commits. Load-bearing order:
        // before `note_admitted` below, so a mark made at the findings reads
        // the trusted name as it stood before this load.
        Self::settle_findings(&mut findings, &served);

        let Some(Installed {
            seq,
            part,
            shadowed,
            lock_log,
        }) = self
            .install_built(
                lock_snapshot,
                &findings,
                admitted,
                refused,
                &trusted,
                partial,
            )
            .await
        else {
            drop(operation);
            return Err(self.discarded_error());
        };
        // The catalogue lock is released. A row holds this gap. The publish
        // runs with that lock free; the operation lock is still held.
        #[cfg(test)]
        super::super::op_gate::reach(super::super::op_gate::Step::BeforePublish);
        self.publish_revision(seq, part);
        self.catalogue_changed();
        self.note_admitted(trusted, !partial);
        drop(operation);
        if let Some(observed) = &lock_log {
            self.log_committed_lock(observed);
        }
        self.log_summary(&findings);

        self.warn_shadowed(&shadowed);
        self.log_reload_outcome(dirs.len(), &failed_dirs, &refused_logs, total);
        Ok(total)
    }

    /// The startup scan's roots, read under one lock snapshot and installed in
    /// one step, with the per-root report the incremental startup gave: a root
    /// that cannot be read is an error text in its slot and the others still
    /// install; a lock that changed while the roots were read discards all of
    /// it. The caller holds the operation lock and publishes afterwards.
    /// Nothing is installed or written on a discard.
    pub(crate) async fn load_startup(&self, dirs: &[String]) -> StartupLoad {
        // This attempt's unreadable set is its own until the install stores it
        // with the catalogue: a discarded attempt leaves the coverage of the
        // catalogue it did not replace as it was.
        self.begin_reload_coverage();
        let lock_snapshot = self.snapshot_lock(dirs).await;
        let lock = match &lock_snapshot {
            Some(snapshot) => snapshot.in_force(),
            None => self.lock_in_force(),
        };
        {
            // The roots are registered for later reloads, as a load does.
            let mut known = self.directories.write();
            for dir in dirs {
                if !known.contains(dir) {
                    known.push(dir.clone());
                }
            }
        }
        let mut staged = Staged::default();
        let mut outcomes = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let outcome = match CapabilityLoader::load_directory_judged(dir, lock.as_deref()).await
            {
                Ok(loaded) => Ok(self
                    .stage_root(dir, loaded, lock.as_deref(), &mut staged)
                    .await),
                Err(error) => {
                    self.note_unreadable(dir);
                    staged.partial = true;
                    Err(error.to_string())
                }
            };
            outcomes.push((dir.clone(), outcome));
        }
        // A later root can put a paced host on an earlier root's file: the end
        // state must not depend on the order of the roots. No root's count is
        // adjusted, as in the incremental startup.
        let unloaded = staged.drop_unpaced();
        let served: std::collections::HashSet<&str> = staged
            .trusted
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        Self::settle_findings(&mut staged.findings, &served);
        let installed = self
            .install_built(
                lock_snapshot,
                &staged.findings,
                staged.admitted,
                staged.refused,
                &staged.trusted,
                staged.partial,
            )
            .await;
        let Some(installed) = installed else {
            warn!(backend = %self.name, "Capability startup discarded: the capability lock changed while it was read");
            return StartupLoad::Discarded;
        };
        self.note_admitted(staged.trusted, false);
        if let Some(observed) = &installed.lock_log {
            self.log_committed_lock(observed);
        }
        self.log_summary(&staged.findings);
        for (name, reason) in &unloaded {
            warn!(
                backend = %self.name,
                capability = %name,
                error = %reason,
                "Capability unloaded: a GraphQL or JSON-RPC provider on a paced host"
            );
        }
        StartupLoad::Installed(outcomes)
    }

    /// One root's files through the same gates the incremental load applies,
    /// into `staged`; the root's report.
    async fn stage_root(
        &self,
        dir: &str,
        mut loaded: crate::capability::loader::DirectoryFiles,
        lock: Option<&crate::capability::lock::Lock>,
        staged: &mut Staged,
    ) -> DirectoryLoad {
        let mut findings = std::mem::take(&mut loaded.findings);
        Self::drop_alias_routes(lock, &mut findings, &mut loaded.files);
        staged.findings.extend(findings);
        let mut report = DirectoryLoad {
            admitted: loaded.files.len(),
            rejected: Vec::new(),
            unreadable: loaded.failures.iter().map(|f| f.path.clone()).collect(),
        };
        for path in &report.unreadable {
            self.note_unreadable(path);
        }
        if loaded.partial {
            self.note_unreadable(dir);
            staged.partial = true;
        }
        // Judged on the whole catalogue these files join, as a load does.
        let intervals = crate::capability::pacing::declared_intervals(
            staged
                .admitted
                .iter()
                .map(|(cap, _)| cap)
                .chain(loaded.files.iter().map(|file| &file.definition)),
        );
        for file in loaded.files {
            let capability = file.definition.name.clone();
            if let Some(reason) =
                crate::capability::pacing::unpaced_protocol_refusal(&file.definition, &intervals)
            {
                warn!(backend = %self.name, capability = %capability, error = %reason, "Failed to load capability");
                report.admitted -= 1;
                report.unreadable.push(file.path.clone());
                self.note_unreadable(&file.path);
                continue;
            }
            match validate_capability_account_binding(
                &file.definition,
                self.executor.account_strategies(),
            ) {
                Ok(()) => {
                    let source = self.source_of(&file.path, &file.bytes, file.folder);
                    staged.trusted.push((file.path, capability));
                    staged.admitted.push((file.definition, Some(source)));
                }
                Err(error) => {
                    warn!(backend = %self.name, capability = %capability, error = %error, "Capability refused: its account binding does not resolve");
                    report.admitted -= 1;
                    self.note_refused(&capability);
                    report.rejected.push(format!("{capability}: {error}"));
                    staged.refused.insert(capability);
                }
            }
            tokio::task::yield_now().await;
        }
        report
    }

    /// The lines a finished reload writes once its locks are released.
    fn log_reload_outcome(
        &self,
        directories: usize,
        failed_dirs: &[(String, String)],
        refused_logs: &[(String, String)],
        total: usize,
    ) {
        if directories == 0 {
            debug!(backend = %self.name, "No directories to reload");
        }
        for (dir, error) in failed_dirs {
            warn!(backend = %self.name, directory = %dir, error = %error, "Failed to reload directory");
        }
        for (capability, error) in refused_logs {
            warn!(
                backend = %self.name,
                capability = %capability,
                error = %error,
                "Capability refused on reload: its account binding does not resolve"
            );
        }
        info!(backend = %self.name, count = total, directories, "Hot-reloaded capabilities");
    }

    /// Install a built catalogue, or discard it. The shared end of a reload and
    /// of the staged startup. The refresh guard is taken first, before the
    /// catalogue lock, and held to the end so no refresh writes an older lock
    /// observation after the commit; the order is written at `commit_lock`.
    /// `None` is a discard: the lock changed while the catalogue was built, and
    /// neither the lock state, nor the findings, nor the catalogue were written.
    async fn install_built(
        &self,
        lock_snapshot: Option<super::lock_part::LockSnapshot>,
        findings: &[super::super::verify::Finding],
        admitted: Vec<(CapabilityDefinition, Option<super::indexed::ServedSource>)>,
        refused: std::collections::HashSet<String>,
        trusted: &[(String, String)],
        partial: bool,
    ) -> Option<Installed> {
        let refresh_guard = self.hold_lock_refresh().await;
        let mut caps = self.capabilities.write();
        // A row holds the reload here: catalogue write lock held, lock state
        // not yet taken.
        #[cfg(test)]
        super::super::op_gate::reach(super::super::op_gate::Step::Commit);
        // The last look at the lock and the commit of its state, one step. With
        // no config path there is no lock to look at. The order of what follows
        // is load-bearing: the findings are stored here and the served names
        // are recorded by the caller after the publish, so a mark made at the
        // findings reads the trusted name as it stood before this load.
        let lock_log = match lock_snapshot {
            Some(snapshot) => self.commit_lock(snapshot, &refresh_guard).ok()?,
            None => None,
        };
        self.store_findings(None, findings.to_vec());
        let revoked = self.revoke_changed(&caps, &admitted);
        // Knock-out: the lock file is free after the last look, before the swap.
        drop(super::super::lock_write::HELD.lock().take());
        // A row holds the swap here, before the catalogue is replaced.
        #[cfg(test)]
        super::super::op_gate::reach(super::super::op_gate::Step::Swap);
        caps.install(admitted);
        caps.settle_absent(refused);
        crate::capability::pacing::seed_from(self.pacing_owner, &caps.entries);
        // Under the same lock: the entries, the coverage of the operation that
        // wrote them, and the partial flag are seen together.
        caps.unread = self.recording.lock().clone();
        self.set_catalogue_partial(partial);
        // A whole install gives the next root that fails to open a retry span.
        if !partial {
            self.retry_span_used
                .store(false, std::sync::atomic::Ordering::Release);
        }
        self.bump_catalogue_generation(&caps);
        self.executor.bump_policy_epoch();
        self.executor
            .stop_unloaded_mcp(&|name| !revoked.contains(name) && caps.index.contains_key(name));
        // The seq and the part name the catalogue this install wrote.
        let seq = self.alloc_seq();
        let part = part_from(&caps);
        // From this build's own files: each name's served file is the one this
        // install wrote, whatever registers after it.
        let shadowed = Self::shadowed_in(&caps, trusted.to_vec());
        Some(Installed {
            seq,
            part,
            shadowed,
            lock_log,
        })
    }

    /// Calls in flight on a capability that is gone or edited are revoked, and
    /// its children stop: a call holding the old definition must not start or
    /// replace a child under the new one. The names revoked.
    fn revoke_changed(
        &self,
        caps: &super::IndexedCapabilities,
        admitted: &[(CapabilityDefinition, Option<super::indexed::ServedSource>)],
    ) -> std::collections::HashSet<String> {
        let incoming: HashMap<&str, &CapabilityDefinition> = admitted
            .iter()
            .map(|(cap, _)| (cap.name.as_str(), cap))
            .collect();
        let mut revoked = std::collections::HashSet::new();
        for (name, &pos) in &caps.index {
            if incoming
                .get(name.as_str())
                .is_none_or(|new| definition_changed(&caps.entries[pos], new))
            {
                self.executor.bump_mcp_generation(name);
                revoked.insert(name.clone());
            }
        }
        revoked
    }

    /// What a reload returns when the lock changed while it was built.
    fn discarded_error(&self) -> crate::Error {
        warn!(
            backend = %self.name,
            "Capability reload discarded: the capability lock changed while it was built"
        );
        crate::Error::Internal(
            "the capability lock changed during the reload; nothing was installed".to_owned(),
        )
    }

    /// [`Self::shadowed_in`] the files a startup load admitted: the file
    /// map, which a startup fills from empty. Read under the caller's
    /// operation lock, so it describes one catalogue.
    pub(crate) fn shadowed_names(&self) -> Vec<ShadowedName> {
        let files: Vec<(String, String)> = self
            .loaded_from
            .read()
            .iter()
            .map(|(path, name)| (path.clone(), name.clone()))
            .collect();
        Self::shadowed_in(&self.capabilities.read(), files)
    }

    /// Each capability name more than one of `files` (path, name) defines,
    /// with the file `caps` serves (the one the name resolves to) and the
    /// files it shadows. A path listed twice (nested registered directories)
    /// counts once.
    fn shadowed_in(
        caps: &super::IndexedCapabilities,
        files: Vec<(String, String)>,
    ) -> Vec<ShadowedName> {
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (path, name) in files {
            by_name.entry(name).or_default().push(path);
        }
        by_name
            .into_iter()
            .filter_map(|(name, mut paths)| {
                paths.sort();
                paths.dedup();
                (paths.len() > 1).then_some((name, paths))
            })
            .filter_map(|(name, paths)| {
                let &position = caps.index.get(&name)?;
                let served = caps.sources[position].as_ref()?.path.clone();
                let mut shadowed: Vec<String> =
                    paths.into_iter().filter(|p| *p != served).collect();
                shadowed.sort();
                Some(ShadowedName {
                    name,
                    served,
                    shadowed,
                })
            })
            .collect()
    }

    /// One warning per shadowed name. Logged with no catalogue lock held.
    pub(crate) fn warn_shadowed(&self, shadowed: &[ShadowedName]) {
        for entry in shadowed {
            warn!(
                backend = %self.name,
                capability = %entry.name,
                served = %entry.served,
                shadowed = %entry.shadowed.join(", "),
                "capability name is defined in more than one file; only the served file is used"
            );
        }
    }
}

/// A capability name more than one file defines (see
/// [`CapabilityBackend::shadowed_names`]).
pub(crate) struct ShadowedName {
    name: String,
    served: String,
    shadowed: Vec<String>,
}

/// What the startup scan has built so far across its roots, before any of it
/// is installed.
#[derive(Default)]
struct Staged {
    admitted: Vec<(CapabilityDefinition, Option<super::indexed::ServedSource>)>,
    /// Each admitted file's path and capability name.
    trusted: Vec<(String, String)>,
    /// Capabilities the account gate refused.
    refused: std::collections::HashSet<String>,
    findings: Vec<super::super::verify::Finding>,
    /// A root could not be read, or its walk stopped at a bound.
    partial: bool,
}

impl Staged {
    /// Take out every staged file that puts a GraphQL or JSON-RPC provider on a
    /// host the staged catalogue paces, as a reload does: judged on every
    /// admitted file, so the order of the roots decides nothing. The file leaves
    /// the admitted list and the trusted paths together, and its name joins the
    /// refused set; the names and reasons.
    fn drop_unpaced(&mut self) -> Vec<(String, String)> {
        let intervals =
            crate::capability::pacing::declared_intervals(self.admitted.iter().map(|(cap, _)| cap));
        let refusals: Vec<Option<String>> = self
            .admitted
            .iter()
            .map(|(cap, _)| crate::capability::pacing::unpaced_protocol_refusal(cap, &intervals))
            .collect();
        let dropped: Vec<(String, String)> = self
            .admitted
            .iter()
            .zip(&refusals)
            .filter_map(|((cap, _), reason)| {
                reason.clone().map(|reason| (cap.name.clone(), reason))
            })
            .collect();
        if dropped.is_empty() {
            return dropped;
        }
        // `admitted` and `trusted` are pushed together, one entry per file.
        let mut keep = refusals.iter().map(Option::is_none);
        self.admitted.retain(|_| keep.next().unwrap_or(true));
        let mut keep = refusals.iter().map(Option::is_none);
        self.trusted.retain(|_| keep.next().unwrap_or(true));
        self.refused
            .extend(dropped.iter().map(|(name, _)| name.clone()));
        dropped
    }
}

/// What an install wrote: the sequence and part to publish, the names the
/// install left shadowed, and the lock observation to log once the guards drop.
struct Installed {
    seq: u64,
    part: CapabilityPart<PartDigest>,
    shadowed: Vec<ShadowedName>,
    lock_log: Option<super::super::lock_place::Observed>,
}

/// What a reload's admission gate let through, and what it refused.
struct Admission {
    admitted: Vec<(CapabilityDefinition, Option<super::indexed::ServedSource>)>,
    /// Each admitted file's path and capability name.
    trusted: Vec<(String, String)>,
    refused: std::collections::HashSet<String>,
    /// Each account-binding refusal's capability and error, logged after the
    /// catalogue lock is released.
    refused_logs: Vec<(String, String)>,
}

impl CapabilityBackend {
    /// The admission gate the initial load applies, on a reload's files:
    /// GraphQL and JSON-RPC providers on a paced host, then account bindings.
    /// `total` drops by one for each file refused.
    fn admit_reloaded(
        &self,
        mut files: Vec<crate::capability::loader::LoadedCapability>,
        total: &mut usize,
    ) -> Admission {
        let mut gate = Admission {
            admitted: Vec::with_capacity(files.len()),
            trusted: Vec::new(),
            refused: std::collections::HashSet::new(),
            refused_logs: Vec::new(),
        };
        *total -= self.drop_unpaced_protocols(&mut files, &mut gate.refused);
        for file in files {
            match validate_capability_account_binding(
                &file.definition,
                self.executor.account_strategies(),
            ) {
                Ok(()) => {
                    let source = self.source_of(&file.path, &file.bytes, file.folder);
                    gate.trusted.push((file.path, file.definition.name.clone()));
                    gate.admitted.push((file.definition, Some(source)));
                }
                Err(error) => {
                    *total -= 1;
                    gate.refused.insert(file.definition.name.clone());
                    gate.refused_logs
                        .push((file.definition.name.clone(), error.to_string()));
                }
            }
        }
        gate
    }

    /// Unload every registered capability that puts a GraphQL or JSON-RPC
    /// provider on a host the whole catalogue or the process now paces,
    /// logging each at WARN. Judged and removed under one write lock, so a
    /// definition re-registered meanwhile is judged as it stands. It may come
    /// from an earlier directory, so no directory's count is adjusted.
    pub(super) fn unload_unpaced_protocols(&self) {
        let mut caps = self.capabilities.write();
        // Served definitions only: removal goes by name, so judging a shadowed
        // one would take out the definition its name serves.
        let intervals =
            crate::capability::pacing::declared_intervals(caps.winners().map(|(c, _)| c));
        let refused: Vec<(String, String)> = caps
            .winners()
            .filter_map(|(c, _)| {
                crate::capability::pacing::unpaced_protocol_refusal(c, &intervals)
                    .map(|reason| (c.name.clone(), reason))
            })
            .collect();
        let removed: Vec<(String, String)> = refused
            .into_iter()
            .filter(|(name, _)| self.remove_locked(&mut caps, name))
            .collect();
        // Logged after the lock is released, as reload logs.
        drop(caps);
        for (name, reason) in &removed {
            warn!(
                backend = %self.name,
                capability = %name,
                error = %reason,
                "Capability unloaded: a GraphQL or JSON-RPC provider on a paced host"
            );
            self.after_unload(name);
        }
    }

    /// Take out of `files` every capability that puts a GraphQL or JSON-RPC
    /// provider on a host the new catalogue paces, logging each at WARN and
    /// adding its name to `refused`; return how many. Judged on the whole
    /// catalogue, so file order decides nothing.
    fn drop_unpaced_protocols(
        &self,
        files: &mut Vec<crate::capability::loader::LoadedCapability>,
        refused: &mut std::collections::HashSet<String>,
    ) -> usize {
        let intervals = crate::capability::pacing::declared_intervals(
            files.iter().map(|file| &file.definition),
        );
        let before = files.len();
        files.retain(|file| {
            let Some(reason) =
                crate::capability::pacing::unpaced_protocol_refusal(&file.definition, &intervals)
            else {
                return true;
            };
            warn!(
                backend = %self.name,
                capability = %file.definition.name,
                error = %reason,
                "Capability refused on reload"
            );
            refused.insert(file.definition.name.clone());
            false
        });
        before - files.len()
    }
}
