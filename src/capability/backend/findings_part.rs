// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The verdicts a load leaves: kept per root, settled once admission has run,
//! and summarised in the log.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use tracing::{info, warn};

use super::super::loader::LoadedCapability;
use super::super::lock::Lock;
use super::super::verify::{Admission, Counts, Finding, Verdict};
use super::CapabilityBackend;

impl CapabilityBackend {
    /// Refuse the alias routes among `findings` and drop their files from
    /// `files`; how many files were dropped. None with no lock in force.
    pub(crate) fn drop_alias_routes(
        lock: Option<&Lock>,
        findings: &mut [Finding],
        files: &mut Vec<LoadedCapability>,
    ) -> usize {
        let Some(lock) = lock else {
            return 0;
        };
        let refused = Self::refuse_aliases(lock, findings);
        let before = files.len();
        files.retain(|file| !refused.contains(&file.path));
        before - files.len()
    }

    /// After admission: settle `findings` against the paths actually served,
    /// then keep them as the result of loading `root` (every root when none).
    pub(crate) fn settle_and_store(
        &self,
        root: Option<&str>,
        findings: &mut [Finding],
        served: &HashSet<&str>,
    ) {
        Self::settle_findings(findings, served);
        self.store_findings(root, findings.to_vec());
    }

    /// An unlisted file that is, once links are resolved, a file the lock
    /// lists under another root (a root reached through a link, or nested
    /// roots) is refused as shadowing, so editing a listed file's name cannot
    /// route it around the hold. Judged against the lock's own entries, so the
    /// order the roots load in decides nothing. The paths refused, so the
    /// caller can drop them.
    fn refuse_aliases(lock: &Lock, findings: &mut [Finding]) -> HashSet<String> {
        let mut refused = HashSet::new();
        let unlisted = |finding: &Finding| {
            finding.verdict == Verdict::Unapproved && finding.admission == Admission::Admitted
        };
        if !findings.iter().any(unlisted) {
            return refused;
        }
        let listed: HashSet<PathBuf> = Self::canonical_entries(lock)
            .filter_map(|(_, _, path)| path)
            .collect();
        for finding in findings.iter_mut().filter(|finding| unlisted(finding)) {
            if std::fs::canonicalize(&finding.path).is_ok_and(|path| listed.contains(&path)) {
                finding.verdict = Verdict::Shadowing;
                finding.admission = Admission::Rejected(
                    "it is a file the lock lists under another root".to_owned(),
                );
                refused.insert(finding.path.clone());
            }
        }
        refused
    }

    /// Every entry of `lock` with the path it resolves to, `None` when it does
    /// not resolve. Shared by the alias refusal above and the owner lookup of
    /// the changed-file check, so the two never match a file differently.
    pub(super) fn canonical_entries(
        lock: &Lock,
    ) -> impl Iterator<Item = (&str, &str, Option<PathBuf>)> {
        lock.listed().map(|(root, relative)| {
            let resolved = std::fs::canonicalize(Path::new(root).join(relative)).ok();
            (root, relative, resolved)
        })
    }
    /// After admission: a file the verdict let through but the account or
    /// pacing gates did not admit is rejected too, so every count is of the
    /// final outcome.
    pub(crate) fn settle_findings(findings: &mut [Finding], admitted: &HashSet<&str>) {
        for finding in findings {
            if finding.admission == Admission::Admitted && !admitted.contains(finding.path.as_str())
            {
                finding.admission = Admission::Rejected(
                    "refused by the account or pacing checks after approval".to_owned(),
                );
            }
        }
    }

    /// Keep `findings` as the result of loading `root`; with no root, as the
    /// result of loading every root. Each mismatch among them is also recorded
    /// as a rug-pull record, so the To-do list shows an edit nothing scanned.
    /// The guard on the findings is released first: the marks take the file
    /// map and the record map after it, never inside it.
    pub(crate) fn store_findings(&self, root: Option<&str>, findings: Vec<Finding>) {
        let mismatches: Vec<Finding> = findings
            .iter()
            .filter(|finding| finding.verdict == Verdict::Mismatch)
            .cloned()
            .collect();
        {
            let mut kept = self.findings.lock();
            match root {
                Some(root) => kept.retain(|finding| finding.root != root),
                None => kept.clear(),
            }
            kept.extend(findings);
        }
        self.mark_load_mismatches(&mismatches);
    }

    /// One line for the load: INFO when every file is approved and admitted,
    /// WARN otherwise, plus a line for each file that was refused or held.
    /// Called with no guard held. Nothing is logged for no findings (no lock).
    pub(crate) fn log_summary(&self, findings: &[Finding]) {
        if findings.is_empty() {
            return;
        }
        let counts = Counts::of(findings);
        for finding in findings {
            if let Admission::Rejected(why) = &finding.admission {
                warn!(
                    backend = %self.name,
                    path = %finding.path,
                    capability = %finding.name,
                    verdict = ?finding.verdict,
                    "capability file refused: {why}"
                );
            }
        }
        if counts.clean() {
            info!(backend = %self.name, approved = counts.approved, "capabilities: all files approved");
        } else {
            warn!(
                backend = %self.name,
                approved = counts.approved,
                unapproved = counts.unapproved,
                mismatch = counts.mismatch,
                shadowing = counts.shadowing,
                not_loadable = counts.not_loadable,
                "capabilities: files held or unapproved"
            );
        }
    }
}
