// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A root that fails to open on a reload is read again for about 5 s before
//! the catalogue is published without it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{CapabilityBackend, CapabilityLoader, Result};
use crate::capability::loader::DirectoryFiles;
use crate::capability::lock::Lock;

/// The sleeps between reads of a root that failed to open: front-loaded for a
/// directory swap or remount that heals in milliseconds, 5 s in all. The
/// gateway's own span, not a setting.
const RETRY_SLEEPS: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_millis(750),
    Duration::from_millis(1500),
    Duration::from_millis(2500),
];

impl CapabilityBackend {
    /// Read every root once, in order, under `lock`. A root that failed to
    /// open (`Err`) is read again after each sleep of the retry span, until it
    /// reads or the span ends. Nothing is installed until this returns, so the
    /// catalogue in force stays served meanwhile, and a reload dropped at a
    /// sleep writes nothing.
    ///
    /// A root stopped at a reader bound is `Ok` and is never read again. A
    /// reload runs one span per run of incomplete installs: the span is used
    /// when it starts, so a reload that is then discarded has used it too, and
    /// only an install with every root read whole frees it (`install_built`).
    /// The span adds wait only: each read takes as long as it takes.
    pub(super) async fn read_roots(
        &self,
        dirs: &[String],
        lock: Option<&Lock>,
    ) -> Vec<Result<DirectoryFiles>> {
        let mut reads = Vec::with_capacity(dirs.len());
        for dir in dirs {
            reads.push(CapabilityLoader::load_directory_judged(dir, lock).await);
        }
        if !reads.iter().any(Result::is_err) || self.retry_span_used.swap(true, Ordering::AcqRel) {
            return reads;
        }
        for pause in RETRY_SLEEPS {
            tokio::time::sleep(pause).await;
            for (dir, read) in dirs.iter().zip(reads.iter_mut()) {
                if read.is_err() {
                    *read = CapabilityLoader::load_directory_judged(dir, lock).await;
                }
            }
            if !reads.iter().any(Result::is_err) {
                break;
            }
        }
        reads
    }
}
