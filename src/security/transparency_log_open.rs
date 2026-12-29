// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Opening the transparency log: its path, its writer lease and the chain
//! state recovered from what is already on disk.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[cfg(test)]
use super::open_attempts;
use super::{
    DEFAULT_LEASE_WAIT_SECS, Inner, TransparencyLogConfig, TransparencyLogger, append, bounded,
    lease, resolved_path, rotation,
};

impl TransparencyLogger {
    /// Open (or create) the transparency log file and recover chain state.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the parent directory cannot be created, if
    /// the file cannot be opened, or if the last existing line is malformed.
    pub fn open(config: Arc<TransparencyLogConfig>) -> io::Result<Self> {
        Self::open_with_wait(
            config,
            std::time::Duration::from_secs(DEFAULT_LEASE_WAIT_SECS),
        )
    }

    /// [`Self::open`] with the lease wait given (tests refuse at once).
    pub(crate) fn open_with_wait(
        config: Arc<TransparencyLogConfig>,
        wait: std::time::Duration,
    ) -> io::Result<Self> {
        Self::open_resolving(config, wait, crate::home_dir::home_dir().as_deref())
    }

    pub(super) fn open_resolving(
        config: Arc<TransparencyLogConfig>,
        wait: std::time::Duration,
        home: Option<&Path>,
    ) -> io::Result<Self> {
        let path = resolved_path(&config.path, home.map(Path::to_path_buf));
        #[cfg(test)]
        open_attempts::note(&path);
        // Before any filesystem call: hold every registered temp dir that
        // contains the log, so none can be removed while it opens or writes.
        #[cfg(test)]
        let kept_dirs = crate::test_dir_keep::kept_dirs_for(&path);
        #[cfg(test)]
        if kept_dirs.is_empty() {
            crate::test_dir_keep::report_unkept(crate::test_dir_keep::AUDIT_LOG, &path);
        }
        #[cfg(test)]
        crate::test_dir_keep::run_before_first_fs_call();
        if home.is_none() && crate::home_dir::tilde_rest(&config.path).is_some() {
            let abs = std::path::absolute(&path).unwrap_or_else(|_| path.clone());
            tracing::warn!(
                configured = %config.path,
                resolved = %abs.display(),
                "no home directory could be determined; the transparency log is written relative to the working directory"
            );
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        // D6 2.6: take `<path>.lock` (another process may be mid-rotation),
        // list the segments before touching the active path, then choose the
        // seed. Genesis only with no active record and no sealed segment.
        // The writer lease, held until the logger drops: every rotation,
        // retention and recovery below runs under it, and a second writer of
        // this path is refused.
        let lease = lease::acquire(&path, wait)?;
        let (recovered, log_id) =
            rotation::recover(&path, &config, &lease, rotation::now_secs(0), None)?;
        Ok(Self {
            inner: Mutex::new(Inner {
                file: recovered.file,
                counter: recovered.counter,
                last_entry_hash: recovered.last_entry_hash,
                seg: recovered.seg,
                log_id,
            }),
            config,
            path,
            lease,
            // Production installs the resolved key through with_record_key
            // (build_meta_mcp); a logger opened in test code starts keyed.
            #[cfg(not(test))]
            record_key: None,
            #[cfg(test)]
            record_key: Some(std::sync::Arc::new(
                crate::gateway::record_principal::test_record_key(),
            )),
            #[cfg(test)]
            hooks: rotation::TestHooks::default(),
            #[cfg(test)]
            fail_next_append: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            append_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fail_appends: std::sync::atomic::AtomicBool::new(false),
            failure_policy: crate::security::audit::AuditFailurePolicy::BestEffort,
            degraded: std::sync::atomic::AtomicBool::new(false),
            append_failures: std::sync::atomic::AtomicU64::new(0),
            last_failure_cause: std::sync::atomic::AtomicUsize::new(usize::MAX),
            bound: bounded::Bound::default(),
            subscribers: append::Subscribers::default(),
            #[cfg(test)]
            test_dir: crate::test_dir_keep::TestDirKeep::default(),
            #[cfg(test)]
            _kept_dirs: kept_dirs,
        })
    }
}
