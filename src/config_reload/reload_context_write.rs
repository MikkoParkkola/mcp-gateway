// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The config write half of [`ReloadContext`]: write or mutate `gateway.yaml`,
//! then reload, all under the reload lock (moved from `reload_context.rs`).

use std::time::{Duration, Instant};

use crate::config::Config;
use crate::config_persistence::CommentLoss;
use crate::config_reload::history::Source;
use crate::config_reload::{ConfigMutation, ConfigWriteError, RELOAD_LOCK_WAIT};

use super::ReloadContext;
use super::replace::{AuditPosture, GatewayAuth};

/// Why this write path refuses on an audited gateway.
const AUDITED_ONLY: &str = "an audited gateway writes its config only through the audited writer";

/// The restart gate's refusal of a write, as the write's error. While a
/// restart is being prepared it is the write's busy sentence: the reload's
/// own text would promise a replay, which a write never gets.
fn gate_refused(refusal: crate::gateway::restart_config_floor::Refusal) -> ConfigWriteError {
    use crate::gateway::restart_config_floor::Refusal;
    let text = match refusal {
        Refusal::Busy | Refusal::ReplayOwed => super::RESTART_BUSY,
        Refusal::Restarting => super::RELOAD_RESTARTING,
        Refusal::Stopping => super::RELOAD_STOPPING,
    };
    ConfigWriteError::Failed(text.to_owned())
}

impl ReloadContext {
    /// This write path appends no intent, and its config lock
    /// recovers a crashed write unaudited, so a gateway whose posture
    /// requires an audit refuses it before any lock.
    fn refuse_when_audited(&self) -> std::result::Result<(), ConfigWriteError> {
        // Read once, with no re-check under the lock: the posture is fixed for
        // this context's lifetime. `auth.enabled` is restart-only, so the
        // running config never changes it, and the audit log is attached once,
        // when the reporting is built.
        let posture = AuditPosture::of(
            self.reporting.audit_log.clone(),
            GatewayAuth::of(self.live_config.running().auth.enabled),
        );
        if posture.requires_audit() {
            return Err(ConfigWriteError::Failed(AUDITED_ONLY.to_owned()));
        }
        Ok(())
    }

    /// Read the config, apply `mutate`, write, and reload, all under one guard.
    ///
    /// The read belongs inside the guard. Two admin UI edits that each read the
    /// file before locking will each build their change on the same starting
    /// copy, and whichever writes second erases the other's change while
    /// telling its caller the edit was saved.
    ///
    /// Waits [`RELOAD_LOCK_WAIT`] for the reload lock. See
    /// [`Self::mutate_and_reload_outcome_within`] for why the wait is bounded.
    ///
    /// # Errors
    ///
    /// [`ConfigWriteError::Busy`] when the lock did not come free in time, and
    /// [`ConfigWriteError::Failed`] on load, write, rename, or reload failure,
    /// and while the restart gate is closed: "a restart is being prepared;
    /// retry" is worth retrying once the restart is decided; the gate's
    /// restarting and stopping texts are not. A refusal from `mutate` is not an
    /// error; it comes back as
    /// [`ConfigMutation::Rejected`].
    ///
    /// Dropping this future after the write and before the reload publishes
    /// leaves the file ahead of the running gateway (MIK-8120): a caller that
    /// can be cancelled (a request handler) runs it in a task of its own.
    pub async fn mutate_and_reload_outcome<T, E, F>(
        &self,
        path: &std::path::Path,
        mutate: F,
    ) -> std::result::Result<ConfigMutation<T, E>, ConfigWriteError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<T, E>,
    {
        self.mutate_and_reload_outcome_within(path, RELOAD_LOCK_WAIT, mutate)
            .await
    }

    /// [`Self::mutate_and_reload_outcome`] with an explicit bound on the wait.
    ///
    /// # Errors
    ///
    /// As [`Self::mutate_and_reload_outcome`].
    pub async fn mutate_and_reload_outcome_within<T, E, F>(
        &self,
        path: &std::path::Path,
        wait: Duration,
        mutate: F,
    ) -> std::result::Result<ConfigMutation<T, E>, ConfigWriteError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<T, E>,
    {
        self.mutate_locked(path, wait, CommentLoss::Rewrite, mutate)
            .await
            .map_err(Into::into)
    }

    /// [`Self::mutate_and_reload_outcome_within`] in `mode` for a write that
    /// would drop comments.
    pub(crate) async fn mutate_locked<T, E, F>(
        &self,
        path: &std::path::Path,
        wait: Duration,
        mode: CommentLoss,
        mutate: F,
    ) -> std::result::Result<ConfigMutation<T, E>, crate::config_reload::write::MutateError>
    where
        F: FnOnce(&mut Config) -> std::result::Result<T, E>,
    {
        self.refuse_when_audited()?;
        // The restart gate first, before any lock, held through the reload.
        let _admitted = (self.registry.config_gate())
            .admit(crate::gateway::restart_config_floor::AdmitKind::Write)
            .map_err(gate_refused)?;
        let deadline = Instant::now() + wait;
        let _reload_guard = self.lock_reload_within(wait).await?;
        // The config lock is held from the load through the reload, so another
        // process's write can neither land between this load and this write
        // nor between this write and the reload that reads it back.
        // A file that does not load is refused before the config lock is
        // taken, on the lock thread (GH462); it is loaded again under the lock.
        let locked = crate::config_persistence::lock::lock_config_loading(path, deadline)
            .await
            .map_err(|e| crate::config_reload::write::load_failure(path, &e, mode))?
            .map_err(|e| {
                self.note_refused_lock();
                ConfigWriteError::from(e)
            })?;
        // Loaded, written and reloaded through the target the lock resolved:
        // one file, even if a symlink at `path` is re-pointed meanwhile.
        let target = &locked.target;
        self.pay_owed_reload(locked.recovered, target).await;
        let mut config = crate::config_persistence::load_locked(path, &locked)
            .map_err(|e| crate::config_reload::write::load_failure(path, &e, mode))?;
        let value = match mutate(&mut config) {
            Ok(value) => value,
            Err(rejection) => return Ok(ConfigMutation::Rejected(rejection)),
        };
        // A write that changes nothing still reloads: a retry after a failed
        // reload finds its value on disk and must not leave the runtime stale.
        locked.may_write(path)?;
        #[cfg(feature = "firewall")]
        crate::security::firewall::refuse_while_running(self.live_config.running(), &config)
            .map_err(|e| format!("Failed to validate config: {e}"))?;
        crate::config_persistence::write_config_with(target, &config, mode, &locked.held)?;
        // The principal arrives with its own row (H8).
        let outcome = self
            .reload_outcome_locked_at(target, Source::Ui { who: String::new() })
            .await
            .map_err(|e| crate::config_reload::write::reload_failure(&e.text, mode))?;
        Ok(ConfigMutation::Applied(value, Some(outcome)))
    }
}
