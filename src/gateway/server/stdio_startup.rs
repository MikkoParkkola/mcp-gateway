// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Stdio startup catalogue installation.

use std::sync::Arc;

use tracing::debug;

use super::Gateway;
use super::account_bindings;
use super::warmstart::WarmerGuard;
use crate::Result;
use crate::capability::{CapabilityBackend, CapabilityExecutor};
use crate::config_reload::{IdentityGrantSink, LiveConfig, ReloadContext};
use crate::gateway::meta_mcp::MetaMcp;
use crate::gateway::oauth::GatewayKeyPair;

const PARENT_TARGET: &str = "mcp_gateway::gateway::server::stdio_loop";

/// Each capability directory's load outcome. Called only after the
/// operation lock is released: a blocked log write must not hold up a reload.
fn log_capability_dirs(logs: &[(String, std::result::Result<usize, String>)]) {
    for (dir, outcome) in logs {
        match outcome {
            Ok(count) => {
                debug!(target: PARENT_TARGET, directory = %dir, count, "Loaded capabilities (stdio)");
            }
            Err(error) => {
                debug!(target: PARENT_TARGET, directory = %dir, %error, "Failed to load optional capabilities (stdio)");
            }
        }
    }
}

/// One stdio startup attempt: every root read and installed in one step under
/// one lock snapshot, the pin check, the publish. `Discarded` when the lock
/// changed while the roots were read; a refusal of the account gate is an
/// error and final.
async fn stdio_scan(
    backend: &Arc<CapabilityBackend>,
    dirs: &[String],
) -> Result<super::startup_owner::ScanEnd> {
    use super::startup_owner::ScanEnd;
    use crate::capability::StartupLoad;

    // The load, the snapshot and the publish are one operation.
    let operation = backend.lock_operation().await;
    let StartupLoad::Installed(outcomes) = backend.load_startup(dirs).await else {
        drop(operation);
        return Ok(ScanEnd::Discarded);
    };
    // Each directory's outcome, logged once the operation lock is released: a
    // blocked log write must not hold up a reload.
    let mut refused = Vec::new();
    let mut dir_logs: Vec<(String, std::result::Result<usize, String>)> = Vec::new();
    for (dir, outcome) in outcomes {
        match outcome {
            Ok(report) => {
                dir_logs.push((dir, Ok(report.admitted)));
                refused.extend(report.rejected);
            }
            Err(error) => dir_logs.push((dir, Err(error))),
        }
    }
    if !refused.is_empty() {
        drop(operation);
        log_capability_dirs(&dir_logs);
        return Err(crate::Error::Config(format!(
            "capabilities rejected by the account admission gate: {}",
            refused.join("; ")
        )));
    }
    // A file whose pin stopped matching while the gateway was down was skipped
    // by the load without a record: record it now, as the file watcher records
    // one that changes while it runs.
    backend.detect_rug_pulls().await;
    // Under the catalogue write lock, after rug-pull removal. The publish runs
    // after that lock drops, while the operation lock is still held.
    let (seq, part) = backend.take_served_revision();
    let transitioned = backend.publish_initial_scan(seq, part);
    // A backend is born complete, so the attached publish does not count as the
    // transition. Mark once, as this startup always has.
    if !transitioned {
        backend.mark_initial_scan_complete();
    }
    let shadowed = backend.shadowed_names();
    drop(operation);
    backend.warn_shadowed(&shadowed);
    log_capability_dirs(&dir_logs);
    Ok(ScanEnd::Published)
}

impl Gateway {
    pub(super) async fn install_stdio_startup_catalogue(
        &self,
        meta_mcp: &Arc<MetaMcp>,
        live_config: &Arc<LiveConfig>,
        grant_sink: Option<&Arc<IdentityGrantSink>>,
        warmer: &WarmerGuard,
        reporting: crate::config_reload::refusals::ReloadReporting,
    ) -> Result<()> {
        // Account strategies must exist before stdio can admit a request, just
        // as they do before the HTTP listener starts serving.
        if self.config.accounts.is_some() {
            let gateway_key_pair =
                Arc::new(GatewayKeyPair::generate().map_err(|error| key_error(&error))?);
            self.install_account_bindings(
                &gateway_key_pair,
                meta_mcp,
                account_bindings::ServeMode::Stdio,
            )?;
        }

        if self.config.capabilities.enabled {
            let account_strategies = meta_mcp.account_strategies();
            account_bindings::declare_account_descriptors(&self.config, &account_strategies);
            let mut executor = CapabilityExecutor::for_config(&self.config.capabilities)
                .with_env(Arc::clone(&self.env))
                .with_policy_epoch(Arc::clone(&meta_mcp.policy_epoch))
                .with_account_strategies(account_strategies)
                .with_stop_deadline(self.backends.stop_deadline());
            if let Some(demo) = &self.demo {
                demo.hold(&mut executor);
            }
            let mut cap_backend =
                CapabilityBackend::new(&self.config.capabilities.name, Arc::new(executor))
                    .with_revision_key(meta_mcp.record_key().config_revision_key());
            if let Some(path) = self.config_path.as_ref().or(self.watched_config.as_ref()) {
                cap_backend = cap_backend.with_config_path(path.clone());
            }
            let cap_backend = Arc::new(cap_backend);
            // Live config already exists. Attach before the first load so the
            // scan's publish delivers into it instead of parking.
            cap_backend.attach_revision(Arc::clone(live_config));
            // Registered before the load, as on HTTP: a directory whose load
            // fails is still checked for pin mismatches below.
            cap_backend.register_directories(&self.config.capabilities.directories);
            // The owner's loop, bounded at five attempts: stdio has no
            // readiness endpoint, so serving waits for the first publish and
            // startup fails with the lock named when the attempts are spent. The
            // sender stays alive so the receiver never reads as a stop.
            let (_not_stopped, stop) = tokio::sync::broadcast::channel::<()>(1);
            let dirs = self.config.capabilities.directories.clone();
            let attempt = {
                let backend = Arc::clone(&cap_backend);
                move || {
                    let (backend, dirs) = (Arc::clone(&backend), dirs.clone());
                    async move { stdio_scan(&backend, &dirs).await }
                }
            };
            super::startup_owner::own_startup(
                &cap_backend,
                stop,
                super::startup_owner::Bound::Attempts(5),
                attempt,
            )
            .await?;
            if let Some(demo) = &self.demo {
                demo.install(&cap_backend)?;
            }
            meta_mcp.set_capabilities(cap_backend);
        }

        if self.config.playbooks.is_enabled() {
            let mut engine = crate::playbook::PlaybookEngine::new();
            for dir in &self.config.playbooks.directories {
                if let Ok(count) = engine.load_from_directory(dir) {
                    debug!(target: PARENT_TARGET, directory = %dir, count, "Loaded playbooks (stdio)");
                }
            }
            meta_mcp.set_playbook_engine(engine);
        }

        // Give stdio the same explicit reload context as HTTP, built once the
        // capability backend is installed, so a reload refreshes and announces
        // the catalogue the session serves (MIK-8278).
        if let Some(path) = self.reload_path() {
            let reload_ctx = Arc::new(
                ReloadContext::new(
                    path.clone(),
                    Arc::clone(live_config),
                    Arc::clone(&self.backends),
                    self.config.failsafe.clone(),
                    self.config.meta_mcp.cache_ttl,
                )?
                .with_reporting(reporting)
                .with_env(Arc::clone(&self.env))
                .with_identity_grant_sink_opt(grant_sink.cloned())
                .with_capabilities(meta_mcp.get_capabilities())
                .with_on_registered(warmer.hook()),
            );
            meta_mcp.set_reload_context(reload_ctx);
        }

        Ok(())
    }
}

/// The startup error when the account signing key cannot be generated: a
/// failure of the system's random source, which no test can provoke.
fn key_error(error: &str) -> crate::Error {
    crate::Error::Config(format!(
        "stdio account signing key generation failed: {error}"
    ))
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "stdio_startup_tests.rs"]
mod stdio_startup_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "stdio_startup_pin_tests.rs"]
mod stdio_startup_pin_tests;
