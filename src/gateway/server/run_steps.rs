// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Self-contained steps of `Gateway::run`, each the right-hand side of one
//! `let` in `run`, moved verbatim and called at the same point (MIK-8144).

use std::sync::Arc;

use tracing::{debug, info, warn};

use super::Gateway;
use super::account_bindings;
use super::startup_owner::ScanEnd;
use super::warmstart::WarmerGuard;
use crate::Result;
use crate::capability::{CapabilityBackend, CapabilityExecutor, CapabilityWatcher, StartupLoad};
use crate::config_reload::{ConfigWatcher, IdentityGrantSink, LiveConfig};
use crate::gateway::meta_mcp::MetaMcp;
use crate::gateway::oauth::GatewayKeyPair;
use crate::gateway::streaming::NotificationMultiplexer;
use crate::gateway::webhooks::WebhookRegistry;
use crate::key_server::{KeyServer, store::spawn_reaper};
use crate::personal_accounts::reserved_clients::ReservedClients;

impl Gateway {
    #[allow(clippy::too_many_lines)]
    pub(super) async fn start_capability_watcher(
        &self,
        meta_mcp: &Arc<MetaMcp>,
        webhook_registry: &Arc<parking_lot::RwLock<WebhookRegistry>>,
        shutdown_tx: &tokio::sync::broadcast::Sender<()>,
    ) -> Result<Option<CapabilityWatcher>> {
        let step = if self.config.capabilities.enabled {
            // Declared synchronously, BEFORE the loader task is spawned: the
            // declared catalogue is what the capability registration boundary
            // checks against. Installation of the strategies themselves happens
            // below, still before this gateway serves.
            let account_strategies = meta_mcp.account_strategies();
            account_bindings::declare_account_descriptors(&self.config, &account_strategies);
            let executor = Arc::new(
                CapabilityExecutor::for_config(&self.config.capabilities)
                    .with_env(Arc::clone(&self.env))
                    .with_policy_epoch(Arc::clone(&meta_mcp.policy_epoch))
                    .with_account_strategies(account_strategies)
                    .with_stop_deadline(self.backends.stop_deadline()),
            );
            let mut cap_backend = CapabilityBackend::new(&self.config.capabilities.name, executor)
                .with_revision_key(meta_mcp.record_key().config_revision_key());
            if let Some(path) = self.config_path.as_ref().or(self.watched_config.as_ref()) {
                cap_backend = cap_backend.with_config_path(path.clone());
            }
            let cap_backend = Arc::new(cap_backend);
            #[cfg(test)]
            cap_backend.scan_panics_after_first_dir.store(
                self.test_seams
                    .capability_scan_panics
                    .load(std::sync::atomic::Ordering::Acquire),
                std::sync::atomic::Ordering::Release,
            );
            // The scan below runs in the background; readiness waits on it.
            cap_backend.begin_initial_scan();
            meta_mcp.set_capabilities(Arc::clone(&cap_backend));

            let capability_dirs = self.config.capabilities.directories.clone();
            let capability_name = self.config.capabilities.name.clone();

            // Register watched directories synchronously BEFORE spawning the
            // async loader. The capability file watcher (started below at
            // CapabilityWatcher::start) reads `backend.watched_directories()`
            // at startup; if the spawned loader has not yet populated them,
            // the watcher logs "No capability directories to watch" and gives
            // up. Pre-registering closes that race so hot-reload works from
            // boot regardless of loader scheduling.
            cap_backend.register_directories(&capability_dirs);

            let cap_backend_for_load = Arc::clone(&cap_backend);
            let registry_for_load = Arc::clone(&self.backends);
            let webhook_registry_for_load = Arc::clone(webhook_registry);
            let webhooks_enabled = self.config.webhooks.enabled;

            // AN ACCOUNT-BOUND DEPLOYMENT SCANS BEFORE IT SERVES. The background
            // scan exists so a large directory does not delay the listener.
            // But when the configuration declares `accounts.descriptors`, the
            // scan is also the ADMISSION GATE that rejects a capability whose
            // `auth.account` names no declared descriptor or whose `auth.key`
            // is not that descriptor's `oauth:<provider>`
            // (`CapabilityBackend::register_capability`). Run concurrently, the
            // first requests would see a partial catalogue, so an account-bound
            // gateway completes the whole scan HERE, before `start` serves.
            let accounts_configured = self.config.accounts.as_ref().is_some_and(|accounts| {
                accounts.enabled
                    && accounts
                        .descriptors
                        .as_ref()
                        .is_some_and(|descriptors| !descriptors.is_empty())
            });

            // One scan attempt. The startup owner runs it as a child task and,
            // when it panics, runs it again after a backoff: only a publish
            // completes the scan, so a failed attempt never leaves the gateway
            // ready and empty, and the watcher stays held until it publishes.
            let scan = move || {
                let cap_backend_for_load = Arc::clone(&cap_backend_for_load);
                let registry_for_load = Arc::clone(&registry_for_load);
                let webhook_registry_for_load = Arc::clone(&webhook_registry_for_load);
                let capability_dirs = capability_dirs.clone();
                let capability_name = capability_name.clone();
                async move {
                    if !accounts_configured {
                        // Let the HTTP listener bind before large capability scans start.
                        // Not under the operation lock: the pause is not a catalogue
                        // operation, and a reload must not wait out the pause.
                        CapabilityBackend::settle_before_initial_scan().await;
                    }
                    // Load, the post-rug-pull snapshot and the publish are one
                    // operation. The guard drops after the publish, before the logs.
                    let operation = cap_backend_for_load.lock_operation().await;

                    let mut total_caps = 0;
                    // Every capability the account admission gate refused during the
                    // INITIAL scan. A missing or unreadable optional directory is
                    // NOT collected here — that stays benign, exactly as before.
                    let mut refused: Vec<String> = Vec::new();
                    // Each directory's outcome, logged once the operation lock is
                    // released: a blocked log write must not hold up a reload.
                    let mut dir_logs: Vec<(String, std::result::Result<usize, String>)> =
                        Vec::new();
                    // Before any directory is read: this scan's unreadable set
                    // starts empty and is the one its catalogue carries.
                    cap_backend_for_load.begin_incremental_coverage();
                    // Every root is read under one lock snapshot and installed in
                    // one step; a lock that changed meanwhile discards all of it
                    // and the owner starts the attempt again.
                    match cap_backend_for_load.load_startup(&capability_dirs).await {
                        StartupLoad::Discarded => {
                            drop(operation);
                            return Ok(ScanEnd::Discarded);
                        }
                        StartupLoad::Installed(outcomes) => {
                            for (dir, outcome) in outcomes {
                                match outcome {
                                    Ok(report) => {
                                        total_caps += report.admitted;
                                        dir_logs.push((dir, Ok(report.admitted)));
                                        refused.extend(report.rejected);
                                    }
                                    Err(error) => {
                                        cap_backend_for_load.mark_initial_scan_failed(); // not fatal
                                        dir_logs.push((dir, Err(error)));
                                    }
                                }
                            }
                        }
                    }
                    #[cfg(test)]
                    assert!(
                        !cap_backend_for_load
                            .scan_panics_after_first_dir
                            .swap(false, std::sync::atomic::Ordering::AcqRel),
                        "test: the startup scan panics once its roots are installed"
                    );

                    // A file whose pin stopped matching while the gateway was down
                    // was skipped by the load without a record: record it now, as
                    // the file watcher records one that changes while it runs.
                    // Before readiness and before webhook routes are registered, so
                    // nothing it unloads keeps a route.
                    cap_backend_for_load.detect_rug_pulls().await;

                    // Before the publish, which can make the scan ready: a client
                    // that sees readiness finds every capability's webhook route.
                    // Served definitions only: a file another of the same name
                    // shadows is never invoked, so it gets no route.
                    if webhooks_enabled {
                        for cap in cap_backend_for_load.list_capabilities() {
                            if !cap.webhooks.is_empty() {
                                webhook_registry_for_load.write().register_capability(&cap);
                            }
                        }
                    }

                    // Under the catalogue write lock, after rug-pull removal: the
                    // seq and the part name the catalogue the scan is serving.
                    // The publish runs after that lock drops. The registry is left
                    // first, so an attach that completes a parked scan announces it.
                    let (seq, part) = cap_backend_for_load.take_served_revision();
                    cap_backend_for_load.announce_scan_through(Arc::clone(&registry_for_load));
                    let transitioned = cap_backend_for_load.publish_initial_scan(seq, part);

                    // Readiness waits on this (MIK-7268), and clients served during the
                    // scan hear of its catalogue; refusals are reported below.
                    // Attached, the publish marked ready and only the announcement
                    // is left. Unattached, the scan parked: it stays not ready
                    // until attach delivers its part, and attach announces it.
                    if transitioned {
                        cap_backend_for_load.announce_scanned(&registry_for_load);
                    }
                    let shadowed = cap_backend_for_load.shadowed_names();
                    drop(operation);
                    cap_backend_for_load.warn_shadowed(&shadowed);
                    for (dir, outcome) in &dir_logs {
                        match outcome {
                            Ok(count) => debug!(directory = %dir, count, "Loaded capabilities"),
                            Err(error) => {
                                debug!(directory = %dir, error = %error, "Failed to load capabilities");
                            }
                        }
                    }
                    if total_caps > 0 {
                        info!(capabilities = total_caps, name = %capability_name, "Capability backend ready");
                    }

                    if refused.is_empty() {
                        Ok(ScanEnd::Published)
                    } else {
                        Err(crate::Error::Config(format!(
                            "{} capabilit{} rejected by the account admission gate: {}",
                            refused.len(),
                            if refused.len() == 1 { "y" } else { "ies" },
                            refused.join("; ")
                        )))
                    }
                }
            };

            if accounts_configured {
                // Completed before serving, and its refusals are FATAL: an
                // invalid `auth.account` binding present at boot fails startup
                // rather than being logged behind a listener that is already
                // answering. A missing optional directory is still benign. The
                // owner's loop with a bound of five attempts: a panic or a
                // discarded attempt is retried inside it, and startup fails with
                // the lock named when the attempts are spent.
                super::startup_owner::own_startup(
                    &cap_backend,
                    shutdown_tx.subscribe(),
                    super::startup_owner::Bound::Attempts(5),
                    scan,
                )
                .await?;
                info!("Capability scan completed before serving (accounts.descriptors configured)");
            } else {
                let (owned, shutdown) = (Arc::clone(&cap_backend), shutdown_tx.subscribe());
                tokio::spawn(async move {
                    if let Err(error) = super::startup_owner::own_startup(
                        &owned,
                        shutdown,
                        super::startup_owner::Bound::Forever,
                        scan,
                    )
                    .await
                    {
                        warn!(error = %error, "Capability scan reported refusals");
                    }
                });
            }

            cap_backend.spawn_listing_watch(Arc::clone(&self.backends), shutdown_tx.subscribe());
            // Start file watcher for hot-reload
            #[allow(
                clippy::disallowed_methods,
                reason = "Lifecycle: gateway startup, wiring or shutdown; no caller request"
            )]
            match CapabilityWatcher::start(
                Arc::clone(&cap_backend),
                shutdown_tx.subscribe(),
                Some(self.backends.catalogue_hook()),
            ) {
                Ok(w) => {
                    info!("Capability hot-reload enabled");
                    Some(w)
                }
                Err(e) => {
                    warn!(error = %e, "Failed to start capability watcher, hot-reload disabled");
                    None
                }
            }
        } else {
            None
        };
        Ok(step)
    }

    pub(super) fn start_key_server(
        &self,
        shutdown_tx: &tokio::sync::broadcast::Sender<()>,
        data_dir: &std::path::Path,
        audit_log: Option<&Arc<crate::security::TransparencyLogger>>,
    ) -> Result<Option<Arc<KeyServer>>> {
        let step = if self.config.key_server.enabled {
            // Before any key is read or created: a build whose email
            // normalization differs would hash every address differently.
            crate::key_server::email_hash::self_check().map_err(crate::Error::ConfigValidation)?;
            let mut ks_config = self.config.key_server.clone();
            // Resolve admin token (expand env:VAR_NAME)
            ks_config.admin_token = ks_config.resolve_admin_token(self.env.startup())?;

            // The audit log is where a lost email-hash key leaves its trace:
            // without it a missing key file would be replaced silently.
            let Some(audit_log) = audit_log else {
                return Err(crate::Error::Config(
                    "key_server.enabled needs the audit log: set \
                     security.transparency_log.enabled: true with a writable path (the \
                     log records the email-hash key, so a lost key file is refused, never \
                     replaced silently)"
                        .to_owned(),
                ));
            };
            let mut configured = ks_config.resolve_audit_email_hmac(self.env.startup())?;
            let log_path = audit_log.path();
            let email_key = crate::key_server::email_hmac_store::resolve(
                data_dir,
                configured.as_deref(),
                || crate::key_server::email_hmac_store::history_in(&log_path),
                |key_id| crate::key_server::email_hmac_store::record_creation(audit_log, key_id),
            );
            // The resolved secret text is no longer needed once decoded.
            if let Some(text) = configured.as_mut() {
                zeroize::Zeroize::zeroize(text);
            }
            let email_key = email_key.map_err(crate::Error::ConfigValidation)?;

            let cleanup_interval = std::time::Duration::from_secs(ks_config.cleanup_interval_secs);
            let ks = Arc::new(
                KeyServer::with_reserved_clients(
                    ks_config,
                    Arc::new(email_key),
                    ReservedClients::from_accounts(self.config.accounts.as_ref()),
                )
                .with_issuance_log(Arc::clone(audit_log)),
            );

            spawn_reaper(
                Arc::clone(&ks.store),
                cleanup_interval,
                shutdown_tx.subscribe(),
            );

            info!(
                token_ttl_secs = self.config.key_server.token_ttl_secs,
                providers = self.config.key_server.oidc.len(),
                policies = self.config.key_server.policies.len(),
                "Key server enabled"
            );
            Some(ks)
        } else {
            None
        };
        Ok(step)
    }

    pub(super) fn webhook_routes(
        &self,
        webhook_registry: &Arc<parking_lot::RwLock<WebhookRegistry>>,
        multiplexer: &Arc<NotificationMultiplexer>,
    ) -> Option<axum::Router<()>> {
        if self.config.webhooks.enabled {
            info!(
                enabled = true,
                base_path = %self.config.webhooks.base_path,
                "Webhook receiver enabled"
            );
            Some(WebhookRegistry::create_dynamic_routes(
                Arc::clone(webhook_registry),
                Arc::clone(multiplexer),
            ))
        } else {
            None
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the watcher's parts, each owned by a different start step; forwarded as one"
    )]
    pub(super) fn start_config_watcher(
        &self,
        live_config: &Arc<LiveConfig>,
        identity_grant_sink: Option<Arc<IdentityGrantSink>>,
        capabilities: Option<Arc<crate::capability::CapabilityBackend>>,
        shutdown_tx: &tokio::sync::broadcast::Sender<()>,
        warmer: &WarmerGuard,
        surfaced: crate::config_reload::SurfacedHook,
        reporting: crate::config_reload::refusals::ReloadReporting,
    ) -> Option<ConfigWatcher> {
        #[cfg(test)]
        if self.test_seams.no_config_watcher {
            return None;
        }
        if let Some(path) = self.reload_path() {
            match ConfigWatcher::start_with_hook(
                path.clone(),
                Arc::clone(live_config),
                Arc::clone(&self.backends),
                &self.config,
                Arc::clone(&self.env),
                identity_grant_sink,
                capabilities,
                shutdown_tx.subscribe(),
                Some(warmer.hook()),
                Some(surfaced),
                reporting,
            ) {
                Ok(w) => {
                    info!(path = %path.display(), "Config hot-reload enabled");
                    Some(w)
                }
                Err(e) => {
                    warn!(error = %e, "Failed to start config watcher, hot-reload disabled");
                    None
                }
            }
        } else {
            None
        }
    }

    pub(super) fn generate_gateway_key_pair() -> GatewayKeyPair {
        match GatewayKeyPair::generate() {
            Ok(kp) => {
                info!(kid = %kp.key_info().kid, "Gateway RSA key pair generated (JWKS available at /.well-known/jwks.json)");
                kp
            }
            Err(e) => {
                warn!(error = %e, "Failed to generate gateway RSA key pair; JWKS will be empty");
                // Fallback: return a trivially unusable key pair that won't block startup.
                // This path should not occur on any normal platform.
                GatewayKeyPair::generate().unwrap_or_else(|_| {
                    // Last resort: produce a dummy pair (panics on catastrophic failure).
                    GatewayKeyPair::generate().expect("RSA key pair generation failed twice")
                })
            }
        }
    }

    pub(super) fn managed_recovery_adapters(&self) -> Vec<String> {
        #[allow(
            clippy::disallowed_methods,
            reason = "Lifecycle: gateway startup, wiring or shutdown; no caller request"
        )]
        self.config
            .tasks
            .recovery_adapters
            .iter()
            .filter(|name| self.backends.get(name).is_some())
            .cloned()
            .collect()
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "run_steps_pin_tests.rs"]
mod run_steps_pin_tests;
