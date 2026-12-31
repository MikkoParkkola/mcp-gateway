// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an in-process test may set on a [`super::Gateway`] before `run`:
//! where its data lives, a channel for the port it binds, and a trigger for
//! the graceful shutdown a signal starts in production.

use std::path::PathBuf;

use tokio::sync::oneshot;

#[cfg(test)]
thread_local! {
    /// The data directory constructions on this thread start with, set by
    /// [`data_dir_for_constructions`].
    static CONSTRUCTION_DATA_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// While the returned guard lives, every gateway built on this thread starts
/// with `dir` as its data directory. Construction resolves the record key
/// there, so a test that reads the key back from its own folder sets this
/// before building; `with_data_dir` after the build comes too late for it.
#[cfg(test)]
#[must_use = "the folder applies only while the guard lives; bind it with let"]
pub(super) fn data_dir_for_constructions(dir: PathBuf) -> ConstructionDataDir {
    let previous = CONSTRUCTION_DATA_DIR.with(|slot| slot.borrow_mut().replace(dir));
    ConstructionDataDir { previous }
}

/// Puts back the construction data directory that was set before it, so guards nest and a
/// later test on the same thread starts from what it found.
#[cfg(test)]
pub(super) struct ConstructionDataDir {
    previous: Option<PathBuf>,
}

#[cfg(test)]
impl Drop for ConstructionDataDir {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CONSTRUCTION_DATA_DIR.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[derive(Default)]
pub(super) struct TestSeams {
    /// The test's tempdir (`with_data_dir`); `None` is the standard one.
    pub(super) data_dir: Option<PathBuf>,
    bound_port: Option<oneshot::Sender<u16>>,
    /// Starts the graceful shutdown as Ctrl+C or SIGTERM would (MIK-8156).
    /// A mutex because `run_stdio_on` takes it through `&self` (MIK-8364).
    #[cfg(test)]
    shutdown: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
    /// A separate signal after the stdio read loop ends.
    #[cfg(test)]
    hurry: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
    /// Parent identity injected into this gateway's orphan watch only.
    #[cfg(test)]
    pub(super) parent_pid: Option<std::sync::Arc<dyn Fn() -> i32 + Send + Sync>>,
    /// Receives `run`'s in-flight request gate, so a test can hold a request
    /// open across the drain (MIK-8156).
    #[cfg(test)]
    inflight: Option<oneshot::Sender<std::sync::Arc<tokio::sync::Semaphore>>>,
    /// Receives `run`'s audit jobs, so a test can hold one across the drain
    /// (D2.5).
    #[cfg(test)]
    audit_jobs: Option<
        oneshot::Sender<std::sync::Arc<crate::gateway::meta_mcp::invoke::audit_owner::AuditJobs>>,
    >,
    /// Receives a subscription to `run`'s shutdown broadcast, made where the
    /// channel is created, so no signal can precede it.
    #[cfg(test)]
    shutdown_rx: Option<oneshot::Sender<tokio::sync::broadcast::Receiver<()>>>,
    /// Receives the serving session's Meta-MCP (stdio or HTTP), so a test can
    /// read the continuation table that session holds (MIK-8176) or drive its
    /// reload context. A mutex because
    /// `run_stdio_on` reports it through `&self`.
    #[cfg(test)]
    meta_mcp: std::sync::Mutex<
        Option<oneshot::Sender<std::sync::Arc<crate::gateway::meta_mcp::MetaMcp>>>,
    >,
    /// The stdio telemetry saver's interval (MIK-8364); `None` is the
    /// production one. A row sets it long, so no tick lands mid-row.
    #[cfg(test)]
    telemetry_save_every: Option<std::time::Duration>,
    /// The HTTP window saver's checkpoint interval (MIK-7211); `None` is the
    /// production one. A row sets it long, so only the open and the final
    /// write touch the window file mid-row.
    #[cfg(test)]
    window_save_every: Option<std::time::Duration>,
    /// The test that built this gateway (its thread's name), so a late write
    /// by the HTTP window saver, which starts on a runtime worker, names it.
    #[cfg(test)]
    spawner: Option<String>,
    /// A pause at the start of this gateway's stdio dispatches, before the
    /// request is observed (MIK-8364 drain-window row). Per gateway, so no
    /// other session in the test binary stops on it.
    #[cfg(test)]
    pub(super) stdio_dispatch_hold: std::sync::Arc<crate::test_pause::Slot>,
    /// Holds post-drain cleanup after the reply drain has completed.
    #[cfg(test)]
    pub(super) stdio_before_backends_hold: crate::test_pause::Slot,
    /// Notified when this gateway's stdio read loop has stopped and the
    /// drain begins (MIK-8364 drain-window row).
    #[cfg(test)]
    pub(super) stdio_drain_started: std::sync::Arc<tokio::sync::Notify>,
    /// Copied onto the capability backend as `start_capability_watcher`
    /// builds it, before its startup scan is spawned: that scan then panics
    /// once its roots are installed and before it publishes, so a row can
    /// prove the owner retries it.
    #[cfg(test)]
    pub(super) capability_scan_panics: std::sync::atomic::AtomicBool,
    /// `run` starts no config file watcher, so a row's explicit reload is
    /// the only one.
    #[cfg(test)]
    pub(super) no_config_watcher: bool,
}

impl TestSeams {
    pub(super) fn data_dir(&self) -> PathBuf {
        self.data_dir
            .clone()
            .unwrap_or_else(super::persistence::standard_data_dir)
    }

    /// Send the port `listener` holds to the test that asked for it.
    pub(super) fn report_bound_port(&mut self, listener: &tokio::net::TcpListener) {
        if let (Some(sender), Ok(bound)) = (self.bound_port.take(), listener.local_addr()) {
            // A test that stopped waiting has dropped its receiver; nothing to do.
            sender.send(bound.port()).ok();
        }
    }

    /// The stdio telemetry saver's interval a test set, if any (MIK-8364).
    #[cfg(test)]
    pub(super) fn telemetry_save_every(&self) -> Option<std::time::Duration> {
        self.telemetry_save_every
    }

    /// Seams for a gateway built on this thread: in a test, a late write
    /// is attributed to this thread's (the test's) name.
    pub(super) fn new() -> Self {
        #[allow(unused_mut)]
        let mut seams = Self::default();
        #[cfg(test)]
        {
            seams.spawner = std::thread::current().name().map(str::to_owned);
            seams.data_dir = CONSTRUCTION_DATA_DIR.with(|dir| dir.borrow().clone());
        }
        seams
    }

    /// The test that built this gateway, for the window saver.
    #[cfg(test)]
    pub(super) fn spawner(&self) -> Option<String> {
        self.spawner.clone()
    }

    /// The HTTP window saver's interval a test set, if any (MIK-7211).
    #[cfg(test)]
    pub(super) fn window_save_every(&self) -> Option<std::time::Duration> {
        self.window_save_every
    }

    /// The test's shutdown trigger, taken once by `run`.
    #[cfg(test)]
    pub(super) fn take_shutdown_trigger(&self) -> Option<oneshot::Receiver<()>> {
        self.shutdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(super) fn take_hurry_trigger(&self) -> Option<oneshot::Receiver<()>> {
        self.hurry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Hand the serving session's Meta-MCP to the test that asked for it.
    #[cfg(test)]
    pub(super) fn report_meta_mcp(
        &self,
        meta_mcp: &std::sync::Arc<crate::gateway::meta_mcp::MetaMcp>,
    ) {
        let sender = self
            .meta_mcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(sender) = sender {
            sender.send(std::sync::Arc::clone(meta_mcp)).ok();
        }
    }

    /// Hand `run`'s in-flight request gate to the test that asked for it.
    #[cfg(test)]
    pub(super) fn report_inflight(&mut self, inflight: &std::sync::Arc<tokio::sync::Semaphore>) {
        if let Some(sender) = self.inflight.take() {
            sender.send(std::sync::Arc::clone(inflight)).ok();
        }
    }

    /// Hand a subscription to `run`'s shutdown broadcast to the test that asked.
    #[cfg(test)]
    pub(super) fn report_shutdown_rx(&mut self, tx: &tokio::sync::broadcast::Sender<()>) {
        if let Some(sender) = self.shutdown_rx.take() {
            sender.send(tx.subscribe()).ok();
        }
    }

    /// Hand `run`'s audit jobs to the test that asked for them.
    #[cfg(test)]
    pub(super) fn report_audit_jobs(
        &mut self,
        jobs: &std::sync::Arc<crate::gateway::meta_mcp::invoke::audit_owner::AuditJobs>,
    ) {
        if let Some(sender) = self.audit_jobs.take() {
            sender.send(std::sync::Arc::clone(jobs)).ok();
        }
    }
}

/// A hook a row hands the in-flight drain of one gateway's request gate.
#[cfg(test)]
type InflightDrainHook = Box<dyn FnOnce(std::time::Duration) + Send>;

/// The hooks rows set, each by the address of the request gate its drain
/// waits on (so parallel rows each reach only their own gateway's drain) and
/// a registration id (so a guard removes only its own entry).
#[cfg(test)]
static INFLIGHT_DRAIN_HOOKS: std::sync::Mutex<Vec<(usize, u64, InflightDrainHook)>> =
    std::sync::Mutex::new(Vec::new());

/// Removes its hook when dropped, if the drain has not taken it: a row that
/// ends before the drain cannot leave a hook for a later gateway whose gate
/// lands at the same address.
#[cfg(test)]
#[must_use = "the hook is removed when the guard drops; bind it for the row's length"]
pub(super) struct InflightDrainHookGuard(u64);

#[cfg(test)]
impl Drop for InflightDrainHookGuard {
    fn drop(&mut self) {
        INFLIGHT_DRAIN_HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, id, _)| *id != self.0);
    }
}

/// Run `hook` once, inside the in-flight drain that waits on `gate`, with the
/// window that drain was given, before it starts to wait; while the returned
/// guard lives.
#[cfg(test)]
pub(super) fn on_inflight_drain_for_test(
    gate: &std::sync::Arc<tokio::sync::Semaphore>,
    hook: impl FnOnce(std::time::Duration) + Send + 'static,
) -> InflightDrainHookGuard {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    INFLIGHT_DRAIN_HOOKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((hook_key(gate), id, Box::new(hook)));
    InflightDrainHookGuard(id)
}

/// The registry key of `gate`: its address, the same for register and lookup.
#[cfg(test)]
fn hook_key(gate: &tokio::sync::Semaphore) -> usize {
    std::ptr::from_ref(gate) as usize
}

/// Called by the in-flight drain: run the hook a row set for `gate`, if any.
#[cfg(test)]
pub(super) fn run_inflight_drain_hook(gate: &tokio::sync::Semaphore, window: std::time::Duration) {
    let key = hook_key(gate);
    let hook = {
        let mut hooks = INFLIGHT_DRAIN_HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks
            .iter()
            .position(|(at, _, _)| *at == key)
            .map(|found| hooks.swap_remove(found).2)
    };
    if let Some(hook) = hook {
        hook(window);
    }
}

/// `shutdown_signal`, also started by a test's trigger. Test builds only, so
/// the production signal handler is the unchanged `support::shutdown_signal`.
/// The handlers are installed when this is called, as in production.
#[cfg(test)]
pub(super) fn shutdown_signal_or_trigger(
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    trigger: Option<oneshot::Receiver<()>>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let on_trigger = shutdown_tx.clone();
    let signal = super::support::shutdown_signal(shutdown_tx);
    async move {
        tokio::select! {
            () = signal => {},
            () = async {
                match trigger {
                    // A dropped sender starts it too: the test is over either way.
                    Some(trigger) => {
                        trigger.await.ok();
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                on_trigger.send(()).ok();
            },
        }
    }
}

impl super::Gateway {
    /// [`Self::build_meta_mcp`], then the Meta-MCP's startup live config
    /// published, as `stdio_loop` builds and then publishes before its first
    /// line: same generation, auth, policy epoch and startup revision. A
    /// fixture that serves from the built Meta-MCP judges under that config,
    /// never under none. Production's own order is pinned by the boundary
    /// pin in `meta_mcp/boundary_pins/live_config.rs`, which skips tests.
    #[cfg(test)]
    pub(super) async fn build_meta_mcp_published(
        &self,
    ) -> crate::Result<super::build_meta::BuiltMetaMcp> {
        let built = self.build_meta_mcp().await?;
        let live_config = std::sync::Arc::new(
            crate::config_reload::LiveConfig::from_prepared(
                crate::config_reload::Generation::prepare_startup(
                    self.config.clone(),
                    std::sync::Arc::new(super::stdio_tasks::default_auth(
                        self.env.startup(),
                        std::sync::Arc::clone(&built.record_key),
                    )),
                ),
            )
            .with_policy_epoch(std::sync::Arc::clone(&built.meta_mcp.policy_epoch))
            .with_history(self.history_hook(&built.data_dir))
            .with_startup_revision(built.meta_mcp.record_key(), self.env.take_startup_inputs()),
        );
        built.meta_mcp.set_live_config(live_config);
        Ok(built)
    }

    /// The pause at the start of this gateway's stdio dispatches, and the
    /// notice that its drain has begun (MIK-8364).
    #[cfg(test)]
    pub(super) fn stdio_drain_seams_for_test(
        &self,
    ) -> (
        std::sync::Arc<crate::test_pause::Slot>,
        std::sync::Arc<tokio::sync::Notify>,
    ) {
        (
            std::sync::Arc::clone(&self.test_seams.stdio_dispatch_hold),
            std::sync::Arc::clone(&self.test_seams.stdio_drain_started),
        )
    }

    /// Run the stdio telemetry saver every `every` instead of the production
    /// interval (MIK-8364).
    #[cfg(test)]
    pub(super) fn with_telemetry_save_interval(mut self, every: std::time::Duration) -> Self {
        self.test_seams.telemetry_save_every = Some(every);
        self
    }

    /// Checkpoint the HTTP window every `every` instead of the production
    /// interval (MIK-7211).
    #[cfg(test)]
    pub(super) fn with_window_save_interval(mut self, every: std::time::Duration) -> Self {
        self.test_seams.window_save_every = Some(every);
        self
    }

    /// The port `run` binds, for a test that configured `server.port: 0`, so
    /// no port is picked and dropped before the gateway binds it (MIK-7984).
    pub(super) fn bound_port_for_test(&mut self) -> oneshot::Receiver<u16> {
        let (sender, receiver) = oneshot::channel();
        self.test_seams.bound_port = Some(sender);
        receiver
    }

    /// `run`'s in-flight request gate, sent once `run` builds it.
    #[cfg(test)]
    pub(super) fn inflight_for_test(
        &mut self,
    ) -> oneshot::Receiver<std::sync::Arc<tokio::sync::Semaphore>> {
        let (sender, receiver) = oneshot::channel();
        self.test_seams.inflight = Some(sender);
        receiver
    }

    /// A subscription to `run`'s shutdown broadcast, sent once `run` creates it.
    #[cfg(test)]
    pub(super) fn shutdown_rx_for_test(
        &mut self,
    ) -> oneshot::Receiver<tokio::sync::broadcast::Receiver<()>> {
        let (sender, receiver) = oneshot::channel();
        self.test_seams.shutdown_rx = Some(sender);
        receiver
    }

    /// `run`'s audit jobs, sent once `run` builds them.
    #[cfg(test)]
    pub(super) fn audit_jobs_for_test(
        &mut self,
    ) -> oneshot::Receiver<std::sync::Arc<crate::gateway::meta_mcp::invoke::audit_owner::AuditJobs>>
    {
        let (sender, receiver) = oneshot::channel();
        self.test_seams.audit_jobs = Some(sender);
        receiver
    }

    /// The serving session's Meta-MCP, sent once `run_stdio_on` or `run`
    /// builds it.
    #[cfg(test)]
    pub(super) fn meta_mcp_for_test(
        &mut self,
    ) -> oneshot::Receiver<std::sync::Arc<crate::gateway::meta_mcp::MetaMcp>> {
        let (sender, receiver) = oneshot::channel();
        *self
            .test_seams
            .meta_mcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
        receiver
    }

    /// The registry the constructor built, with whatever it registered.
    #[cfg(test)]
    pub(crate) fn backends_for_test(&self) -> std::sync::Arc<crate::backend::BackendRegistry> {
        std::sync::Arc::clone(&self.backends)
    }

    /// A trigger that starts `run`'s graceful shutdown, as a signal would.
    /// Sending, or dropping the sender, starts it.
    #[cfg(test)]
    pub(super) fn shutdown_trigger_for_test(&mut self) -> oneshot::Sender<()> {
        let (sender, receiver) = oneshot::channel();
        *self
            .test_seams
            .shutdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(receiver);
        sender
    }

    /// A second signal, consumed only after the stdio read loop has ended.
    #[cfg(all(test, unix))]
    pub(super) fn hurry_trigger_for_test(&mut self) -> oneshot::Sender<()> {
        let (sender, receiver) = oneshot::channel();
        *self
            .test_seams
            .hurry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(receiver);
        sender
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "shutdown_order_tests.rs"]
mod shutdown_order_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "listener_error_teardown_tests.rs"]
mod listener_error_teardown_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "audit_jobs_shutdown_tests.rs"]
mod audit_jobs_shutdown_tests;

#[cfg(tp4)]
#[cfg(all(test, feature = "cost-governance"))]
#[path = "http_stop_late_saves_tests.rs"]
mod http_stop_late_saves_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "counter_restart_tests.rs"]
mod counter_restart_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "heartbeat_start_tests.rs"]
mod heartbeat_start_tests;

#[cfg(tp4)]
#[cfg(all(test, feature = "webui"))]
#[path = "gateway_status_start_tests.rs"]
mod gateway_status_start_tests;

#[cfg(tp4)]
#[cfg(all(test, feature = "webui"))]
#[path = "health_start_tests.rs"]
mod health_start_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "sign_in_sweep_start_tests.rs"]
mod sign_in_sweep_start_tests;
