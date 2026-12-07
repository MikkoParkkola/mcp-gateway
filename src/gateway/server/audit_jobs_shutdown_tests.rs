// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D2.5 at the gateway: `run`'s shutdown waits for every record write handed
//! off by a request that no longer awaits it, both one dropped at the
//! listener's deadline and one handed off by a request still finishing after
//! the listener returned.
//!
//! A `/mcp` request is parked at its commit (after its record was built,
//! before it is written), so only its drop at the deadline can write the
//! record (job A). The row also holds one in-flight permit, a request still
//! finishing; as the in-flight drain starts, the row hands off job B and lets
//! the permit go. Every handed-off write is held at a gate the row opens only
//! when a drain reports a job open. Drained in order, the one audit drain sees
//! both jobs; drained before the in-flight requests (the wrong order), it sees
//! only A and returns before B is handed off.
//!
//! The hand-off runs from a hook inside the in-flight drain, never from a
//! timer, so the row also fails if that drain is skipped or runs after the
//! audit drain. The drain's window is what is left of the stop budget: the drains' end
//! minus now, so at most the 150 ms between the listener's end and the
//! drains' end (the post-listener reserve less the last save's slice), less
//! whatever the listener's return and the saves took. A runner that has
//! fallen behind reaches the drain with a window of 0, and the drain returns
//! on its first look. A row that waited for the drain with a timer of its own
//! then got no turn inside it, and the audit drain saw only A. The audit
//! drain's window is real time too, so the plain row gives it a fixed window
//! through a test seam and checks every run that the writes ended inside it;
//! the stalled row keeps the exhausted budget and claims only the order.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The shared run-level config, with the smallest stop a listener grace fits
/// in (so the parked request is dropped at that grace's deadline, not by the
/// row) and its audit log at `log`.
fn config(dir: &std::path::Path, log: &std::path::Path) -> crate::config::Config {
    let mut config = super::super::http_test_config::http_test_config(dir);
    config.server.shutdown_timeout = Duration::from_secs(14);
    config.security.transparency_log.enabled = Some(true);
    config.security.transparency_log.path = log.display().to_string();
    config
}

/// A `gateway_invoke` of a backend no config names, in flight on its own
/// task: it is dispatched, fails, and its one invocation record is built and
/// held for the commit. The task ends when the gateway drops the request.
fn invoke_in_flight(port: u16) -> tokio::task::JoinHandle<()> {
    let call = serde_json::json!({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "gateway_invoke",
                   "arguments": {"server": "ghost", "tool": "t", "arguments": {}}}
    });
    tokio::spawn(async move {
        let _ = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .header("accept", "application/json, text/event-stream")
            .json(&call)
            .send()
            .await;
    })
}

/// How the runner behaves once the stop is triggered.
#[derive(Clone, Copy)]
enum Runner {
    /// As fast as it happens to be, with the audit drain given
    /// [`AUDIT_WINDOW`] whatever the budget left.
    AsIs,
    /// Fallen behind: the one runtime thread is blocked from the stop's first
    /// checkpoint, just after the budget starts, until past the drains' end.
    Stalled,
}

/// The plain row's audit-drain window: far past any write's time, so the
/// drain waits for the writes, never for the clock.
const AUDIT_WINDOW: Duration = Duration::from_secs(30);

/// The log line `run` writes on the runtime thread as the stop's first
/// checkpoint starts, right after the budget's start is fixed.
const BUDGET_STARTED: &str = "stop checkpoint pass=1 started";

/// A log writer that blocks the thread writing [`BUDGET_STARTED`] for longer
/// than the listener grace (1.1 s) and the drains' end (1.25 s). Lines go to
/// the test's output, so the drain's 0 window shows with `--nocapture`.
struct StallAtBudgetStart;

impl std::io::Write for StallAtBudgetStart {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(bytes);
        if line.contains(BUDGET_STARTED) {
            std::thread::sleep(Duration::from_millis(1_500));
        }
        print!("{line}");
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_record_handed_off_at_the_listener_deadline_lands_before_shutdown_ends() {
    Box::pin(handed_off_at_the_deadline(Runner::AsIs)).await;
}

// One runtime thread: the stall's subscriber is thread-local, and the
// checkpoint task that logs `BUDGET_STARTED` runs on that same thread.
#[tokio::test(flavor = "current_thread")]
async fn a_runner_fallen_behind_still_drains_the_late_hand_off_first() {
    Box::pin(handed_off_at_the_deadline(Runner::Stalled)).await;
}

async fn handed_off_at_the_deadline(runner: Runner) {
    let _stall = stall_subscriber(runner);
    let minute = Duration::from_secs(60);
    let dir = crate::test_dir_keep::kept_tempdir();
    let log = dir.path().join("audit.log");
    let mut gateway = super::super::Gateway::new(config(dir.path(), &log))
        .await
        .expect("gateway")
        .with_data_dir(dir.path().to_path_buf());
    let bound = gateway.bound_port_for_test();
    let jobs = gateway.audit_jobs_for_test();
    let inflight = gateway.inflight_for_test();
    let trigger = gateway.shutdown_trigger_for_test();
    let mut server = tokio::spawn(async move { Box::pin(gateway.run()).await });
    let port = tokio::time::timeout(minute, bound)
        .await
        .expect("the gateway binds")
        .expect("the gateway reports its port");
    let jobs = jobs.await.expect("run hands over its audit jobs");
    let inflight = inflight.await.expect("run hands over its in-flight gate");
    jobs.seams.hold_commit.store(true, Ordering::SeqCst);
    jobs.seams.gate_jobs.store(true, Ordering::SeqCst);
    if let Runner::AsIs = runner {
        *jobs.seams.drain_window.lock().expect("drain window") = Some(AUDIT_WINDOW);
    }

    // What the still-finishing request holds, taken by the drain's hook; and
    // the window the in-flight drain was given, set as the hook runs.
    let finishing: Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>> = Arc::default();
    let inflight_window: Arc<Mutex<Option<Duration>>> = Arc::default();
    let job_b = Arc::new(AtomicBool::new(false));
    let _hook = {
        let finishing = Arc::clone(&finishing);
        let window_seen = Arc::clone(&inflight_window);
        let landed = Arc::clone(&job_b);
        let jobs = Arc::clone(&jobs);
        super::on_inflight_drain_for_test(&inflight, move |window| {
            *window_seen.lock().expect("window") = Some(window);
            let permit = finishing.lock().expect("finishing").take();
            jobs.spawn(async move { landed.store(true, Ordering::SeqCst) });
            drop(permit);
        })
    };

    let client = invoke_in_flight(port);
    tokio::time::timeout(minute, jobs.seams.parked.notified())
        .await
        .expect("the request reaches its commit");
    let permit = Arc::clone(&inflight)
        .acquire_owned()
        .await
        .expect("the gate is open before shutdown");
    *finishing.lock().expect("finishing") = Some(permit);
    trigger.send(()).expect("run still holds the trigger");

    let ended = until_run_returns(&jobs, &mut server).await;
    assert!(ended.is_ok(), "a graceful shutdown returns Ok: {ended:?}");
    let inflight_window = inflight_window
        .lock()
        .expect("window")
        .expect("the in-flight drain ran, and its hook with it");
    let drains = jobs.seams.drains.lock().expect("drains").clone();
    assert_eq!(
        drains.iter().map(|drain| drain.open).collect::<Vec<_>>(),
        vec![2],
        "one audit drain, after the in-flight one, with both handed-off jobs open"
    );
    let audit = drains[0];
    let audit_window = audit.window;
    if let Runner::Stalled = runner {
        // The case under test: both drains reached with nothing left.
        assert_eq!(
            (inflight_window, audit_window),
            (Duration::ZERO, Duration::ZERO),
            "a runner fallen behind leaves both drains a 0 window"
        );
    }
    if audit_window.is_zero() {
        // A 0 audit window waits for nothing, so the writes may still be
        // running as `run` returns: only the order above is claimed, and only
        // the stalled row may end here.
        assert!(
            matches!(runner, Runner::Stalled),
            "the audit drain had no window: completion never checked"
        );
        eprintln!("completion skipped, audit window 0");
        client.abort();
        return;
    }
    eprintln!(
        "completion checked, audit window {} ms",
        audit_window.as_millis()
    );
    assert_completion(audit, &job_b, &log);
    client.abort();
}

/// For the stalled row, a subscriber whose writer blocks at [`BUDGET_STARTED`];
/// held for the row's length.
fn stall_subscriber(runner: Runner) -> Option<tracing::subscriber::DefaultGuard> {
    match runner {
        Runner::AsIs => None,
        Runner::Stalled => {
            crate::test_log_capture::keep_interest_open();
            Some(tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_max_level(tracing::Level::INFO)
                    .with_writer(|| StallAtBudgetStart)
                    .finish(),
            ))
        }
    }
}

/// Open the job gate as each drain reports a job open, until `run` returns
/// (within a minute of the trigger); its result.
async fn until_run_returns<T>(
    jobs: &crate::gateway::meta_mcp::invoke::audit_owner::AuditJobs,
    server: &mut tokio::task::JoinHandle<T>,
) -> T {
    let ended = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            tokio::select! {
                () = jobs.seams.draining.notified() => {
                    let open = jobs
                        .seams
                        .drains
                        .lock()
                        .expect("drains")
                        .last()
                        .map(|drain| drain.open);
                    if open.is_some_and(|open| open > 0) {
                        jobs.seams.open_gate();
                    }
                }
                ended = &mut *server => break ended,
            }
        }
    })
    .await
    .expect("run returns within a minute of the trigger");
    ended.expect("run does not panic")
}

/// The writes ended inside the audit drain, and both landed.
fn assert_completion(
    audit: crate::gateway::meta_mcp::invoke::audit_owner::DrainRecord,
    job_b: &AtomicBool,
    log: &std::path::Path,
) {
    // Read from the drain itself, not after `run`: no write that ended later
    // can stand in for one the drain waited for.
    assert_eq!(
        audit.left,
        Some(0),
        "every handed-off write ended inside the audit drain"
    );
    assert!(
        job_b.load(Ordering::SeqCst),
        "the late hand-off landed before run returned"
    );
    let records: Vec<serde_json::Value> = std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|entry: &serde_json::Value| entry.get("request_hash").is_some())
        .collect();
    assert!(
        records.iter().any(|record| record["server"] == "ghost"),
        "the handed-off record landed before run returned: {records:?}"
    );
}

/// A row that ends before its drain leaves no hook behind: a later drain on a
/// gate at the same address (here, the same gate) runs nothing, while another
/// gate's hook still runs.
#[test]
fn a_hook_dropped_before_its_drain_never_runs() {
    let (gate, other) = (
        Arc::new(tokio::sync::Semaphore::new(1)),
        Arc::new(tokio::sync::Semaphore::new(1)),
    );
    let (ran, other_ran) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (seen, other_seen) = (Arc::clone(&ran), Arc::clone(&other_ran));
    let guard = super::on_inflight_drain_for_test(&gate, move |_: Duration| {
        seen.store(true, Ordering::SeqCst);
    });
    let _other = super::on_inflight_drain_for_test(&other, move |_: Duration| {
        other_seen.store(true, Ordering::SeqCst);
    });
    drop(guard);
    super::run_inflight_drain_hook(&gate, Duration::ZERO);
    super::run_inflight_drain_hook(&other, Duration::ZERO);
    assert!(
        !ran.load(Ordering::SeqCst),
        "a dropped guard's hook ran in a later drain"
    );
    assert!(
        other_ran.load(Ordering::SeqCst),
        "dropping one guard removed another gate's hook"
    );
}
