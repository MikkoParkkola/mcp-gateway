// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D2.5: graceful shutdown waits for the record writes handed off dropped
//! requests, within its bound, and reports one still open past it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use super::AuditJobs;

/// A handed-off job held at `gate`; it sets `landed` once let through.
fn held_job(jobs: &Arc<AuditJobs>) -> (Arc<Notify>, Arc<AtomicBool>) {
    let (gate, landed) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
    let (held, done) = (Arc::clone(&gate), Arc::clone(&landed));
    Arc::clone(jobs).spawn(async move {
        held.notified().await;
        done.store(true, Ordering::SeqCst);
    });
    (gate, landed)
}

/// A job still appending when the drain starts is waited for: the drain
/// ends only after it lands, and reports none open.
#[tokio::test]
async fn d2_5_shutdown_waits_for_a_handed_off_record_within_its_bound() {
    let jobs = Arc::new(AuditJobs::default());
    let (gate, landed) = held_job(&jobs);
    // Let go only once the drain has started with the job open.
    let draining = Arc::clone(&jobs);
    let release = tokio::spawn(async move {
        draining.seams.draining.notified().await;
        gate.notify_one();
    });
    let open = jobs.drain(Duration::from_secs(30)).await;
    assert_eq!(open, 0, "the drain ended with the job open");
    assert!(
        landed.load(Ordering::SeqCst),
        "the drain ended before the job landed"
    );
    release.await.expect("the release task joins");
}

/// A job past the bound is reported, not dropped silently: the drain waits
/// its whole bound, then names one job open.
#[tokio::test]
async fn d2_5_a_job_past_the_bound_is_reported() {
    let jobs = Arc::new(AuditJobs::default());
    let (_gate, landed) = held_job(&jobs);
    // limit-under-test (fires-only): the held job never ends, so this bound always runs out; the row asserts only that the drain waited it whole
    let bound = Duration::from_millis(100);
    let started = Instant::now();
    let open = jobs.drain(bound).await;
    assert!(
        started.elapsed() >= bound,
        "the drain gave up before its bound"
    );
    assert_eq!(open, 1, "the overdue job was not reported");
    assert!(
        !landed.load(Ordering::SeqCst),
        "premise: the job is still held"
    );
}

/// A job that panics still ends: the drain does not wait for it forever.
#[tokio::test]
async fn d2_5_a_panicking_job_still_ends() {
    let jobs = Arc::new(AuditJobs::default());
    Arc::clone(&jobs).spawn(async { panic!("the write failed hard") });
    assert_eq!(jobs.drain(Duration::from_secs(30)).await, 0);
}

/// With no log, a held record has nothing to append: its commit settles it
/// with no audit job and no channel, as before records were held. Otherwise
/// every `/mcp` call would pay for one.
#[tokio::test]
async fn a_commit_with_no_log_spawns_no_audit_job() {
    let unlogged = Arc::new(crate::gateway::meta_mcp::MetaMcp::new(Arc::new(
        crate::backend::BackendRegistry::new(),
    )));
    super::owned(Arc::clone(&unlogged), async {
        super::fixture::hold_record_for_test(&unlogged, "unlogged").await;
        super::commit(None)
            .await
            .expect("nothing can fail with no log");
    })
    .await;
    assert_eq!(
        unlogged.audit_jobs.seams.spawned.load(Ordering::SeqCst),
        0,
        "a record with nothing to append was handed to a job"
    );
}

/// The line a write handed off after the shutdown drain must leave: no drain
/// counts it again, so it may never be written.
const LATE: &str = "handed off after the shutdown audit drain";

/// Run `rows` on a current-thread runtime under a WARN+ capture of this
/// thread's log: the jobs it spawns log into the same capture.
fn logged(rows: impl std::future::Future<Output = ()>) -> String {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    crate::test_log_capture::capture_warnings(|| runtime.block_on(rows)).1
}

/// D2.5: a write handed off once the drain has returned is named in the log,
/// never lost silently. Sync point: the drain's return; the spawn follows it
/// in the same task.
#[test]
fn d2_5_a_write_handed_off_after_the_drain_is_logged() {
    let log = logged(async {
        let jobs = Arc::new(AuditJobs::default());
        assert_eq!(jobs.drain(Duration::ZERO).await, 0, "premise: none open");
        let ran = Arc::new(Notify::new());
        let signal = Arc::clone(&ran);
        Arc::clone(&jobs).spawn(async move { signal.notify_one() });
        // Best effort: the late job still runs; a log-and-drop fails here.
        tokio::time::timeout(Duration::from_secs(30), ran.notified())
            .await
            .expect("the late job ran after its line");
    });
    assert!(log.contains(LATE), "a late hand-off left no line: {log}");
}

/// A write handed off while the drain still waits is one the drain awaits:
/// it lands, and no late line is logged for it. Hook: the drain's `draining`
/// notice, sent once it has started with one job held open.
#[test]
fn d2_5_a_write_handed_off_during_the_drain_is_awaited_not_flagged() {
    let log = logged(async {
        let jobs = Arc::new(AuditJobs::default());
        let (gate, _) = held_job(&jobs);
        let second = Arc::new(AtomicBool::new(false));
        let (during, wrote) = (Arc::clone(&jobs), Arc::clone(&second));
        let midway = tokio::spawn(async move {
            during.seams.draining.notified().await;
            Arc::clone(&during).spawn(async move { wrote.store(true, Ordering::SeqCst) });
            gate.notify_one();
        });
        assert_eq!(jobs.drain(Duration::from_secs(30)).await, 0);
        assert!(
            second.load(Ordering::SeqCst),
            "the drain ended before the second write"
        );
        midway.await.expect("the hook task joins");
    });
    assert!(
        !log.contains(LATE),
        "a write the drain awaited was flagged late: {log}"
    );
}

/// The one interleaving the sidecar argues: a write handed off after the
/// drain stored `drained` but before it read its last count. That spawn sees
/// the flag and logs its line, and the drain's count still includes it (the
/// job is held, so it cannot end first). Hook: `hold_after_store` parks the
/// drain at exactly that point. Mutants: the drain reading its count before
/// it stores the flag, or the spawn skipping the flag check, leave no line.
#[test]
fn d2_5_a_write_handed_off_between_the_drains_store_and_load_is_logged() {
    let log = logged(async {
        let jobs = Arc::new(AuditJobs::default());
        jobs.seams.hold_after_store.store(true, Ordering::SeqCst);
        let parked = Arc::clone(&jobs);
        let between = tokio::spawn(async move {
            parked.seams.between_store_and_load.notified().await;
            let late = held_job(&parked);
            parked.seams.resume_load.notify_one();
            late
        });
        let counted = jobs.drain(Duration::ZERO).await;
        let (gate, _) = between.await.expect("the hook task joins");
        gate.notify_one();
        assert_eq!(counted, 1, "the drain's last read missed the held late job");
    });
    assert!(
        log.contains(LATE),
        "a write between the store and the load left no line: {log}"
    );
}

/// D2.3: a request cancelled while its commit awaits one record's write still
/// lands every record it held, once: every write is handed off before any is
/// awaited.
#[tokio::test]
async fn d2_3_a_commit_cancelled_mid_write_lands_every_record() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (meta, _, path) = super::fixture::logged_meta_for_test(
        dir.path(),
        "d2-3-cancel",
        crate::security::audit::AuditFailurePolicy::BestEffort,
    );
    let meta = Arc::new(meta);
    meta.audit_jobs
        .seams
        .gate_jobs
        .store(true, Ordering::SeqCst);
    super::owned(Arc::clone(&meta), async {
        for trace in ["d2-3-one", "d2-3-two"] {
            super::fixture::hold_record_for_test(&meta, trace).await;
        }
        // The commit's first await is a held write; the request then goes away.
        let commit = super::commit(None);
        tokio::pin!(commit);
        tokio::select! {
            biased;
            _ = &mut commit => panic!("the commit ended past a held write"),
            () = tokio::task::yield_now() => {}
        }
    })
    .await;
    meta.audit_jobs.seams.open_gate();
    assert_eq!(meta.audit_jobs.drain(Duration::from_secs(30)).await, 0);
    let landed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("\"request_hash\""))
        .count();
    assert_eq!(landed, 2, "every held record landed, once");
}

/// D2.1: the scan's refusal is the call's audit input, even for a target
/// already withheld (here a missing backend, -32001): the record carries the
/// firewall's -32600, and the call counts once, blocked, as a firewall catch.
#[tokio::test]
async fn d2_1_a_withheld_call_whose_answer_the_scan_refuses_records_the_firewall_code() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (meta, _, path) = super::fixture::logged_meta_for_test(
        dir.path(),
        "withheld-then-refused",
        crate::security::audit::AuditFailurePolicy::BestEffort,
    );
    let store = Arc::new(crate::counters::CounterStore::new(
        crate::clock::unix_secs().expect("a readable clock"),
    ));
    meta.set_counters(Arc::clone(&store));
    let meta = Arc::new(meta);
    // The route stage's refusal of the target, kept with the check that made
    // it, as a withheld target's is.
    let withheld_then_refused = super::owned(Arc::clone(&meta), async {
        crate::gateway::meta_mcp::visible::memo::note_denial_code(
            "ghost",
            "t",
            -32001,
            Some((
                crate::security::decision_record::DecisionKind::NotFound,
                None,
            )),
        );
        let mut notes = super::super::audit::DispatchNotes::default();
        notes.mark_not_found();
        let ghost = serde_json::json!({"server": "ghost", "tool": "t", "arguments": {}});
        let caller = crate::gateway::meta_mcp::anonymous_caller();
        let answered = Ok(serde_json::json!({"content": []}));
        let held = meta.audit_invocation(&ghost, None, &caller, "ghost", answered, notes, None);
        held.await.expect("held for the commit");
        super::answer_refused();
        super::commit(None).await.expect("the record is written");
    });
    crate::gateway::meta_mcp::visible::memo::with_visibility_memo(withheld_then_refused).await;
    let text = std::fs::read_to_string(&path).expect("the log reads");
    let record: serde_json::Value = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .find(|entry: &serde_json::Value| entry.get("request_hash").is_some())
        .unwrap_or_else(|| panic!("an invocation record: {text}"));
    assert_eq!(
        (record["outcome"].clone(), record["error_code"].clone()),
        (serde_json::json!("denied"), serde_json::json!(-32600)),
        "{record}"
    );
    // A refused answer keeps no success hash; the decision still names the
    // check that refused first.
    assert!(record["response_hash"].is_null(), "{record}");
    assert_eq!(record["decision"]["kind"], "not_found", "{record}");
    // Calls, blocks, errors, firewall catches, cache hits.
    assert_eq!(
        crate::counters::test_totals::totals(&store),
        [1, 1, 0, 1, 0]
    );
}
