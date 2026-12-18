// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request that finishes while the HTTP stop drains in-flight requests is
//! still saved: the stop's last pass writes ranking and spend after BOTH
//! drains (the in-flight one and the audit one), so a ranking update and a cost
//! record made in the first, and one made by an audit job in the second, are on
//! disk when `run` returns.
//!
//! Limit: a checkpoint pass runs every second while the stop waits, each save
//! on its own thread. On a very loaded runner a save started just before a
//! record can write it itself, so the row could pass with the last pass
//! missing on a rare run. It cannot fail wrongly for that reason.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::super::Gateway;
use super::super::persistence::boot_cost_governance;
use crate::config::Config;
use crate::test_day::same_utc_day_async;

/// What the files in `dir` hold: the late request's ranking uses, the audit
/// job's ranking uses, and the day's spend. Before the first save the usage file
/// may not exist (`must_exist` false); any other read or parse error fails the
/// row, so an unreadable file is never taken for "nothing recorded".
fn on_disk(dir: &std::path::Path, config: &Config, must_exist: bool) -> (u64, u64, f64) {
    let ranker = crate::ranking::SearchRanker::new();
    match ranker.load(&dir.join("usage.json")) {
        Ok(()) => {}
        Err(error) if !must_exist && error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("usage.json could not be read: {error}"),
    }
    let (_, enforcer) = boot_cost_governance(&config.cost_governance, dir);
    let spend = enforcer
        .expect("governance is enabled")
        .snapshot()
        .global_daily_usd;
    (
        ranker.usage_count("late_server", "late_tool"),
        ranker.usage_count("audit_server", "audit_tool"),
        spend,
    )
}

#[tokio::test]
async fn a_ranking_update_and_a_cost_record_made_during_the_drain_are_on_disk_after_run() {
    let (ended, before, after) = Box::pin(same_utc_day_async(|| async {
        let dir = crate::test_dir_keep::kept_tempdir();
        let yaml = format!(
            "server:\n  host: 127.0.0.1\n  port: 0\nauth:\n  enabled: false\n\
             cost_governance:\n  enabled: true\n  budgets:\n    daily: 10.0\n\
             tasks:\n  store_dir: {}\n",
            dir.path().join("tasks").display()
        );
        let path = dir.path().join("gateway.yaml");
        crate::gateway::test_helpers::write_owner_only(&path, yaml).expect("write config");
        let config = Config::load(Some(&path)).expect("config loads");
        let mut gateway = Gateway::new(config.clone())
            .await
            .expect("gateway boots")
            .with_data_dir(dir.path().to_path_buf());
        let bound = gateway.bound_port_for_test();
        let gate = gateway.inflight_for_test();
        let meta_mcp = gateway.meta_mcp_for_test();
        let jobs = gateway.audit_jobs_for_test();
        let trigger = gateway.shutdown_trigger_for_test();
        let server = tokio::spawn(async move { Box::pin(gateway.run()).await });

        tokio::time::timeout(Duration::from_secs(60), bound)
            .await
            .expect("the gateway binds within a minute")
            .expect("the gateway reports the port it bound");
        let gate = gate.await.expect("run hands over its in-flight gate");
        let meta_mcp = meta_mcp.await.expect("run hands over its Meta-MCP");
        let jobs = jobs.await.expect("run hands over its audit jobs");
        // Audit jobs wait at a gate the row opens, and the audit drain waits
        // for them as long as the row needs, whatever time a slow runner left.
        jobs.seams.gate_jobs.store(true, Ordering::SeqCst);
        *jobs.seams.drain_window.lock().expect("drain window") = Some(Duration::from_secs(30));
        // A request in flight, as a handler holds it. It finishes inside the
        // in-flight drain, in the hook below, so there is no poll to miss.
        let request = Arc::clone(&gate)
            .acquire_owned()
            .await
            .expect("the gate is open before shutdown");
        let held = Arc::new(Mutex::new(Some(request)));
        let before: Arc<Mutex<Option<(u64, u64, f64)>>> = Arc::default();
        let _hook = {
            let (held, before) = (Arc::clone(&held), Arc::clone(&before));
            let (meta_mcp, jobs) = (Arc::clone(&meta_mcp), Arc::clone(&jobs));
            let (data, cfg) = (dir.path().to_path_buf(), config.clone());
            super::on_inflight_drain_for_test(&gate, move |_window| {
                // Neither marker is on disk before it is recorded; the first
                // save, which precedes the drains, is already written.
                *before.lock().expect("before") = Some(on_disk(&data, &cfg, false));
                // The request's own records, made as it finishes in the drain.
                let ranker = meta_mcp
                    .ranker
                    .as_ref()
                    .expect("the gateway ranks searches");
                ranker.record_use("late_server", "late_tool");
                let enforcer = meta_mcp
                    .budget_enforcer
                    .as_ref()
                    .expect("cost governance is enabled");
                enforcer.record_spend("late_tool", None, 0.25);
                // A record write handed to the audit jobs: held at the gate
                // until the audit drain is waiting for it, so what it records
                // exists only once the in-flight drain has returned.
                let meta = Arc::clone(&meta_mcp);
                jobs.spawn(async move {
                    let ranker = meta.ranker.as_ref().expect("the gateway ranks searches");
                    ranker.record_use("audit_server", "audit_tool");
                    let enforcer = meta.budget_enforcer.as_ref().expect("governance");
                    enforcer.record_spend("audit_tool", None, 0.5);
                });
                drop(held.lock().expect("held").take());
            })
        };

        // Registered before the stop starts, so the audit drain's signal cannot
        // be missed whichever thread sends it.
        let draining = jobs.seams.draining.notified();
        tokio::pin!(draining);
        draining.as_mut().enable();
        trigger.send(()).expect("run still holds the trigger");
        // The audit drain starts only after the in-flight drain returned.
        tokio::time::timeout(Duration::from_secs(60), draining)
            .await
            .expect("the audit drain starts once the in-flight drain returns");
        jobs.seams.open_gate();

        let ended = tokio::time::timeout(Duration::from_secs(60), server)
            .await
            .expect("run returns once both drains end")
            .expect("run does not panic");

        let after = on_disk(dir.path(), &config, true);
        let before = before.lock().expect("before").expect("the drain hook ran");
        (ended, before, after)
    }))
    .await;
    assert!(ended.is_ok(), "a graceful shutdown returns Ok: {ended:?}");
    // Before the records exist, none of them is on disk, so a later hit proves
    // a write made after they were recorded.
    assert_eq!(
        (before.0, before.1),
        (0, 0),
        "a marker was on disk before it was recorded"
    );
    assert!(
        before.2.abs() < 1e-9,
        "spend was on disk before it was recorded: {}",
        before.2
    );
    // After `run`: the request's records (made in the in-flight drain) and the
    // audit job's (made only once the audit drain was waiting) are all saved,
    // so the last pass came after BOTH drains.
    assert_eq!(
        after.0, 1,
        "the ranking update made during the in-flight drain was not saved"
    );
    assert_eq!(
        after.1, 1,
        "the ranking update made during the audit drain was not saved"
    );
    assert!(
        (after.2 - 0.75).abs() < 1e-9,
        "the cost records made during the drains were not both saved: the next boot reads {}",
        after.2
    );
}
