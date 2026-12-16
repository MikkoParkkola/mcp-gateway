// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request that finishes while the HTTP stop drains in-flight requests is
//! still saved: the stop's last pass writes ranking and spend after both
//! drains, so a ranking update and a cost record made in the drain window are
//! on disk when `run` returns.

use std::sync::Arc;
use std::time::Duration;

use super::super::Gateway;
use super::super::persistence::boot_cost_governance;
use crate::config::Config;
use crate::test_day::same_utc_day_async;

#[tokio::test]
async fn a_ranking_update_and_a_cost_record_made_during_the_drain_are_on_disk_after_run() {
    let (ended, uses, spend) = Box::pin(same_utc_day_async(|| async {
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
        let trigger = gateway.shutdown_trigger_for_test();
        let server = tokio::spawn(async move { Box::pin(gateway.run()).await });

        tokio::time::timeout(Duration::from_secs(60), bound)
            .await
            .expect("the gateway binds within a minute")
            .expect("the gateway reports the port it bound");
        let gate = gate.await.expect("run hands over its in-flight gate");
        let meta_mcp = meta_mcp.await.expect("run hands over its Meta-MCP");
        // A request in flight, as a handler holds it.
        let request = Arc::clone(&gate)
            .acquire_owned()
            .await
            .expect("the gate is open before shutdown");

        trigger.send(()).expect("run still holds the trigger");
        // The drain is waiting once it has taken every permit but the held one;
        // the first save, which precedes the drains, is already written.
        tokio::time::timeout(Duration::from_secs(20), async {
            while gate.available_permits() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the shutdown reaches the drain");

        // The request finishes inside the drain window: its ranking update and
        // its spend are recorded, then it releases its permit, with no await
        // between, so no one-second checkpoint pass can fall in between.
        meta_mcp
            .ranker
            .as_ref()
            .expect("the gateway ranks searches")
            .record_use("late_server", "late_tool");
        meta_mcp
            .budget_enforcer
            .as_ref()
            .expect("cost governance is enabled")
            .record_spend("late_tool", None, 0.25);
        drop(request);

        let ended = tokio::time::timeout(Duration::from_secs(30), server)
            .await
            .expect("run returns once the request ends")
            .expect("run does not panic");

        let ranker = crate::ranking::SearchRanker::new();
        ranker
            .load(&dir.path().join("usage.json"))
            .expect("usage.json was written");
        let (_, enforcer) = boot_cost_governance(&config.cost_governance, dir.path());
        let spend = enforcer
            .expect("governance is enabled")
            .snapshot()
            .global_daily_usd;
        (ended, ranker.usage_count("late_server", "late_tool"), spend)
    }))
    .await;
    assert!(ended.is_ok(), "a graceful shutdown returns Ok: {ended:?}");
    assert_eq!(
        uses, 1,
        "the ranking update made during the drain was not saved"
    );
    assert!(
        (spend - 0.25).abs() < 1e-9,
        "the cost record made during the drain was not saved: the next boot reads {spend}"
    );
}
