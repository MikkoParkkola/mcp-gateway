// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7944 `D6.EVENTS_MISC.4`: subscribe and refresh audits follow the order
//! of the commits they record.

use std::sync::Arc;
use std::time::Duration;

use super::{EventsHub, NAME, Probe, caller, seed_verified, services, subscribe, url, whsec};
use crate::test_pause::within;

/// The lifecycle actions in the audit log, in log order.
fn lifecycle_actions(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|r| r["action"].as_str().map(str::to_owned))
        .filter(|a| a == "events.subscribe" || a == "events.refresh")
        .collect()
}

/// Two subscribes for one subscription race: the first commits (an insert)
/// and stops before its audit; the second (a refresh) runs meanwhile. The
/// log still records the insert before the refresh.
#[tokio::test]
async fn a_racing_refresh_is_audited_after_the_insert_it_follows() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.register_source(Arc::new(Probe::default()));
    let log = Arc::new(
        crate::security::TransparencyLogger::open(Arc::new(
            crate::security::TransparencyLogConfig {
                enabled: true,
                path: dir
                    .path()
                    .join("audit.jsonl")
                    .to_string_lossy()
                    .into_owned(),
                ..crate::security::TransparencyLogConfig::default()
            },
        ))
        .expect("log"),
    );
    let mut audited = services();
    audited.audit = Some(log);
    assert!(hub.runtime.services.set(Arc::new(audited)).is_ok());
    seed_verified(&hub, &config, "p");

    let (reached, release) = hub.after_commit.arm();
    let first = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move { subscribe(&hub, "p").await }
    });
    within("the insert's pause", reached.notified()).await;
    let second = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move { subscribe(&hub, "p").await }
    });
    // The refresh waits on the lifecycle lock the insert holds until its
    // audit is written; without that order it would finish here first.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while !second.is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    release.notify_one();
    within("the insert", first).await.expect("first");
    within("the refresh", second).await.expect("second");
    assert_eq!(
        lifecycle_actions(dir.path()),
        ["events.subscribe", "events.refresh"],
        "audit order follows commit order"
    );
}

/// MIK-8038 part 1 (A8): a subscribe holds the catalogue gate from its
/// commit-time re-check through its store admit, so a reload, which takes
/// the same gate, cannot change the catalogue in between.
#[tokio::test]
async fn a_subscribe_holds_the_catalogue_gate_through_its_admit() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.register_source(Arc::new(Probe::default()));
    assert!(hub.runtime.services.set(Arc::new(services())).is_ok());
    seed_verified(&hub, &config, "p");

    let (reached, release) = hub.before_admit.arm();
    let subscribing = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move { subscribe(&hub, "p").await }
    });
    within("the subscribe's pause", reached.notified()).await;
    let reload = tokio::task::spawn_blocking({
        let hub = Arc::clone(&hub);
        move || drop(hub.catalogue_lock())
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Read, then release before asserting: a failed assertion must not
    // leave the paused subscribe holding the runtime at teardown.
    let waited = !reload.is_finished();
    release.notify_one();
    within("the subscribe", subscribing)
        .await
        .expect("subscribe");
    within("the reload", reload).await.expect("reload");
    assert!(waited, "a reload waits on the gate the subscribe holds");
}

/// W3e (ROTATE.2, erratum 1), the governance half: an API-key caller whose
/// request matched its key's previous secret subscribes through the real
/// rpc code, and the `events.subscribe` record of that subscription carries
/// the flag. The twin, the same subscribe with the flag false, writes that
/// record too, found the same way, with no flag: a missing record never
/// passes for an unflagged one.
#[tokio::test]
async fn w3e_a_subscribe_on_the_old_secret_is_flagged() {
    for flag in [true, false] {
        let dir = crate::test_dir_keep::kept_tempdir();
        let config = crate::config::EventsConfig::default();
        let hub = EventsHub::open(&config, dir.path()).expect("hub");
        hub.register_source(Arc::new(Probe::default()));
        let path = dir.path().join("audit.jsonl");
        let log_config = crate::security::TransparencyLogConfig {
            enabled: true,
            path: path.display().to_string(),
            ..crate::security::TransparencyLogConfig::default()
        };
        let logger = crate::security::TransparencyLogger::open(Arc::new(log_config));
        let mut with_log = services();
        with_log.audit = Some(Arc::new(logger.expect("an audit log")));
        assert!(hub.runtime.services.set(Arc::new(with_log)).is_ok());
        seed_verified(&hub, &config, "p");
        let mut by_key = caller("p");
        by_key.credential.kind = crate::security::audit::CredentialKind::ApiKey;
        by_key.previous_secret = flag;
        let params = serde_json::json!({"name": NAME, "arguments": {"k": "v"},
            "delivery": {"mode": "webhook", "url": url("p"), "secret": whsec()}});
        let answer = hub
            .subscribe(&by_key, Some(&params))
            .await
            .expect("subscribed");
        let handle = answer["id"].as_str().expect("a handle").to_owned();
        let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|r: &serde_json::Value| {
                r["action"] == "events.subscribe" && r["subscription_id"] == handle.as_str()
            })
            .collect();
        assert_eq!(
            records.len(),
            1,
            "premise: the subscribe's own record (flag {flag})"
        );
        let who = &records[0]["who"];
        assert_eq!(
            who["credential_kind"], "api_key",
            "premise: an API-key caller: {who}"
        );
        if flag {
            assert_eq!(who["previous_secret"], true, "unflagged: {who}");
        } else {
            assert!(who.get("previous_secret").is_none(), "flagged: {who}");
        }
    }
}
