// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A listener that fails after the gateway has started still tears down: `run`
//! returns the error only after the saves, the drains and the backend stop,
//! and tells every task waiting on the shutdown broadcast to end.

use std::sync::Arc;
use std::time::Duration;

use super::super::Gateway;
use crate::config::Config;

fn config(dir: &std::path::Path) -> Config {
    let mut config = Config::default();
    config.server.host = "127.0.0.1".to_string();
    config.server.port = 0;
    config.server.shutdown_timeout = Duration::from_secs(30);
    config.tasks.store_dir = dir.join("tasks").to_string_lossy().into_owned();
    // The listener is built after everything else starts, and cannot load
    // these: it fails with the gateway fully up.
    config.mtls.enabled = true;
    config.mtls.server_cert = dir.join("missing.crt").to_string_lossy().into_owned();
    config.mtls.server_key = dir.join("missing.key").to_string_lossy().into_owned();
    config.mtls.ca_cert = dir.join("missing-ca.crt").to_string_lossy().into_owned();
    config
}

#[tokio::test]
async fn a_listener_error_still_stops_the_backends_and_ends_the_shutdown_waiters() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let mut gateway = Gateway::new(config(dir.path()))
        .await
        .unwrap()
        .with_data_dir(dir.path().to_path_buf());
    let tx = gateway.shutdown_tx_for_test();
    let backends = Arc::clone(&gateway.backends);
    let server = tokio::spawn(async move { Box::pin(gateway.run()).await });

    let tx = tokio::time::timeout(Duration::from_secs(60), tx)
        .await
        .expect("run creates its shutdown broadcast within a minute")
        .expect("run hands over its shutdown sender");
    let mut waiter = tx.subscribe();
    let waiter = tokio::spawn(async move { waiter.recv().await });

    let ended = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .expect("run returns after the listener fails")
        .expect("run does not panic");
    assert!(ended.is_err(), "a failed listener is returned: {ended:?}");
    assert!(
        backends.is_stopping(),
        "the backends are stopped before run returns the listener error"
    );
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("a task waiting on the shutdown broadcast was told to end")
        .expect("waiter task")
        .expect("the broadcast carried the signal");
}
