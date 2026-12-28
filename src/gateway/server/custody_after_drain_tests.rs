// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `run`'s graceful stop keeps the stored credentials while a request is still
//! running, for as long as the drain waits (`DRAIN_CAP`, 10 s, or less when the
//! stop's own budget is shorter), and has released them by the time it returns.

use std::sync::Arc;
use std::time::Duration;

use super::{Accounts, KEY_B64, PersonalAccountStore, attached, build, fixture, serving};
use crate::test_wait::HANG_BOUND;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_is_released_only_after_the_running_request_ends() {
    let fx = fixture(&Accounts::Configured(KEY_B64));
    fx.seed();
    let (mut gateway, _kept) = serving(build(&fx.config_path).await.expect("custody starts"));
    gateway.config.server.host = "127.0.0.1".to_string();
    gateway.config.server.port = 0;
    // Far longer than the test holds its request, so only the request's end,
    // never the drain's timeout, can let the stop past the drain.
    gateway.config.server.shutdown_timeout = Duration::from_secs(30);
    let custody = attached(&gateway);
    let bound = gateway.bound_port_for_test();
    let gate = gateway.inflight_for_test();
    let trigger = gateway.shutdown_trigger_for_test();
    let server = tokio::spawn(async move { Box::pin(gateway.run()).await });

    tokio::time::timeout(HANG_BOUND, bound)
        .await
        .expect("the gateway binds in time")
        .expect("the gateway reports the port it bound");
    let gate = gate.await.expect("run hands over its in-flight gate");
    // A request in flight, as a handler holds it.
    let request = Arc::clone(&gate)
        .acquire_owned()
        .await
        .expect("the gate is open before the stop");

    trigger.send(()).expect("run still holds the trigger");
    // The drain is waiting once it has taken every permit but the held one.
    tokio::time::timeout(Duration::from_secs(20), async {
        while gate.available_permits() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stop reaches the drain");
    // No wait: the stop takes its steps one after another, so a release placed
    // before the drain has already started by now.
    assert!(
        !custody.release_started(),
        "the credentials are released while a request is still in flight"
    );

    drop(request);
    let ended = tokio::time::timeout(HANG_BOUND, server)
        .await
        .expect("run returns once the request ends")
        .expect("run does not panic");
    assert!(ended.is_ok(), "a graceful stop returns Ok: {ended:?}");
    // This test still holds the handle, so only the stop can have freed the locks.
    drop(PersonalAccountStore::open(fx.store_config()).expect("the stop freed both locks"));
}
