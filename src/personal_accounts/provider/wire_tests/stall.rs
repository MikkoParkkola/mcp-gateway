// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The pause barrier under a slow client. How soon a client dials is the
//! runner's pace, not the product's: a gateway startup on a loaded Windows
//! runner took over 5 s to reach the barrier. A request that arrives 6 s
//! late is still taken; under the old 5 s bound it failed the row.

use std::time::Duration;

use super::super::ProviderHttp as _;
use super::fixture::{Fixture, json_200, responder, trusting_client};

/// How late the request dials: past the old 5 s barrier bound, far under the
/// shared hang bound.
const LATE: Duration = Duration::from_secs(6);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_dials_late_still_reaches_the_barrier() {
    let (fixture, mut pause) = Fixture::start_paused(responder(|_| {
        json_200(r#"{"issuer":"https://example.invalid"}"#)
    }))
    .await;
    let client = trusting_client(&fixture);
    let url = fixture.url("/.well-known/oauth-authorization-server");
    let call = tokio::spawn(async move {
        // A forced delay before the request, the condition under test; never a window.
        // timing: precondition
        tokio::time::sleep(LATE).await;
        client.get_metadata(&url).await
    });

    let held = pause.wait_entered().await;
    assert_eq!(held.target, "/.well-known/oauth-authorization-server");
    pause.release();
    // The answer itself is other rows' business: this row is about arrival.
    let _answered = call.await.expect("the spawned call did not panic");
    fixture.stop().await;
}
