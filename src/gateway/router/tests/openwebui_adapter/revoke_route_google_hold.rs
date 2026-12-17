// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The store-wide hold on Google exchanges after a Google revoke: Google may
//! take time to make even a confirmed revoke fully effective, so a sign-in
//! right after one must not be saved and then ended by it. The hold is written
//! before the provider is asked, so a crash after the send cannot lose it.

use super::*;

/// The provider call is parked: the hold must already be durable.
#[tokio::test(flavor = "multi_thread")]
async fn a_google_revoke_writes_the_exchange_hold_before_the_provider_is_asked() {
    // GIVEN: Alice is the only Google holder and the provider call is parked
    let seeds = [(gkey("alice"), grant("alice"), Seed::Connected)];
    let gw = google_gateway(GOOGLE_ISSUER, &seeds).await;
    assert_eq!(
        gw.fixture.google_hold().await,
        None,
        "no hold before a revoke"
    );
    let parked = gw.fixture.hold_revoke();
    // WHEN: she disconnects, and the first `/revoke` request is held
    let request = delete(&gw, Some("alice"), ACCOUNT);
    let check = async {
        within("the revoke reaches the provider", parked.entered.notified()).await;
        let hold = gw.fixture.google_hold().await;
        parked.release.notify_one();
        hold
    };
    let ((status, _), hold) = tokio::join!(request, check);
    // THEN: the hold was on disk before the request left
    assert_eq!(status, StatusCode::OK);
    assert!(
        hold.is_some(),
        "the exchange hold is written before the send"
    );
}

/// Control: a withheld revoke sends nothing, so it holds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_google_revoke_writes_no_exchange_hold() {
    // GIVEN: another owner is connected
    let gw = two_owners(Seed::Connected).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN: Google was not asked and no hold was written
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(gw.fixture.google_hold().await, None);
}

/// The hold cannot be written: nothing is sent to Google, the disconnect says
/// so, and no hold exists.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_hold_write_sends_a_google_disconnect_nothing() {
    // GIVEN: Alice is the only Google holder and the next store commit fails
    let seeds = [(gkey("alice"), grant("alice"), Seed::Connected)];
    let gw = google_gateway(GOOGLE_ISSUER, &seeds).await;
    gw.fixture.fail_next_commit();
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN: the account is gone, the provider was never asked
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider_revocation"], "failed", "{body}");
    assert!(
        gw.fixture.received().is_empty(),
        "{:?}",
        gw.fixture.received()
    );
    assert_eq!(gw.fixture.google_hold().await, None);
}

/// A provider call still running at the cutoff is ended there: the disconnect
/// reads `failed` (outcome unknown), and the hold stays in force.
#[tokio::test(flavor = "multi_thread")]
async fn a_google_disconnect_cuts_a_call_still_running_at_the_cutoff() {
    // GIVEN: the cutoff is shortened, and the first `/revoke` is parked
    let seeds = [(gkey("alice"), grant("alice"), Seed::Connected)];
    let gw = google_gateway(GOOGLE_ISSUER, &seeds).await;
    // limit-under-test (fires-only): the row asserts only that the cutoff fires
    gw.fixture
        .set_hold_cap(std::time::Duration::from_millis(300));
    let parked = gw.fixture.hold_revoke();
    // WHEN: she disconnects and the parked call outlives the cutoff
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    parked.release.notify_one();
    // THEN: the answer is unknown (`failed`), and the hold was written first
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider_revocation"], "failed", "{body}");
    assert!(gw.fixture.google_hold().await.is_some());
}
