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
