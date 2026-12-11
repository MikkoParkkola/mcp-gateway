// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Review rows for the Google consent identity: the consent client must be
//! the ID token's only audience and its authorized party, identity is judged
//! before the grant's shape, and a commit stalled past the journey deadline
//! publishes nothing.

use std::time::Duration;

use crate::personal_accounts::store_probe::StoreOp;

use super::*;

/// Far past any journey's callback window.
const DAY: u64 = 86_400;

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_an_extra_audience_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        let aud = json!([GOOGLE_CLIENT, "another-client"]);
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce, "aud": aud});
        gw.fixture.google_grant(1, &claims)
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "identity_unverified").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_naming_another_authorized_party_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce, "azp": "another-client"});
        gw.fixture.google_grant(1, &claims)
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "identity_unverified").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_names_identity_before_the_grant_shape() {
    // GIVEN: no ID token, and no refresh token either
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |_| {
        let mut grant = RevokeFixture::google_tokens(1);
        grant.as_object_mut().unwrap().remove("refresh_token");
        grant
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "identity_unverified").await;
}

/// A verified consent whose commit stalls at the store operation `op` while
/// the clock passes the journey deadline. The page it renders.
async fn stalled_commit(gw: &Gateway, op: StoreOp) -> String {
    let (flow, query) = begin_at(gw, WORK).await;
    let claims = json!({"sub": ALICE_GOOGLE, "nonce": param(&query, "nonce")});
    gw.fixture
        .token
        .queue(200, gw.fixture.google_grant(1, &claims));
    let hold = gw.fixture.token.hold();
    let request = callback_request(&code_query(&flow), &[&flow.cookie]);
    let router = gw.router.clone();
    let pending = tokio::spawn(tower::ServiceExt::oneshot(router, request));
    tokio::time::timeout(Duration::from_secs(30), hold.entered.notified())
        .await
        .expect("callback reached /token");
    // The exchange is under way: the next `op` is the commit's.
    let recording = gw.fixture.watch_store();
    let mut park = recording.park(op);
    hold.release.notify_one();
    park.wait_entered().await;
    gw.fixture.advance(DAY);
    park.release();
    let response = tokio::time::timeout(Duration::from_secs(30), pending)
        .await
        .expect("stalled callback finished")
        .unwrap()
        .unwrap();
    drop(recording);
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The journey deadline is judged under the lock that publishes the grant:
/// a commit stalled taking that lock past the deadline saves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn google_commit_stalled_at_the_lock_past_the_deadline_saves_nothing() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let body = stalled_commit(&gw, StoreOp::AuthorityAcquired).await;
    // THEN
    assert!(body.contains(KEPT), "{body}");
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
}

/// ... and so does one stalled reading the account's grant under that lock,
/// after the lock's own clock reading: the deadline is checked again right
/// before the grant is published.
#[tokio::test(flavor = "multi_thread")]
async fn google_commit_stalled_reading_the_grant_past_the_deadline_saves_nothing() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let body = stalled_commit(&gw, StoreOp::Lookup).await;
    // THEN
    assert!(body.contains(KEPT), "{body}");
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
}

/// A present `azp` must name the consent client, even when it is JSON null.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_null_authorized_party_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce, "azp": null});
        gw.fixture.google_grant(1, &claims)
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "identity_unverified").await;
}

/// A token refresh keeps the connected Google account, so a reconnect as
/// another account is still refused after one.
#[tokio::test(flavor = "multi_thread")]
async fn google_reconnect_as_another_account_is_refused_after_a_refresh() {
    // GIVEN: alice connected as her Google account with a lapsed token,
    // then refreshed
    let (_owui, gw) = google_gateway().await;
    let (_, flow) = consent(&gw, |nonce| {
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce});
        let mut grant = gw.fixture.google_grant(1, &claims);
        grant["expires_in"] = json!(0);
        grant
    })
    .await;
    let status = journey_status(&gw, ALICE, &flow.id).await;
    assert_eq!(status["status"], "connected", "{status}");
    gw.fixture.token.queue(200, RevokeFixture::google_tokens(2));
    let key = key_of(&gw, ALICE, WORK);
    let refreshed = gw.fixture.refreshed_token(&key).await;
    assert_eq!(refreshed.as_deref(), Some("fresh-access-2-9e4a"));
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        gw.fixture
            .google_grant(3, &json!({"sub": OTHER_GOOGLE, "nonce": nonce}))
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "account_mismatch").await;
    let token = gw.fixture.access_token(&key).await;
    assert_eq!(token.as_deref(), Some("fresh-access-2-9e4a"));
}
