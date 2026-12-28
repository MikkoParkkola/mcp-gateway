// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which Google account consented: a Google authorize URL asks for `openid`
//! with a per-journey nonce, the callback verifies the ID token (signature,
//! issuer, audience, nonce) before anything is saved, and a reconnect must be
//! the Google account that first connected. Other providers are unchanged.

use crate::personal_accounts::revoke_fixture::{GOOGLE_CLIENT, GOOGLE_SCOPE};

use super::*;

const ALICE_GOOGLE: &str = "google-sub-alice-1093";
const OTHER_GOOGLE: &str = "google-sub-other-7741";
/// The page's word on a dropped consent.
const KEPT: &str = "new sign-in not saved, existing connection unchanged";

async fn google_gateway() -> (FakeOwui, Gateway) {
    let owui = FakeOwui::start(users(), Answer::Session).await;
    let fixture = RevokeFixture::start_google_journeys(&[WORK, HOME], RESOURCE).await;
    let gw = gateway_on(&owui, 20, fixture).await;
    (owui, gw)
}

/// A started journey plus its authorize URL's query.
async fn begin_at(gw: &Gateway, account: &str) -> (Flow, Vec<(String, String)>) {
    let id = create(gw, ALICE, account).await;
    let (status, headers, body) = start(gw, &id, &[&cookie_of(ALICE_TOKEN)]).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    let query = query_of(&location);
    let state = one(&query, "state").to_owned();
    let (name, value, _) = binding_cookie(&headers);
    let flow = Flow {
        id,
        state,
        cookie: format!("{name}={value}"),
    };
    (flow, query)
}

/// The query parameter `name`, or "" when the URL has none.
fn param(query: &[(String, String)], name: &str) -> String {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

/// Begin, answer the exchange with `grant(nonce)`, complete.
async fn consent(
    gw: &Gateway,
    grant: impl FnOnce(&str) -> Value,
) -> ((StatusCode, HeaderMap, String), Flow) {
    let (flow, query) = begin_at(gw, WORK).await;
    gw.fixture.token.queue(200, grant(&param(&query, "nonce")));
    (complete(gw, &flow).await, flow)
}

/// Connects `sub` on `work` as the first grant (access token `n`).
async fn connected_as(gw: &Gateway, n: u32, sub: &str) {
    let (outcome, _) = consent(gw, |nonce| {
        gw.fixture
            .google_grant(n, &json!({"sub": sub, "nonce": nonce}))
    })
    .await;
    assert_outcome(&outcome, "connected");
}

/// A refused consent: the page and the journey name `reason`, nothing is
/// connected, and the provider is told nothing.
async fn assert_refused(
    gw: &Gateway,
    outcome: &(StatusCode, HeaderMap, String),
    flow: &Flow,
    reason: &str,
) {
    assert_outcome(outcome, reason);
    assert!(outcome.2.contains(KEPT), "{}", outcome.2);
    let status = journey_status(gw, ALICE, &flow.id).await;
    assert_eq!(status["status"], "failed", "{status}");
    assert_eq!(status["reason"], reason, "{status}");
    assert!(
        gw.fixture.received().is_empty(),
        "{:?}",
        gw.fixture.received()
    );
}

/// A first consent (grant 1) that names nobody: nothing is connected, and the
/// provider ends the access it just gave.
async fn assert_ended(gw: &Gateway, outcome: &(StatusCode, HeaderMap, String), flow: &Flow) {
    assert_outcome(outcome, "identity_unverified; the provider has ended");
    let status = journey_status(gw, ALICE, &flow.id).await;
    assert_eq!(status["status"], "failed", "{status}");
    assert_eq!(status["reason"], "identity_unverified", "{status}");
    let received = gw.fixture.received();
    let last = received.last().map(|(token, _)| token.as_str());
    assert_eq!(last, Some("fresh-access-1-9e4a"), "{received:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_authorize_url_asks_for_openid_and_a_per_journey_nonce() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (first, query) = begin_at(&gw, WORK).await;
    let (_, again) = begin_at(&gw, HOME).await;
    // THEN
    let scope = param(&query, "scope");
    let scopes: Vec<&str> = scope.split_whitespace().collect();
    assert!(scopes.contains(&"openid"), "{scope}");
    assert!(scopes.contains(&GOOGLE_SCOPE), "{scope}");
    assert_eq!(
        scopes.iter().filter(|s| **s == "openid").count(),
        1,
        "{scope}"
    );
    let nonce = param(&query, "nonce");
    assert!(nonce.len() >= 43, "nonce too short: {nonce:?}");
    assert_ne!(
        nonce,
        param(&again, "nonce"),
        "nonce reused across journeys"
    );
    assert_ne!(nonce, first.state);
    assert_ne!(nonce, param(&query, "code_challenge"));
    assert_eq!(param(&query, "client_id"), GOOGLE_CLIENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn non_google_authorize_url_is_unchanged() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    // WHEN
    let (_, query) = begin_at(&gw, WORK).await;
    // THEN
    assert_eq!(param(&query, "scope"), "fixture.read");
    assert!(query.iter().all(|(key, _)| key != "nonce"), "{query:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_verified_id_token_connects() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    connected_as(&gw, 1, ALICE_GOOGLE).await;
    // THEN
    let token = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
    assert_eq!(token.as_deref(), Some("fresh-access-1-9e4a"));
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_without_an_id_token_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |_| RevokeFixture::google_tokens(1)).await;
    // THEN
    assert_ended(&gw, &outcome, &flow).await;
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_forged_id_token_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        RevokeFixture::forged_google_grant(1, &json!({"sub": ALICE_GOOGLE, "nonce": nonce}))
    })
    .await;
    // THEN
    assert_ended(&gw, &outcome, &flow).await;
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_another_journeys_nonce_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |_| {
        let replayed = "x".repeat(43);
        gw.fixture
            .google_grant(1, &json!({"sub": ALICE_GOOGLE, "nonce": replayed}))
    })
    .await;
    // THEN
    assert_ended(&gw, &outcome, &flow).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_no_nonce_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |_| {
        gw.fixture.google_grant(1, &json!({"sub": ALICE_GOOGLE}))
    })
    .await;
    // THEN
    assert_ended(&gw, &outcome, &flow).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_an_id_token_for_another_client_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce, "aud": "another-client"});
        gw.fixture.google_grant(1, &claims)
    })
    .await;
    // THEN
    assert_ended(&gw, &outcome, &flow).await;
}

/// The acceptance row: a reconnect signed in as a different Google account is
/// refused, and the connection already in place stays as it was.
#[tokio::test(flavor = "multi_thread")]
async fn google_reconnect_as_another_account_is_refused() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    connected_as(&gw, 1, ALICE_GOOGLE).await;
    // WHEN
    let (outcome, flow) = consent(&gw, |nonce| {
        gw.fixture
            .google_grant(2, &json!({"sub": OTHER_GOOGLE, "nonce": nonce}))
    })
    .await;
    // THEN
    assert_refused(&gw, &outcome, &flow, "account_mismatch").await;
    let token = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
    assert_eq!(token.as_deref(), Some("fresh-access-1-9e4a"));
}

#[tokio::test(flavor = "multi_thread")]
async fn google_reconnect_as_the_same_account_connects() {
    // GIVEN
    let (_owui, gw) = google_gateway().await;
    connected_as(&gw, 1, ALICE_GOOGLE).await;
    // WHEN
    connected_as(&gw, 2, ALICE_GOOGLE).await;
    // THEN
    let token = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
    assert_eq!(token.as_deref(), Some("fresh-access-2-9e4a"));
}

#[path = "callback_google_checks.rs"]
mod checks;

#[path = "callback_google_review.rs"]
mod review;

#[path = "callback_google_revoke.rs"]
mod revoke;
