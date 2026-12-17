// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google gate at the callback: descriptors that name Google's own issuer
//! share one gate and one revoke decision. A disconnect-fenced sign-in revokes
//! its fresh tokens only when no other Google connection is held, and a
//! callback that waited past its journey's deadline never exchanges its code.

use super::super::abort::fenced_audit;
use super::*;
use crate::test_pause::within;

const BOB_GOOGLE: &str = "google-sub-bob-5520";

async fn issuer_gateway() -> (FakeOwui, Gateway) {
    let owui = FakeOwui::start(users(), Answer::Session).await;
    let fixture = RevokeFixture::start_google_issuer_journeys(&[WORK], RESOURCE).await;
    let gw = gateway_on(&owui, 20, fixture).await;
    (owui, gw)
}

/// A started journey for `subject` plus its authorize URL's query.
async fn begin_for(gw: &Gateway, subject: &str, token: &str) -> (Flow, Vec<(String, String)>) {
    let id = create(gw, subject, WORK).await;
    let (status, headers, body) = start(gw, &id, &[&cookie_of(token)]).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let query = query_of(headers[header::LOCATION].to_str().unwrap());
    let (name, value, _) = binding_cookie(&headers);
    let flow = Flow {
        id,
        state: one(&query, "state").to_owned(),
        cookie: format!("{name}={value}"),
    };
    (flow, query)
}

/// Connects `subject` as Google user `sub`, answering the exchange with the
/// grant numbered `n`.
async fn connect_as(gw: &Gateway, (subject, token): (&str, &str), n: u32, sub: &str) {
    let (flow, query) = begin_for(gw, subject, token).await;
    let nonce = param(&query, "nonce");
    let grant = gw
        .fixture
        .google_grant(n, &json!({"sub": sub, "nonce": nonce}));
    gw.fixture.token.queue(200, grant);
    assert_outcome(&complete(gw, &flow).await, "connected");
}

/// `subject` disconnects `WORK` through the API.
async fn disconnect(gw: &Gateway, subject: &str) -> (StatusCode, Value) {
    let request = Request::delete(format!("/accounts/v1/connections/{WORK}"))
        .header("authorization", format!("Bearer {API_KEY}"))
        .header("x-openwebui-assertion", assertion(subject))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(gw, request).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// Alice's second sign-in is fenced by her own disconnect; `bob_connected`
/// says whether Bob holds a Google connection meanwhile.
async fn fenced_sign_in(gw: &Gateway, bob_connected: bool) -> (String, Value) {
    // No hold: these rows are about the fenced revoke, not the wait after it.
    gw.fixture.set_hold_window(std::time::Duration::ZERO);
    connect_as(gw, (ALICE, ALICE_TOKEN), 1, ALICE_GOOGLE).await;
    if bob_connected {
        connect_as(gw, (BOB, BOB_TOKEN), 2, BOB_GOOGLE).await;
    }
    let (flow, query) = begin_for(gw, ALICE, ALICE_TOKEN).await;
    let (status, answer) = disconnect(gw, ALICE).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let nonce = param(&query, "nonce");
    let fresh = gw
        .fixture
        .google_grant(3, &json!({"sub": ALICE_GOOGLE, "nonce": nonce}));
    gw.fixture.token.queue(200, fresh);
    let (_, _, page) = complete(gw, &flow).await;
    (page, answer)
}

/// Bob holds a Google connection, so neither Alice's disconnect nor the
/// sign-in it fenced may ask Google to end the grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_fenced_sign_in_beside_another_google_holder_revokes_nothing() {
    // GIVEN / WHEN
    let (_owui, gw) = issuer_gateway().await;
    let (page, answer) = fenced_sign_in(&gw, true).await;
    // THEN
    assert_eq!(answer["provider_revocation"], "not_sent", "{answer}");
    assert!(
        page.contains("superseded_grant; provider_not_sent"),
        "{page}"
    );
    assert!(
        gw.fixture.received().is_empty(),
        "{:?}",
        gw.fixture.received()
    );
    assert_eq!(gw.fixture.state(&key_of(&gw, BOB, WORK)).await, "connected");
    // The audit names what was done: tokens dropped, Google never asked, and
    // the reason is its own, not the plain drop's.
    assert_eq!(fenced_audit(&gw), ["withhold_fresh_tokens"]);
}

/// Control: with nobody else connected the fenced sign-in revokes as before.
/// Its hold is set to nothing here (see `fenced_sign_in`); the wait itself is
/// pinned by the rows below.
#[tokio::test(flavor = "multi_thread")]
async fn a_fenced_sign_in_alone_still_revokes_its_fresh_tokens() {
    // GIVEN / WHEN
    let (_owui, gw) = issuer_gateway().await;
    let (page, answer) = fenced_sign_in(&gw, false).await;
    // THEN
    assert_eq!(answer["provider_revocation"], "confirmed", "{answer}");
    assert!(
        page.contains("superseded_grant; provider_revoked"),
        "{page}"
    );
    let sent: Vec<String> = gw.fixture.received().into_iter().map(|(t, _)| t).collect();
    assert!(
        sent.contains(&"fresh-refresh-3-5c1d".to_owned()),
        "{sent:?}"
    );
    assert_eq!(fenced_audit(&gw), ["revoke_fresh_tokens"]);
}

/// A callback for another owner queues behind a held Google exchange (the gate
/// is shared by every Google account) and, once the gate is free, finds its
/// journey's window gone: it ends `expired` and never exchanges its code.
#[tokio::test(flavor = "multi_thread")]
async fn a_callback_that_waited_past_its_deadline_never_exchanges() {
    // GIVEN: Alice's callback holds the gate at `/token`; Bob's has begun
    let (_owui, gw) = issuer_gateway().await;
    let alice = begin_for(&gw, ALICE, ALICE_TOKEN).await.0;
    let bob = begin_for(&gw, BOB, BOB_TOKEN).await.0;
    let hold = gw.fixture.token.hold();
    let waiting = gw.fixture.callback_queued();
    let first = tokio::spawn(
        gw.router
            .clone()
            .oneshot(callback_request(&code_query(&alice), &[&alice.cookie])),
    );
    within("Alice's callback reaches /token", hold.entered.notified()).await;
    // WHEN: Bob's callback queues, the window ends, and the gate is released
    let second = tokio::spawn(
        gw.router
            .clone()
            .oneshot(callback_request(&code_query(&bob), &[&bob.cookie])),
    );
    within("Bob's callback queues behind Alice's", waiting.notified()).await;
    gw.fixture.advance(601);
    hold.release.notify_one();
    let _ = within("Alice's callback finishes", first).await;
    let page = within("Bob's callback finishes", second).await;
    // THEN: one exchange, Bob's journey expired
    let body = axum::body::to_bytes(page.unwrap().unwrap().into_body(), 256 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(body.contains("expired"), "{body}");
    assert_eq!(gw.fixture.exchanges().len(), 1, "Bob's code was never sent");
    assert_eq!(journey_status(&gw, BOB, &bob.id).await["status"], "expired");
}

/// Starts Alice's sign-in and returns when the provider saw the code exchange.
async fn sign_in_exchanged_at(gw: &Gateway, version: u32) -> std::time::Instant {
    let (flow, query) = begin_for(gw, ALICE, ALICE_TOKEN).await;
    let nonce = param(&query, "nonce");
    let fresh = gw
        .fixture
        .google_grant(version, &json!({"sub": ALICE_GOOGLE, "nonce": nonce}));
    gw.fixture.token.queue(200, fresh);
    let (at_token, exchanged) = tokio::sync::oneshot::channel();
    gw.fixture.token.on_next_request(move || {
        let _ = at_token.send(std::time::Instant::now());
    });
    let router = gw.router.clone();
    let request = callback_request(&code_query(&flow), &[&flow.cookie]);
    let page = tokio::spawn(router.oneshot(request));
    let at = within("the provider sees the code exchange", exchanged).await;
    let _ = within("the sign-in finishes", page).await;
    at.expect("the exchange was recorded")
}

/// A sign-in that starts inside the hold exchanges only after the hold's end;
/// one that starts after it has passed does not wait. The hold is shortened
/// through the test seam, and the row asserts order, not duration.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_inside_the_hold_exchanges_only_after_its_end() {
    let (_owui, gw) = issuer_gateway().await;
    connect_as(&gw, (ALICE, ALICE_TOKEN), 1, ALICE_GOOGLE).await;
    // limit-under-test (injected-clock): the test supplies the hold, order is asserted not duration
    let hold = std::time::Duration::from_millis(400);
    gw.fixture.set_hold_window(hold);
    // GIVEN: a disconnect, which sets the hold before the revoke is sent
    let before = std::time::Instant::now();
    assert_eq!(disconnect(&gw, ALICE).await.0, StatusCode::OK);
    // WHEN: she signs in at once
    let inside = sign_in_exchanged_at(&gw, 2).await;
    // THEN: the exchange came after the hold's end (which is no earlier than
    // the start of the disconnect plus the hold)
    assert!(inside >= before + hold, "exchanged inside the hold");
    // AND: a sign-in begun once the hold has passed is not held back again
    let again = sign_in_exchanged_at(&gw, 3).await;
    assert!(again >= inside);
}

/// A Google sign-in for Alice that her own disconnect has fenced, with no
/// hold wait (the window is nothing) and the clock moved on so a second hold is
/// a real write. Returns its flow, with the fresh grant queued at `/token`.
async fn fenced_flow(gw: &Gateway) -> Flow {
    gw.fixture.set_hold_window(std::time::Duration::ZERO);
    connect_as(gw, (ALICE, ALICE_TOKEN), 1, ALICE_GOOGLE).await;
    let (flow, query) = begin_for(gw, ALICE, ALICE_TOKEN).await;
    assert_eq!(disconnect(gw, ALICE).await.0, StatusCode::OK);
    gw.fixture.advance(2);
    let nonce = param(&query, "nonce");
    let fresh = gw
        .fixture
        .google_grant(3, &json!({"sub": ALICE_GOOGLE, "nonce": nonce}));
    gw.fixture.token.queue(200, fresh);
    flow
}

/// The fenced sign-in's cleanup cannot write its hold: its fresh tokens are not
/// sent to Google, and the page says the revoke failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_hold_write_sends_a_fenced_sign_ins_tokens_nowhere() {
    // GIVEN: a fenced sign-in, and the next store commit failing
    let (_owui, gw) = issuer_gateway().await;
    let flow = fenced_flow(&gw).await;
    let sent = gw.fixture.received().len();
    gw.fixture.fail_next_commit();
    // WHEN
    let (_, _, page) = complete(&gw, &flow).await;
    // THEN
    assert!(page.contains("provider_revoke_failed"), "{page}");
    assert_eq!(gw.fixture.received().len(), sent, "nothing more was sent");
}

/// A fenced sign-in's revoke call still running at the cutoff is ended there:
/// the page says the revoke failed, and the hold stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_fenced_sign_in_cuts_a_call_still_running_at_the_cutoff() {
    // GIVEN: a fenced sign-in, a short cutoff, and its revoke call parked
    let (_owui, gw) = issuer_gateway().await;
    let flow = fenced_flow(&gw).await;
    // limit-under-test (fires-only): the row asserts only that the cutoff fires
    gw.fixture
        .set_hold_cap(std::time::Duration::from_millis(300));
    let parked = gw.fixture.hold_revoke();
    // WHEN
    let (_, _, page) = complete(&gw, &flow).await;
    parked.release.notify_one();
    // THEN
    assert!(page.contains("provider_revoke_failed"), "{page}");
    assert!(gw.fixture.google_hold().await.is_some());
}

/// A Google sign-in held in its exchange keeps the gate: a disconnect that
/// starts meanwhile reaches neither the store nor the provider until the
/// sign-in has saved, and only then revokes what it saved and sets the hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_google_disconnect_waits_for_a_sign_in_mid_exchange() {
    // GIVEN: Alice connected, and a second sign-in parked at `/token`
    let (_owui, gw) = issuer_gateway().await;
    connect_as(&gw, (ALICE, ALICE_TOKEN), 1, ALICE_GOOGLE).await;
    let (flow, query) = begin_for(&gw, ALICE, ALICE_TOKEN).await;
    let nonce = param(&query, "nonce");
    let fresh = gw
        .fixture
        .google_grant(2, &json!({"sub": ALICE_GOOGLE, "nonce": nonce}));
    gw.fixture.token.queue(200, fresh);
    let parked = gw.fixture.token.hold();
    let waiting = gw.fixture.callback_queued();
    let sign_in = tokio::spawn(
        gw.router
            .clone()
            .oneshot(callback_request(&code_query(&flow), &[&flow.cookie])),
    );
    within("the sign-in reaches /token", parked.entered.notified()).await;
    // WHEN: a disconnect starts while it is parked
    let request = Request::delete(format!("/accounts/v1/connections/{WORK}"))
        .header("authorization", format!("Bearer {API_KEY}"))
        .header("x-openwebui-assertion", assertion(ALICE))
        .body(Body::empty())
        .unwrap();
    let disconnect = tokio::spawn(gw.router.clone().oneshot(request));
    within(
        "the disconnect queues behind the sign-in",
        waiting.notified(),
    )
    .await;
    // THEN: nothing was sent to Google and no hold exists yet
    assert!(
        gw.fixture.received().is_empty(),
        "{:?}",
        gw.fixture.received()
    );
    assert_eq!(gw.fixture.google_hold().await, None);
    // AND: once the sign-in is released it saves, then the disconnect revokes
    parked.release.notify_one();
    let _ = within("the sign-in finishes", sign_in).await;
    let answered = within("the disconnect answers", disconnect).await;
    assert_eq!(answered.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
    assert!(
        !gw.fixture.received().is_empty(),
        "the saved grant is revoked"
    );
    assert!(gw.fixture.google_hold().await.is_some());
}
