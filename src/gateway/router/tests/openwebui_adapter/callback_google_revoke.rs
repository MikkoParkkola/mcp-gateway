// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google gate at the callback: descriptors that name Google's own issuer
//! share one gate and one revoke decision. A disconnect-fenced sign-in revokes
//! its fresh tokens only when no other Google connection is held, and a
//! callback that waited past its journey's deadline never exchanges its code.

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
    // The audit names what was done: tokens dropped, Google never asked.
    assert_eq!(fenced_audit(&gw), ["drop_fresh_tokens"]);
}

/// Control: with nobody else connected the fenced sign-in revokes as before.
/// Step (a) exchanges at once after the disconnect; the later step that defers
/// an exchange after an unknown revoke outcome rewrites that expectation.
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

/// The `reason` of every `account_grant_fenced` audit row, in order.
fn fenced_audit(gw: &Gateway) -> Vec<String> {
    fn reason(value: &Value) -> Option<&str> {
        let object = value.as_object()?;
        let own = object.get("reason").and_then(Value::as_str);
        own.or_else(|| object.values().find_map(reason))
    }
    let log = std::fs::read_to_string(gw.dir.path().join("audit.ndjson")).unwrap();
    log.lines()
        .filter(|line| line.contains("account_grant_fenced"))
        .map(|line| {
            let row: Value = serde_json::from_str(line).unwrap();
            reason(&row).unwrap_or("<none>").to_owned()
        })
        .collect()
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

/// The wait itself is bounded: Bob's callback arrives two seconds before his
/// window ends, queues behind Alice's held exchange, and gives up when the
/// window does. It reports expiry, as the late-gate case does, and sends
/// nothing to the provider.
#[tokio::test(flavor = "multi_thread")]
async fn a_callback_whose_window_runs_out_in_the_queue_expires_unexchanged() {
    // GIVEN: Alice's callback holds the gate at `/token`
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
    // WHEN: Bob calls back with about two seconds of his window left
    gw.fixture.advance(598);
    let second = tokio::spawn(
        gw.router
            .clone()
            .oneshot(callback_request(&code_query(&bob), &[&bob.cookie])),
    );
    within("Bob's callback queues behind Alice's", waiting.notified()).await;
    let page = within("Bob's callback gives up", second).await;
    // THEN: he is turned away as expired while Alice still holds the gate
    let body = axum::body::to_bytes(page.unwrap().unwrap().into_body(), 256 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(body.contains("expired"), "{body}");
    assert_eq!(gw.fixture.exchanges().len(), 1, "Bob's code was never sent");
    hold.release.notify_one();
    let _ = within("Alice's callback finishes", first).await;
}
