// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Post-exchange aborts (design §6.2 steps 9-11, §6.3; rows T-C05a, T-C05c,
//! T-ABORT, T-R2-1, T-R2-2): nothing is committed. The fresh tokens are
//! revoked at the provider only when a disconnect of the same account fenced
//! the commit; every other failure drops them without telling the provider,
//! because a provider such as Google revokes the user's whole grant to the
//! project, including the connection they already have.

use std::time::Duration;

use super::*;
use crate::test_pause::within;

/// The page's word on a dropped consent.
const KEPT: &str = "new sign-in not saved, existing connection unchanged";

fn refresh(n: u32) -> String {
    format!("fresh-refresh-{n}-5c1d")
}

fn access(n: u32) -> String {
    format!("fresh-access-{n}-9e4a")
}

/// Connects `account` for `subject` with a first, successful journey.
async fn connected(gw: &Gateway, subject: &str, token: &str, account: &str) {
    let flow = begin(gw, subject, token, account).await;
    assert_outcome(&complete(gw, &flow).await, "connected");
}

/// The connection `subject` had before is still in place and usable, and
/// nothing was sent to the provider's `/revoke`.
async fn assert_kept(gw: &Gateway, subject: &str, account: &str, token: &str) {
    let key = key_of(gw, subject, account);
    assert_eq!(
        gw.fixture.state(&key).await,
        "connected",
        "{subject}/{account}"
    );
    assert_eq!(
        gw.fixture.access_token(&key).await.as_deref(),
        Some(token),
        "{subject}/{account} keeps its working grant"
    );
    assert!(
        gw.fixture.received().is_empty(),
        "nothing revoked: {:?}",
        gw.fixture.received()
    );
}

/// How many times the fake `/revoke` received `token`.
fn revoked(gw: &Gateway, token: &str) -> usize {
    gw.fixture
        .received()
        .iter()
        .filter(|(sent, _)| sent == token)
        .count()
}

fn delete_request(subject: &str, account: &str) -> Request<Body> {
    Request::delete(format!("/accounts/v1/connections/{account}"))
        .header("authorization", format!("Bearer {API_KEY}"))
        .header("x-openwebui-assertion", assertion(subject))
        .body(Body::empty())
        .unwrap()
}

async fn api_delete(gw: &Gateway, subject: &str, account: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(gw, delete_request(subject, account)).await;
    (status, serde_json::from_str(&body).unwrap())
}

/// A grant response that fails validation, with its own tokens.
fn scripted(scope: &str, token_type: &str, with_refresh: bool) -> Value {
    let mut body = json!({"access_token": "scripted-access-3e8b", "token_type": token_type,
                          "expires_in": 3600, "scope": scope});
    if with_refresh {
        body["refresh_token"] = json!("scripted-refresh-6f0a");
    }
    body
}

/// T-C05a: a revoke lands while the user is at the provider. The callback's
/// commit is fenced, the account stays revoked, and the fresh refresh token
/// is revoked once.
#[tokio::test(flavor = "multi_thread")]
async fn t_c05a_callback_after_revoke_is_fenced_and_revokes_fresh_tokens() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let first = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &first).await, "connected");
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_eq!(api_delete(&gw, ALICE, WORK).await.0, StatusCode::OK);
    // WHEN
    let outcome = complete(&gw, &flow).await;
    // THEN
    assert_outcome(&outcome, "superseded_grant; the provider has ended");
    let status = journey_status(&gw, ALICE, &flow.id).await;
    assert_eq!(status["status"], "failed");
    assert_eq!(status["reason"], "superseded_grant");
    assert_eq!(
        gw.fixture.exchanges().len(),
        2,
        "the fence acts after the exchange"
    );
    assert_eq!(revoked(&gw, &refresh(2)), 1);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
    assert_eq!(fenced_audit(&gw), ["revoke_fresh_tokens"]);
}

/// A connected account is disconnected while its owner is at the provider,
/// so the callback that follows is fenced by the disconnect.
async fn fenced_by_a_disconnect(gw: &Gateway) -> Flow {
    connected(gw, ALICE, ALICE_TOKEN, WORK).await;
    let flow = begin(gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_eq!(api_delete(gw, ALICE, WORK).await.0, StatusCode::OK);
    flow
}

/// The `reason` of every `account_grant_fenced` audit row, in order.
pub(super) fn fenced_audit(gw: &Gateway) -> Vec<String> {
    // The row's own fields may sit at the top or inside the envelope.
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

/// Review R1-2: the disconnect fence holds even when the journey's own status
/// write fails afterwards: the fresh tokens are still revoked, and the page
/// reports the failed write.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_fence_revokes_even_when_the_status_write_fails() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let flow = fenced_by_a_disconnect(&gw).await;
    gw.fixture.fail_journeys_write_after_exchange();
    // WHEN
    let outcome = complete(&gw, &flow).await;
    // THEN
    assert_outcome(&outcome, "storage_unavailable; the provider has ended");
    assert_eq!(revoked(&gw, &refresh(2)), 1);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
}

/// T-C05a, revocation outcomes: on the disconnect path a failed `/revoke` is
/// reported as failed, and a provider with no revocation endpoint configured
/// is reported as unsupported and never contacted.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_fence_reports_how_the_revoke_went() {
    // GIVEN: a 503 at `/revoke`
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let flow = fenced_by_a_disconnect(&gw).await;
    gw.fixture.answer(503);
    // WHEN / THEN
    let outcome = complete(&gw, &flow).await;
    assert_outcome(&outcome, "its access may still be active at the provider");
    assert_outcome(&outcome, "myaccount.google.com/connections");
    assert!(!outcome.2.contains("provider_revoke"), "{}", outcome.2);
    assert_eq!(revoked(&gw, &refresh(2)), 1);
    // GIVEN: no revocation endpoint
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Absent).await;
    let flow = fenced_by_a_disconnect(&gw).await;
    // WHEN / THEN
    let outcome = complete(&gw, &flow).await;
    assert_outcome(&outcome, "its access may still be active at the provider");
    assert!(!outcome.2.contains("provider_revoke"), "{}", outcome.2);
    assert!(
        gw.fixture.received().is_empty(),
        "{:?}",
        gw.fixture.received()
    );
}

/// T-C05c, T-ABORT (validation arms): a narrower scope, a non-Bearer token
/// and a missing refresh token under `access_type=offline` each commit
/// nothing, revoke nothing, and leave the user's working connection alone.
#[tokio::test(flavor = "multi_thread")]
async fn t_c05c_invalid_grants_are_refused_and_dropped() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let cases = [
        (scripted("other.scope", "Bearer", true), "scope_missing"),
        (
            scripted("fixture.read", "mac", true),
            "unexpected_token_form",
        ),
        (
            scripted("fixture.read", "Bearer", false),
            "no_refresh_token",
        ),
    ];
    for (response, reason) in cases {
        let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
        gw.fixture.token.queue(200, response);
        // WHEN
        let outcome = complete(&gw, &flow).await;
        // THEN
        assert_outcome(&outcome, &format!("{reason}; {KEPT}"));
        let status = journey_status(&gw, ALICE, &flow.id).await;
        assert_eq!(status["status"], "failed");
        assert_eq!(status["reason"], reason);
        assert_kept(&gw, ALICE, WORK, &access(1)).await;
    }
    assert_eq!(gw.fixture.exchanges().len(), 4);
}

/// The code exchange itself refused: `invalid_grant` is the provider's
/// verdict, anything else is an outage. Neither commits a grant, and with no
/// tokens issued there is nothing to revoke.
#[tokio::test(flavor = "multi_thread")]
async fn t_exchange_refusal_maps_to_a_closed_reason_and_commits_nothing() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let cases = [
        (400, json!({"error": "invalid_grant"}), "provider_error"),
        (
            503,
            json!({"error": "temporarily_unavailable"}),
            "provider_unavailable",
        ),
    ];
    for (code, body, reason) in cases {
        let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
        gw.fixture.token.queue(code, body);
        // WHEN
        let outcome = complete(&gw, &flow).await;
        // THEN: the whole message, not only the reason
        assert_outcome(&outcome, &format!("{reason}; {KEPT}"));
        let status = journey_status(&gw, ALICE, &flow.id).await;
        assert_eq!(status["status"], "failed", "{reason}");
        assert_eq!(status["reason"], reason);
        assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
    }
    assert!(gw.fixture.received().is_empty(), "no token was ever issued");
}

/// T-ABORT (store and audit arms): a failed pre-commit audit write and a
/// failed commit abort like any other: the fresh tokens are dropped, not
/// revoked, and each user's existing connection keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn t_abort_audit_and_storage_failures_drop_and_keep_the_connection() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    connected(&gw, ALICE, ALICE_TOKEN, HOME).await;
    let audit = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let storage = begin(&gw, ALICE, ALICE_TOKEN, HOME).await;
    // WHEN
    let log = gw.state.transparency_log.as_ref().unwrap();
    log.fail_next_append_for_test();
    let audit_out = complete(&gw, &audit).await;
    gw.fixture.fail_next_commit();
    let storage_out = complete(&gw, &storage).await;
    // THEN
    assert_outcome(&audit_out, &format!("audit_unavailable; {KEPT}"));
    assert_outcome(&storage_out, &format!("storage_unavailable; {KEPT}"));
    assert_kept(&gw, ALICE, WORK, &access(1)).await;
    assert_kept(&gw, ALICE, HOME, &access(2)).await;
    let status = journey_status(&gw, ALICE, &storage.id).await;
    assert_eq!(status["status"], "failed");
    assert_eq!(status["reason"], "storage_unavailable");
}

/// T-ABORT (no revocation endpoint configured): the abort still happens, the
/// provider is never contacted, and the page says the connection is kept.
#[tokio::test(flavor = "multi_thread")]
async fn t_abort_without_a_revocation_endpoint_keeps_the_connection() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Absent).await;
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    gw.fixture
        .token
        .queue(200, scripted("other.scope", "Bearer", true));
    // WHEN
    let outcome = complete(&gw, &flow).await;
    // THEN
    assert_outcome(&outcome, &format!("scope_missing; {KEPT}"));
    assert!(gw.fixture.received().is_empty());
}

/// T-R2-1: the grant is published and the later `journeys.json` write fails.
/// The page still reports the connection and every principal keeps using the
/// authority. The next journey read heals from the renamed file (§5.2).
#[tokio::test(flavor = "multi_thread")]
async fn t_r2_1_journeys_write_failure_after_commit_does_not_poison_the_authority() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    for grant in [expired_grant(1), minted_grant(2), minted_grant(3)] {
        gw.fixture.token.queue(200, grant);
    }
    let bob = begin(&gw, BOB, BOB_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &bob).await, "connected");
    let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    gw.fixture.fail_journeys_write_after_exchange();
    // WHEN
    let outcome = complete(&gw, &alice).await;
    // THEN
    assert_outcome(&outcome, "connected; status unavailable");
    let alice_token = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
    assert_eq!(alice_token.as_deref(), Some("fresh-access-2-9e4a"));
    let bob_key = key_of(&gw, BOB, WORK);
    assert_eq!(
        gw.fixture.access_token(&bob_key).await.as_deref(),
        Some("fresh-access-1-9e4a")
    );
    assert_eq!(
        gw.fixture.refreshed_token(&bob_key).await.as_deref(),
        Some("fresh-access-3-9e4a"),
        "B refreshes"
    );
    let status = journey_status(&gw, ALICE, &alice.id).await;
    assert_eq!(status["status"], "connected", "{status}");
    assert!(
        gw.fixture.received().is_empty(),
        "a durable grant is never revoked"
    );
}

/// Holds A's callback at `/token`, runs `during`, then releases it.
async fn held_callback(
    gw: &Gateway,
    flow: &Flow,
    during: impl std::future::Future<Output = ()>,
) -> (StatusCode, String) {
    let hold = gw.fixture.token.hold();
    let request = callback_request(&code_query(flow), &[&flow.cookie]);
    let pending = tokio::spawn(gw.router.clone().oneshot(request));
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("callback reached /token");
    during.await;
    hold.release.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("held callback finished")
        .unwrap()
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// T-R2-2: a journey swept (a) or superseded (b) during the exchange window
/// is never resurrected; the fresh tokens are dropped, and the connection
/// each user already had keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn t_r2_2_journey_gone_during_exchange_commits_nothing() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    connected(&gw, BOB, BOB_TOKEN, WORK).await;
    let swept = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let superseded = begin(&gw, BOB, BOB_TOKEN, WORK).await;
    // WHEN: (b) first, since (a)'s clock jump would also expire (b)
    let (b_status, b_body) = held_callback(&gw, &superseded, async {
        let _ = create(&gw, BOB, WORK).await;
    })
    .await;
    let (a_status, a_body) = held_callback(&gw, &swept, async {
        gw.fixture.advance(601);
        let _ = journey_status(&gw, ALICE, &swept.id).await;
    })
    .await;
    // THEN
    for (status, body) in [(a_status, &a_body), (b_status, &b_body)] {
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains(&format!("journey_gone; {KEPT}")), "{body}");
    }
    for (subject, flow, n) in [(ALICE, &swept, 1), (BOB, &superseded, 2)] {
        assert_eq!(
            journey_status(&gw, subject, &flow.id).await["status"],
            "expired"
        );
        assert_kept(&gw, subject, WORK, &access(n)).await;
    }
}

/// R1: the clock cannot be read once the exchange returns. Nothing is
/// committed, the fresh tokens are dropped, and the connection stays.
#[tokio::test]
async fn a_clock_lost_during_the_exchange_drops_and_keeps_the_connection() {
    // GIVEN: one thread, so the forced clock is the callback's clock too
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let forced = std::cell::RefCell::new(None);
    // WHEN
    let (status, body) = held_callback(&gw, &flow, async {
        *forced.borrow_mut() = Some(crate::clock::test_clock::before_epoch());
    })
    .await;
    drop(forced.take());
    // THEN
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains(&format!("provider_unavailable; {KEPT}")),
        "{body}"
    );
    assert_eq!(gw.fixture.exchanges().len(), 2, "the exchange completed");
    assert_kept(&gw, ALICE, WORK, &access(1)).await;
}

/// A callback running on its own task.
type Pending = tokio::task::JoinHandle<Result<axum::response::Response, std::convert::Infallible>>;

/// Fires `flow`'s provider redirect without waiting for its page.
pub(super) fn spawn_callback(gw: &Gateway, flow: &Flow) -> Pending {
    let redirect = callback_request(&code_query(flow), &[&flow.cookie]);
    tokio::spawn(gw.router.clone().oneshot(redirect))
}

/// Starts `flow`'s callback and reports whether it had to wait for another
/// callback's turn on the account (`true`) or went on to exchange its code
/// at `/token` (`false`).
pub(super) async fn queue_or_exchange(gw: &Gateway, flow: &Flow) -> (bool, Pending) {
    let waiting = gw.fixture.callback_queued();
    let (at_token, exchanging) = tokio::sync::oneshot::channel::<()>();
    gw.fixture.token.on_next_request(move || {
        let _ = at_token.send(());
    });
    let pending = spawn_callback(gw, flow);
    let queued = within("the callback queues or exchanges", async {
        tokio::select! {
            () = waiting.notified() => true,
            _ = exchanging => false,
        }
    })
    .await;
    (queued, pending)
}

/// The page says the sign-in was saved and its journey status recorded.
fn assert_connected(body: &str) {
    assert!(body.contains("Account connection: connected"), "{body}");
    assert!(!body.contains("status unavailable"), "{body}");
}

/// Status and body of a callback the test spawned.
pub(super) async fn page_of(pending: Pending) -> (StatusCode, String) {
    let response = within("the callback finishes", pending)
        .await
        .unwrap()
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Review R1-1: at Google a revoke ends the user's whole grant, so a
/// disconnect-fenced callback that revokes after a newer sign-in for the same
/// account was saved would end that new connection too. A second callback for
/// the account therefore exchanges only once the first one's revoke is done.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconnect_waits_for_the_revoke_of_a_disconnect_fenced_callback() {
    // GIVEN: callback A is fenced by a disconnect and parked at `/revoke`
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let a = fenced_by_a_disconnect(&gw).await;
    let parked = gw.fixture.hold_revoke();
    let a_pending = spawn_callback(&gw, &a);
    within("A reaches /revoke", parked.entered.notified()).await;
    let exchanges = gw.fixture.exchanges().len();
    // WHEN: a new sign-in B for the account calls back
    let b = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let (queued, b_pending) = queue_or_exchange(&gw, &b).await;
    // THEN: B waits for A's turn instead of exchanging
    assert!(queued, "B exchanged while A's revoke was still pending");
    assert_eq!(gw.fixture.exchanges().len(), exchanges);
    parked.release.notify_one();
    let (a_status, a_body) = page_of(a_pending).await;
    assert_eq!(a_status, StatusCode::OK, "{a_body}");
    assert!(
        a_body.contains("superseded_grant; the provider has ended"),
        "{a_body}"
    );
    let (b_status, b_body) = page_of(b_pending).await;
    assert_eq!(b_status, StatusCode::OK, "{b_body}");
    assert_connected(&b_body);
    assert_eq!(revoked(&gw, &refresh(2)), 1, "A's fresh token");
    assert_eq!(revoked(&gw, &refresh(3)), 0, "B's grant is never revoked");
    let key = key_of(&gw, ALICE, WORK);
    assert_eq!(
        gw.fixture.access_token(&key).await.as_deref(),
        Some(access(3).as_str())
    );
}

/// Round 2: a disconnect revokes the old grant at the provider, and at Google
/// that ends every connection the user has to the project. A sign-in for the
/// same account that calls back meanwhile waits until the revoke is over, so
/// the connection it saves is not one the revoke ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waits_for_the_revoke_of_a_direct_disconnect() {
    // GIVEN: Alice disconnects; the old refresh token is revoked and the
    // final, access-token revoke is parked
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let parked = gw.fixture.hold_final_revoke();
    let disconnect = tokio::spawn(gw.router.clone().oneshot(delete_request(ALICE, WORK)));
    within("the disconnect reaches /revoke", parked.entered.notified()).await;
    // WHEN: she signs in again before that revoke returns
    let again = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let (queued, pending) = queue_or_exchange(&gw, &again).await;
    // THEN
    assert!(
        queued,
        "the sign-in exchanged during the disconnect's revoke"
    );
    parked.release.notify_one();
    let answered = within("the disconnect answers", disconnect).await;
    assert_eq!(answered.unwrap().unwrap().status(), StatusCode::OK);
    let (status, body) = page_of(pending).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_connected(&body);
    assert_eq!(revoked(&gw, &refresh(2)), 0, "the new grant stays");
    let saved = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
    assert_eq!(saved.as_deref(), Some(access(2).as_str()));
}

/// Round 2: the callback lock is per account, so a revoke parked for Alice's
/// account holds up no sign-in of anyone else.
#[tokio::test(flavor = "multi_thread")]
async fn an_unrelated_account_is_not_held_by_a_parked_revoke() {
    // GIVEN: Alice's callback is fenced by her disconnect and parked at `/revoke`
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let alice = fenced_by_a_disconnect(&gw).await;
    let parked = gw.fixture.hold_revoke();
    let alice_pending = spawn_callback(&gw, &alice);
    within(
        "Alice's callback reaches /revoke",
        parked.entered.notified(),
    )
    .await;
    // WHEN: Bob signs in to his own work account
    let bob = begin(&gw, BOB, BOB_TOKEN, WORK).await;
    let bob_page = within("Bob's sign-in completes", complete(&gw, &bob)).await;
    // THEN
    assert_outcome(&bob_page, "connected");
    assert_connected(&bob_page.2);
    parked.release.notify_one();
    let (status, body) = page_of(alice_pending).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Which `/revoke` call of a disconnect the test parks.
#[derive(Clone, Copy)]
enum RevokeCall {
    /// The refresh token's: nothing has reached the provider yet.
    First,
    /// The access token's, the last one.
    Final,
}

/// Alice disconnects, and once the chosen revoke call is parked her client
/// hangs up, dropping the DELETE request. Returns that call's release.
async fn disconnect_dropped_mid_revoke(
    gw: &Gateway,
    call: RevokeCall,
) -> std::sync::Arc<tokio::sync::Notify> {
    connected(gw, ALICE, ALICE_TOKEN, WORK).await;
    let parked = match call {
        RevokeCall::First => gw.fixture.hold_revoke(),
        RevokeCall::Final => gw.fixture.hold_final_revoke(),
    };
    let request = tokio::spawn(gw.router.clone().oneshot(delete_request(ALICE, WORK)));
    within(
        "the disconnect parks a revoke call",
        parked.entered.notified(),
    )
    .await;
    request.abort();
    let joined = request.await;
    assert!(
        joined.is_err_and(|failed| failed.is_cancelled()),
        "the DELETE request was cancelled, not finished"
    );
    parked.release
}

/// Round 3: a client hanging up mid-disconnect does not cut the account's
/// lock short; a sign-in calling back meanwhile still waits for the revoke.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_disconnect_still_holds_off_a_sign_in() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let release = disconnect_dropped_mid_revoke(&gw, RevokeCall::Final).await;
    // WHEN
    let again = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let (queued, pending) = queue_or_exchange(&gw, &again).await;
    // THEN
    assert!(
        queued,
        "the sign-in exchanged once the disconnect was dropped"
    );
    release.notify_one();
    let (status, body) = page_of(pending).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_connected(&body);
}

/// Round 3: the same hang-up still delivers the revoke; the old grant's
/// access token reaches the provider once the parked call is let go.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_disconnect_still_revokes_at_the_provider() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let release = disconnect_dropped_mid_revoke(&gw, RevokeCall::Final).await;
    // WHEN
    release.notify_one();
    // THEN
    within("the access token reaches /revoke", async {
        while revoked(&gw, &access(1)) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(revoked(&gw, &refresh(1)), 1);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
}

/// Round 3, reverse order: a disconnect that arrives while the account's
/// callback is held in its code exchange waits for that callback, then
/// revokes what it saved. Both finish and the account ends revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_during_a_held_exchange_runs_after_it() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let waiting = gw.fixture.callback_queued();
    let mut disconnect = None;
    // WHEN: the disconnect starts while the exchange sits at `/token`
    let (status, body) = held_callback(&gw, &flow, async {
        let request = gw.router.clone().oneshot(delete_request(ALICE, WORK));
        disconnect = Some(tokio::spawn(request));
        within("the disconnect queues", waiting.notified()).await;
    })
    .await;
    // THEN
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_connected(&body);
    let answered = within("the disconnect answers", disconnect.unwrap()).await;
    assert_eq!(answered.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
    assert_eq!(revoked(&gw, &refresh(2)), 1, "the grant the callback saved");
}

/// Round 4: a client hanging up after the tombstone, while the first revoke
/// call is parked at the provider before the fixture records it, still gets
/// both old tokens revoked there.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_dropped_at_its_unrecorded_first_revoke_still_sends_it() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let release = disconnect_dropped_mid_revoke(&gw, RevokeCall::First).await;
    assert!(
        gw.fixture.received().is_empty(),
        "the parked first call is not recorded yet"
    );
    // WHEN
    release.notify_one();
    // THEN
    within("the old access token reaches /revoke", async {
        while revoked(&gw, &access(1)) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(revoked(&gw, &refresh(1)), 1);
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
}

/// Round 4: a disconnect cancelled while it still waits for the account's
/// lock has changed nothing, so it must do nothing later either: the sign-in
/// holding the lock is saved and nothing is revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_cancelled_while_queued_changes_nothing() {
    // GIVEN: a sign-in holds the account's lock in its code exchange
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let waiting = gw.fixture.callback_queued();
    // WHEN: a disconnect queues behind it, then its client hangs up
    let (status, body) = held_callback(&gw, &flow, async {
        let request = gw.router.clone().oneshot(delete_request(ALICE, WORK));
        let request = tokio::spawn(request);
        within("the disconnect queues", waiting.notified()).await;
        request.abort();
        let joined = request.await;
        assert!(joined.is_err_and(|failed| failed.is_cancelled()));
    })
    .await;
    // THEN: taking the account's own lock waits for anything still queued
    // for it (first come, first served), so a leftover disconnect would have
    // run by now; the saved grant must still be stored and nothing revoked
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_connected(&body);
    let key = key_of(&gw, ALICE, WORK);
    drop(within("the account's lock", gw.fixture.account_turn(&key)).await);
    let stored = gw.fixture.access_token(&key).await;
    assert_eq!(
        stored.as_deref(),
        Some(access(2).as_str()),
        "not tombstoned"
    );
    assert!(
        gw.fixture.received().is_empty(),
        "the cancelled disconnect revoked {:?}",
        gw.fixture.received()
    );
}

/// Alice connects with a grant that is already expired, then starts a new
/// sign-in for the same account.
async fn stale_grant_and_new_sign_in(gw: &Gateway) -> Flow {
    gw.fixture.token.queue(200, expired_grant(7));
    connected(gw, ALICE, ALICE_TOKEN, WORK).await;
    begin(gw, ALICE, ALICE_TOKEN, WORK).await
}

/// Holds `flow`'s exchange at `/token` while Alice's expired grant refreshes
/// to minted grant 1, so the commit that follows finds the grant changed.
async fn refreshed_meanwhile(gw: &Gateway, flow: &Flow) -> (StatusCode, String) {
    let key = key_of(gw, ALICE, WORK);
    held_callback(gw, flow, async {
        let used = gw.fixture.refreshed_token(&key).await;
        assert_eq!(used.as_deref(), Some(access(1).as_str()), "the refresh won");
    })
    .await
}

/// R5: the user's own refresh lands while they are at the provider. The
/// commit is fenced by a changed grant, not a disconnect: the fresh tokens
/// are dropped, and the refreshed connection keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_racing_the_exchange_fences_without_revoking() {
    // GIVEN: an expired grant, so the next use refreshes it
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let flow = stale_grant_and_new_sign_in(&gw).await;
    // WHEN: the refresh passes the held exchange and takes minted grant 1
    let (status, body) = refreshed_meanwhile(&gw, &flow).await;
    // THEN
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains(&format!("superseded_grant; {KEPT}")),
        "{body}"
    );
    assert_eq!(
        journey_status(&gw, ALICE, &flow.id).await["reason"],
        "superseded_grant"
    );
    assert_kept(&gw, ALICE, WORK, &access(1)).await;
    assert_eq!(fenced_audit(&gw), ["drop_fresh_tokens"]);
}

/// Round 2: when the changed-grant fence cannot record the journey's status
/// either, the fresh tokens are still only dropped. The page names the failed
/// write, and the refreshed connection stays usable.
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_grant_fence_with_a_failed_status_write_drops() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let flow = stale_grant_and_new_sign_in(&gw).await;
    gw.fixture.fail_journeys_write_after_exchange();
    // WHEN
    let (status, body) = refreshed_meanwhile(&gw, &flow).await;
    // THEN
    assert_eq!(status, StatusCode::OK, "{body}");
    let expected = format!("storage_unavailable; {KEPT}");
    assert!(body.contains(&expected), "{body}");
    assert_kept(&gw, ALICE, WORK, &access(1)).await;
    assert_eq!(fenced_audit(&gw), ["drop_fresh_tokens"]);
}
