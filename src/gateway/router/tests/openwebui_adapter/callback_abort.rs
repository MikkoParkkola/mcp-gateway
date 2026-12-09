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

async fn api_delete(gw: &Gateway, subject: &str, account: &str) -> (StatusCode, Value) {
    let request = Request::delete(format!("/accounts/v1/connections/{account}"))
        .header("authorization", format!("Bearer {API_KEY}"))
        .header("x-openwebui-assertion", assertion(subject))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(gw, request).await;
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
    assert_outcome(&outcome, "superseded_grant; provider_revoked");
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
        // THEN
        assert_outcome(&outcome, reason);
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

/// R5: the user's own refresh lands while they are at the provider. The
/// commit is fenced by a changed grant, not a disconnect: the fresh tokens
/// are dropped, and the refreshed connection keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_racing_the_exchange_fences_without_revoking() {
    // GIVEN: an expired grant, so the next use refreshes it
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    gw.fixture.token.queue(200, expired_grant(7));
    connected(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let flow = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    let key = key_of(&gw, ALICE, WORK);
    // WHEN: the refresh passes the held exchange and takes minted grant 1
    let (status, body) = held_callback(&gw, &flow, async {
        let refreshed = gw.fixture.refreshed_token(&key).await;
        assert_eq!(refreshed.as_deref(), Some(access(1).as_str()));
    })
    .await;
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
}
