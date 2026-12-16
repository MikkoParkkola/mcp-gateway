// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A Google disconnect asks Google to revoke only when no other Google
//! account is connected on the gateway: Google ends the whole grant, so one
//! owner's revoke would cut the others off. Real router, store and custody.

use super::*;

/// An owner's key under Google's issuer, the one the Google descriptor names.
fn gkey(subject: &str) -> AccountKey {
    AccountKey {
        oauth_issuer: Provider::Google.issuer().into(),
        ..key(subject)
    }
}

/// Alice and Bob both hold a Google grant on one gateway.
async fn two_owners(bob: Seed) -> Gateway {
    gateway_for(
        Provider::Google,
        true,
        &[
            (gkey("alice"), grant("alice"), Seed::Connected),
            (gkey("bob"), grant("bob"), bob),
        ],
        RevocationEndpoint::Configured,
    )
    .await
}

/// A disconnect that left Google alone says so, whatever the reason.
fn not_sent_body() -> Value {
    revoked_body("not_sent")
}

/// Another owner is connected: Alice's tokens are removed here and Google is
/// not asked, so Bob's grant survives.
#[tokio::test(flavor = "multi_thread")]
async fn google_disconnect_with_another_owner_connected_sends_nothing() {
    // GIVEN
    let gw = two_owners(Seed::Connected).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, not_sent_body()));
    assert!(gw.fixture.received().is_empty(), "no request to /revoke");
    assert_eq!(gw.fixture.state(&gkey("alice")).await, "revoked");
    assert_eq!(gw.fixture.state(&gkey("bob")).await, "connected");
}

/// A sibling that needs reconnecting may still hold live tokens at Google.
#[tokio::test(flavor = "multi_thread")]
async fn google_disconnect_with_a_reconnect_required_sibling_sends_nothing() {
    // GIVEN
    let gw = two_owners(Seed::InvalidGrant).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, not_sent_body()));
    assert!(gw.fixture.received().is_empty(), "no request to /revoke");
}

/// Control: the only Google connection still revokes.
#[tokio::test(flavor = "multi_thread")]
async fn google_disconnect_of_the_sole_holder_revokes() {
    // GIVEN
    let gw = gateway_for(
        Provider::Google,
        true,
        &[(gkey("alice"), grant("alice"), Seed::Connected)],
        RevocationEndpoint::Configured,
    )
    .await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, revoked_body("confirmed")));
    assert_eq!(gw.fixture.received(), both());
}

/// Control: a sibling already disconnected holds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn google_disconnect_beside_a_disconnected_sibling_revokes() {
    // GIVEN
    let gw = two_owners(Seed::Revoked).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, revoked_body("confirmed")));
    assert_eq!(gw.fixture.received(), both());
}

/// Two owners disconnect together: the second is alone by then, so exactly
/// one owner's tokens reach Google and nobody is left holding a grant.
#[tokio::test(flavor = "multi_thread")]
async fn google_last_two_disconnects_together_send_one_revoke() {
    // GIVEN
    let gw = two_owners(Seed::Connected).await;
    // WHEN
    let (alice, bob) = tokio::join!(
        delete(&gw, Some("alice"), ACCOUNT),
        delete(&gw, Some("bob"), ACCOUNT)
    );
    // THEN
    assert_eq!(alice.0, StatusCode::OK);
    assert_eq!(bob.0, StatusCode::OK);
    assert_eq!(gw.fixture.received().len(), 2, "one owner's two tokens");
    assert_eq!(gw.fixture.state(&gkey("alice")).await, "revoked");
    assert_eq!(gw.fixture.state(&gkey("bob")).await, "revoked");
}

/// Control: a non-Google provider keeps revoking whatever else is connected.
#[tokio::test(flavor = "multi_thread")]
async fn non_google_disconnect_still_revokes_beside_another_owner() {
    // GIVEN
    let gw = gateway(
        true,
        &[
            (key("alice"), grant("alice"), Seed::Connected),
            (key("bob"), grant("bob"), Seed::Connected),
        ],
    )
    .await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, revoked_body("confirmed")));
    assert_eq!(gw.fixture.received(), both());
}
