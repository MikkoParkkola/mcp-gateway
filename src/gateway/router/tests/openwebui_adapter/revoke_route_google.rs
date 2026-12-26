// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A Google disconnect asks Google to revoke only when no other Google
//! account is connected on the gateway: Google ends the whole grant, so one
//! owner's revoke would cut the others off. Real router, store and custody.
//! The descriptor names Google's own issuer; a descriptor merely labelled
//! `google` on another issuer is revoked as before.

use super::*;

const GOOGLE_ISSUER: &str = "https://accounts.google.com";

/// An owner's key under Google's issuer, the one the Google descriptor names.
fn gkey(subject: &str) -> AccountKey {
    AccountKey {
        oauth_issuer: GOOGLE_ISSUER.into(),
        ..key(subject)
    }
}

/// The parent's configuration with its one descriptor under `issuer`, labelled
/// `label`.
fn google_config(env: &std::path::Path, issuer: &str, label: &str) -> crate::config::Config {
    let mut config = config(env, true);
    let descriptors = config.accounts.as_mut().unwrap().descriptors.as_mut();
    let descriptor = descriptors.unwrap().get_mut(ACCOUNT).unwrap();
    descriptor.provider = label.into();
    descriptor.issuer = Some(issuer.into());
    config
}

/// One gateway whose only descriptor is Google's, seeded with `seeds`.
async fn google_gateway(
    issuer: &str,
    seeds: &[(AccountKey, crate::personal_accounts::GrantRecord, Seed)],
) -> Gateway {
    gateway_under(issuer, "google", seeds).await
}

/// One gateway whose only descriptor names `issuer` under provider `label`.
async fn gateway_under(
    issuer: &str,
    label: &str,
    seeds: &[(AccountKey, crate::personal_accounts::GrantRecord, Seed)],
) -> Gateway {
    let dir = crate::test_dir_keep::kept_tempdir();
    let env = dir.path().join("adapter.env");
    crate::gateway::test_helpers::write_owner_only(
        &env,
        format!("OWUI_ROUTE_HMAC={HMAC}\nOWUI_ROUTE_STORE=UVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE=\n"),
    )
    .unwrap();
    let config = google_config(&env, issuer, label);
    let auth = Arc::new(ResolvedAuthConfig::from_config(
        &config.auth,
        crate::gateway::record_principal::TEST_RECORD_KEY,
    ));
    let (mut state, _store) = test_router_app_state_with(StreamingConfig::default(), config).await;
    let log = crate::security::transparency_log::TransparencyLogConfig {
        enabled: true,
        path: dir.path().join("audit.ndjson").display().to_string(),
        key_id: "fixture".into(),
        ..crate::security::transparency_log::TransparencyLogConfig::default()
    };
    let logger = crate::security::TransparencyLogger::open(Arc::new(log)).unwrap();
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.live_config = Arc::new(crate::config_reload::LiveConfig::with_auth(
            (*state.live_config.get()).clone(),
            auth,
        ));
        state.transparency_log = Some(Arc::new(logger));
    }
    let fixture = RevokeFixture::start_google(ACCOUNT, RESOURCE, seeds).await;
    let router = create_router_with_accounts(Arc::clone(&state), None, Some(fixture.handles()));
    Gateway {
        router,
        fixture,
        state,
        dir,
    }
}

/// Alice and Bob both hold a Google grant on one gateway.
async fn two_owners(bob: Seed) -> Gateway {
    google_gateway(
        GOOGLE_ISSUER,
        &[
            (gkey("alice"), grant("alice"), Seed::Connected),
            (gkey("bob"), grant("bob"), bob),
        ],
    )
    .await
}

/// A disconnect that left Google alone says so, whatever the reason, and
/// names the place where the person can end the access.
fn assert_not_sent(status: StatusCode, mut body: Value) {
    let note = body
        .as_object_mut()
        .and_then(|fields| fields.remove("note"));
    assert_eq!((status, body), (StatusCode::OK, revoked_body("not_sent")));
    let note = note.as_ref().and_then(Value::as_str).unwrap_or_default();
    assert!(note.contains("Google was not asked"), "note: {note:?}");
    assert!(note.contains("myaccount.google.com/connections"), "{note}");
}

/// A server that signs in with OAuth may be Google's until its provider has
/// been read, so the only Google account is not revoked beside it.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_is_not_revoked_while_a_google_server_is_configured() {
    // GIVEN
    let seeds = [(gkey("alice"), grant("alice"), Seed::Connected)];
    let gw = google_gateway(GOOGLE_ISSUER, &seeds).await;
    let config = serde_json::json!({
        "http_url": "https://mail.fixture.test/mcp",
        "oauth": {"enabled": true},
    });
    let server = crate::backend::Backend::new(
        "google-server",
        serde_json::from_value(config).expect("a server config"),
        &crate::config::FailsafeConfig::default(),
        std::time::Duration::from_secs(60),
    );
    assert!(gw.state.backends.register(Arc::new(server)));
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_not_sent(status, body);
    assert!(gw.fixture.received().is_empty(), "no request to /revoke");
    assert_eq!(gw.fixture.state(&gkey("alice")).await, "revoked");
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
    assert_not_sent(status, body);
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
    assert_not_sent(status, body);
    assert!(gw.fixture.received().is_empty(), "no request to /revoke");
}

/// Control: the only Google connection still revokes.
#[tokio::test(flavor = "multi_thread")]
async fn google_disconnect_of_the_sole_holder_revokes() {
    // GIVEN
    let seeds = [(gkey("alice"), grant("alice"), Seed::Connected)];
    let gw = google_gateway(GOOGLE_ISSUER, &seeds).await;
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

/// Control: a descriptor merely labelled `google` on another issuer is not
/// Google's, so a disconnect beside another owner revokes as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_google_label_on_another_issuer_still_revokes_beside_another_owner() {
    // GIVEN
    let seeds = [
        (key("alice"), grant("alice"), Seed::Connected),
        (key("bob"), grant("bob"), Seed::Connected),
    ];
    let gw = google_gateway(ISSUER, &seeds).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_eq!((status, body), (StatusCode::OK, revoked_body("confirmed")));
    assert_eq!(gw.fixture.received(), both());
}

/// The issuer alone decides: Google's issuer under another provider label is
/// Google's, so a disconnect beside another owner still sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn google_issuer_under_another_label_still_withholds_beside_another_owner() {
    // GIVEN
    let seeds = [
        (gkey("alice"), grant("alice"), Seed::Connected),
        (gkey("bob"), grant("bob"), Seed::Connected),
    ];
    let gw = gateway_under(GOOGLE_ISSUER, "workspace", &seeds).await;
    // WHEN
    let (status, body) = delete(&gw, Some("alice"), ACCOUNT).await;
    // THEN
    assert_not_sent(status, body);
    assert!(gw.fixture.received().is_empty(), "no request to /revoke");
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
