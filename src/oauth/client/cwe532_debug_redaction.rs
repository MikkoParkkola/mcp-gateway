// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;

const SENTINEL: &str = "SENTINEL_SECRET_a1b2c3";

// TokenResponse::Debug must never surface the access/refresh tokens.
#[test]
fn token_response_debug_redacts_tokens() {
    let r = TokenResponse {
        access_token: SENTINEL.to_string(),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(3600),
        refresh_token: Some(format!("{SENTINEL}-refresh")),
        scope: Some("read".to_string()),
    };
    let dbg = format!("{r:?}");
    assert!(!dbg.contains(SENTINEL), "leaked token: {dbg}");
    assert!(
        dbg.contains("<redacted>"),
        "missing redaction marker: {dbg}"
    );
    assert!(
        dbg.contains("Bearer"),
        "token_type should stay visible: {dbg}"
    );
}

// ClientRegistrationResponse::Debug must never surface the issued secret.
#[test]
fn client_registration_response_debug_redacts_secret() {
    let r = ClientRegistrationResponse {
        client_id: "client-123".to_string(),
        client_secret: Some(SENTINEL.to_string()),
    };
    let dbg = format!("{r:?}");
    assert!(!dbg.contains(SENTINEL), "leaked client_secret: {dbg}");
    assert!(
        dbg.contains("<redacted>"),
        "missing redaction marker: {dbg}"
    );
    assert!(
        dbg.contains("client-123"),
        "client_id should stay visible: {dbg}"
    );
}

// OAuthClientConfig::Debug must never surface the fixed client secret.
#[test]
fn oauth_client_config_debug_redacts_client_secret() {
    let cfg = OAuthClientConfig {
        client_secret: Some(SENTINEL.to_string()),
        client_id: Some("client-123".to_string()),
        ..Default::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(SENTINEL), "leaked client_secret: {dbg}");
    assert!(
        dbg.contains("<redacted>"),
        "missing redaction marker: {dbg}"
    );
    assert!(
        dbg.contains("client-123"),
        "client_id should stay visible: {dbg}"
    );
}
