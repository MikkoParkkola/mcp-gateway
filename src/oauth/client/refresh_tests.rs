// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;

// =========================================================================
// Refresh keeps the refresh token when the provider does not rotate it
// (RFC 6749 §6: the server MAY issue a new one, and may omit it)
// =========================================================================

const BACKEND: &str = "test-backend";
const RESOURCE: &str = "https://backend.example.com/mcp";

/// A token endpoint that answers every `refresh_token` grant with a fresh
/// access token. Tests call the renewal path directly, so each call refreshes.
/// It returns `rotate_once` as a new refresh token on the first refresh only
/// and omits the field otherwise. Every other grant is refused, so a test cannot
/// pass through the `client_credentials` fallback. Returns the issuer URL and
/// the refresh tokens the endpoint received, in order.
async fn serve_refresh_endpoint(
    rotate_once: Option<&'static str>,
) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::{Router, response::IntoResponse, routing::post};
    use std::collections::HashMap;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let app = Router::new().route(
        "/token",
        post(
            move |axum::Form(form): axum::Form<HashMap<String, String>>| {
                let log = Arc::clone(&log);
                async move {
                    if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
                        return axum::http::StatusCode::BAD_REQUEST.into_response();
                    }
                    let first = {
                        let mut seen = log.lock().unwrap();
                        seen.push(form.get("refresh_token").cloned().unwrap_or_default());
                        seen.len() == 1
                    };
                    let mut body = serde_json::json!({
                        "access_token": "fresh-access",
                        "token_type": "Bearer",
                        "expires_in": 30,
                    });
                    if let (true, Some(rt)) = (first, rotate_once) {
                        body["refresh_token"] = serde_json::json!(rt);
                    }
                    axum::Json(body).into_response()
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (issuer, seen)
}

/// A client whose discovery already pointed at `issuer`, holding an expired
/// access token and refresh token `rt`.
fn client_holding_refresh_token(dir: &std::path::Path, issuer: &str, rt: &str) -> OAuthClient {
    let storage = Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap());
    let mut client = OAuthClient::new(
        Client::new(),
        BACKEND.to_string(),
        RESOURCE.to_string(),
        vec![],
        storage,
        OAuthClientConfig::default(),
    );
    client.auth_metadata = Some(
        serde_json::from_value(serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
        }))
        .unwrap(),
    );
    *client.client_id.write() = Some("cid".to_string());
    *client.current_token.write() = Some(TokenInfo::from_response(
        "stale-access".to_string(),
        None,
        Some(rt.to_string()),
        Some(0),
        None,
    ));
    client
}

fn stored_refresh_token(client: &OAuthClient) -> Option<String> {
    client
        .storage
        .load(BACKEND, RESOURCE)
        .and_then(|t| t.refresh_token)
}

#[tokio::test]
async fn a_refresh_without_a_new_refresh_token_keeps_the_old_one() {
    let (issuer, seen) = serve_refresh_endpoint(None).await;
    let tmp = tempfile::tempdir().unwrap();
    let client = client_holding_refresh_token(tmp.path(), &issuer, "rt-1");

    assert!(client.attempt_background_renewal().await, "first refresh");
    assert!(
        client.attempt_background_renewal().await,
        "second refresh must not need interactive authorization"
    );

    assert_eq!(*seen.lock().unwrap(), vec!["rt-1", "rt-1"]);
    let held = client.current_token.read().clone().unwrap();
    assert_eq!(held.access_token, "fresh-access");
    assert_eq!(held.refresh_token.as_deref(), Some("rt-1"));
    assert_eq!(
        stored_refresh_token(&client).as_deref(),
        Some("rt-1"),
        "the saved token must keep the refresh token too"
    );
}

#[tokio::test]
async fn a_rotated_refresh_token_replaces_the_old_one() {
    // Rotates on the first refresh, omits on the second: the new token must
    // replace the old one and then be the one kept.
    let (issuer, seen) = serve_refresh_endpoint(Some("rt-2")).await;
    let tmp = tempfile::tempdir().unwrap();
    let client = client_holding_refresh_token(tmp.path(), &issuer, "rt-1");

    assert!(client.attempt_background_renewal().await, "first refresh");
    assert!(client.attempt_background_renewal().await, "second refresh");
    assert!(client.attempt_background_renewal().await, "third refresh");

    assert_eq!(*seen.lock().unwrap(), vec!["rt-1", "rt-2", "rt-2"]);
    assert_eq!(
        client
            .current_token
            .read()
            .clone()
            .unwrap()
            .refresh_token
            .as_deref(),
        Some("rt-2")
    );
    assert_eq!(stored_refresh_token(&client).as_deref(), Some("rt-2"));
}
