// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The code, its verifier, the client secret and the refresh token go to the
//! token endpoint only: no token request follows a redirect, to another
//! origin or on its own. The answer's body is not read, so a redirect that
//! also says `invalid_client` does not delete the registration.

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, http::StatusCode, http::header::LOCATION, routing::any};

use super::*;

const REGISTERED: &str = "registered-client";

/// The token request a row sends.
#[derive(Clone, Copy, Debug)]
enum Grant {
    Code,
    ClientCredentials,
    Refresh,
}

/// Counts its requests in `hits` and answers `status`, pointing to `location`.
fn answering(
    hits: &Arc<AtomicUsize>,
    status: StatusCode,
    location: String,
) -> axum::routing::MethodRouter {
    let hits = Arc::clone(hits);
    any(move || async move {
        hits.fetch_add(1, Ordering::SeqCst);
        (
            status,
            [(LOCATION, location)],
            r#"{"error":"invalid_client"}"#,
        )
    })
}

/// One `grant` from a fresh client to fresh servers, whose token endpoint
/// answers `status` pointing to its own origin or to another.
async fn refuses(grant: Grant, status: StatusCode, own_origin: bool) {
    let row = format!("{grant:?}, {status}, own origin: {own_origin}");
    let (asked, resent) = (Arc::default(), Arc::default());
    let landed = || answering(&resent, StatusCode::BAD_REQUEST, String::new());
    let away = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let home = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = if own_origin { &home } else { &away }.local_addr().unwrap();
    let issuer = format!("http://{}", home.local_addr().unwrap());
    let elsewhere = Router::new().route("/moved", landed());
    let token = answering(&asked, status, format!("http://{to}/moved"));
    let app = Router::new()
        .route("/token", token)
        .route("/moved", landed());
    tokio::spawn(async move { axum::serve(away, elsewhere).await });
    tokio::spawn(async move { axum::serve(home, app).await });

    let dir = tempfile::tempdir().unwrap();
    let mut client = OAuthClient::new(
        Client::new(),
        "redirected".to_string(),
        "https://mcp.example.test/".to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    );
    // What discovery sets for a sign-in server on this machine.
    client.reach = Reach::Inside;
    client.auth_metadata = Some(
        serde_json::from_value(serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "grant_types_supported": ["client_credentials"],
        }))
        .unwrap(),
    );
    *client.client_id.write() = Some(REGISTERED.to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Registered);

    let outcome = match grant {
        Grant::Code => client
            .exchange_code("code", "http://127.0.0.1:9/cb", "verifier")
            .await
            .map(|_| ()),
        Grant::ClientCredentials => client.try_client_credentials().await.map(|_| ()),
        Grant::Refresh => client.refresh_token("fixture-refresh").await.map(|_| ()),
    };
    assert_eq!(asked.load(Ordering::SeqCst), 1, "sent once: {row}");
    assert_eq!(resent.load(Ordering::SeqCst), 0, "sent again: {row}");
    let error = outcome.expect_err(&row).to_string();
    let refusal = format!("answered with a redirect ({status})");
    assert!(error.contains(&refusal), "{row}: {error}");
    assert_eq!(
        client.client_id.read().as_deref(),
        Some(REGISTERED),
        "{row}"
    );
}

async fn refuses_every_redirect(grant: Grant) {
    for status in [
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        for own_origin in [true, false] {
            refuses(grant, status, own_origin).await;
        }
    }
}

#[tokio::test]
async fn a_code_exchange_refuses_a_redirect_and_keeps_its_registration() {
    refuses_every_redirect(Grant::Code).await;
}

#[tokio::test]
async fn a_client_credentials_grant_refuses_a_redirect_and_keeps_its_registration() {
    refuses_every_redirect(Grant::ClientCredentials).await;
}

#[tokio::test]
async fn a_token_refresh_refuses_a_redirect_and_keeps_its_registration() {
    refuses_every_redirect(Grant::Refresh).await;
}
