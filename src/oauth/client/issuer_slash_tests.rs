// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Google's issuer spelling through `initialize`: the resource advertises
//! `https://accounts.google.com/` while the authorization server's metadata
//! says `https://accounts.google.com`. Loopback servers stand in for both.

use super::*;

/// Serve the protected-resource document (advertising `advertised`) and
/// authorization-server metadata (claiming `issuer_claimed`) on `listener`.
async fn serve(
    listener: tokio::net::TcpListener,
    advertised: Option<String>,
    issuer_claimed: String,
) {
    use axum::{Router, routing::get};

    let base = format!("http://{}", listener.local_addr().unwrap());
    let as_body = serde_json::json!({
        "issuer": issuer_claimed,
        "authorization_endpoint": format!("{issuer_claimed}/authorize"),
        "token_endpoint": format!("{issuer_claimed}/token"),
    });
    let prm_body = serde_json::json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": advertised.into_iter().collect::<Vec<_>>(),
    });
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = as_body.clone();
                async move { axum::Json(body) }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let body = prm_body.clone();
                async move { axum::Json(body) }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
}

async fn bound() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (listener, base)
}

fn client_for(resource_url: &str, dir: &std::path::Path) -> OAuthClient {
    OAuthClient::new(
        Client::new(),
        "issuer-slash".to_string(),
        resource_url.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    )
}

/// Google's shape: advertised with a trailing slash, claimed without one.
#[tokio::test]
async fn an_advertised_slash_issuer_resolves_against_slashless_metadata() {
    let (listener, base) = bound().await;
    serve(listener, Some(format!("{base}/")), base.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{base}/mcp"), dir.path());

    client
        .initialize()
        .await
        .expect("the same origin, spelled with and without its slash, is one issuer");
    // Credentials are keyed by the server's own spelling, never the advertised one.
    #[cfg(feature = "webui")]
    assert_eq!(client.issuer_for_test(), Some(base.clone()));
}

/// The guard that must survive any slash rule: an advertised authorization
/// server whose metadata names a different origin is still refused.
#[tokio::test]
async fn an_advertised_server_whose_metadata_names_another_origin_is_refused() {
    let (resource_listener, resource_base) = bound().await;
    let (as_listener, as_base) = bound().await;
    serve(
        resource_listener,
        Some(as_base.clone()),
        resource_base.clone(),
    )
    .await;
    serve(as_listener, None, resource_base.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{resource_base}/mcp"), dir.path());

    let err = client
        .initialize()
        .await
        .expect_err("metadata claiming another origin than the advertised one is refused");
    assert!(
        err.to_string().contains("issuer mismatch"),
        "unexpected error: {err}"
    );
}
