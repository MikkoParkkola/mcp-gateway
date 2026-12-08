// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Discovery: path-aware protected-resource metadata, its `resource` binding,
//! and the operator issuer pin.

use super::*;

use axum::{Router, response::IntoResponse, routing::get};
use serde_json::{Value, json};

const PRM: &str = "/.well-known/oauth-protected-resource";
const ASM: &str = "/.well-known/oauth-authorization-server";

/// Bind a loopback port, build the served documents from its base URL
/// (`http://127.0.0.1:<port>`), and serve them; any other path is a 404.
async fn serve(docs: impl FnOnce(&str) -> Vec<(String, Value)>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut app = Router::new();
    for (path, body) in docs(&base) {
        app = app.route(
            &path,
            get(move || {
                let body = body.clone();
                async move { axum::Json(body).into_response() }
            }),
        );
    }
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

/// A separate authorization server whose metadata claims `<base><suffix>`.
async fn auth_server(issuer_suffix: &'static str) -> String {
    serve(|base| {
        vec![(
            ASM.to_string(),
            json!({
                "issuer": format!("{base}{issuer_suffix}"),
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
            }),
        )]
    })
    .await
}

async fn init(resource_url: &str, pin: Option<&str>) -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let mut client = OAuthClient::new(
        Client::new(),
        "discovery".to_string(),
        resource_url.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap()),
        OAuthClientConfig {
            issuer: pin.map(str::to_string),
            ..Default::default()
        },
    );
    client.initialize().await
}

fn err_text(r: Result<()>) -> String {
    r.expect_err("initialize must refuse").to_string()
}

// ── Path-aware discovery and the `resource` binding (RFC 9728 §3.1, §3.3) ──

#[tokio::test]
async fn a_resource_publishing_only_path_aware_metadata_is_discovered() {
    let auth = auth_server("").await;
    let base = serve(|b| {
        vec![(
            format!("{PRM}/mcp/v1"),
            json!({ "resource": format!("{b}/mcp/v1"), "authorization_servers": [auth] }),
        )]
    })
    .await;
    init(&format!("{base}/mcp/v1"), None)
        .await
        .expect("path-aware metadata leads to the advertised authorization server");
}

#[tokio::test]
async fn a_path_aware_document_naming_another_resource_is_refused_without_fallback() {
    let auth = auth_server("").await;
    let base = serve(|b| {
        vec![
            (
                format!("{PRM}/mcp/v1"),
                json!({ "resource": "https://elsewhere.example/mcp", "authorization_servers": [auth] }),
            ),
            // A valid origin document that must NOT be consulted.
            (
                PRM.to_string(),
                json!({ "resource": b, "authorization_servers": [auth] }),
            ),
        ]
    })
    .await;
    let e = err_text(init(&format!("{base}/mcp/v1"), None).await);
    assert!(e.contains("different resource"), "unexpected error: {e}");
}

#[tokio::test]
async fn an_origin_document_naming_the_origin_still_works() {
    let auth = auth_server("").await;
    let base = serve(|b| {
        vec![(
            PRM.to_string(),
            json!({ "resource": b, "authorization_servers": [auth] }),
        )]
    })
    .await;
    init(&format!("{base}/mcp"), None)
        .await
        .expect("today's origin-level documents keep working");
}

#[tokio::test]
async fn an_origin_document_naming_the_backend_url_is_accepted() {
    let auth = auth_server("").await;
    let base = serve(|b| {
        vec![(
            PRM.to_string(),
            json!({ "resource": format!("{b}/mcp"), "authorization_servers": [auth] }),
        )]
    })
    .await;
    init(&format!("{base}/mcp"), None)
        .await
        .expect("an origin document that names this backend describes it");
}

#[tokio::test]
async fn an_origin_document_naming_some_other_resource_is_refused() {
    let auth = auth_server("").await;
    let base = serve(|_| {
        vec![(
            PRM.to_string(),
            json!({ "resource": "https://elsewhere.example/", "authorization_servers": [auth] }),
        )]
    })
    .await;
    let e = err_text(init(&format!("{base}/mcp"), None).await);
    assert!(e.contains("different resource"), "unexpected error: {e}");
}

// ── Issuer pin (Google: advertised `https://accounts.google.com/`, metadata
//    issuer `https://accounts.google.com`) ──

/// A resource advertising `<auth>/` (with slash) whose metadata says `<auth>`.
async fn google_shaped() -> (String, String) {
    let auth = auth_server("").await;
    let advertised = format!("{auth}/");
    let base = serve(move |b| {
        vec![(
            format!("{PRM}/mcp/v1"),
            json!({ "resource": format!("{b}/mcp/v1"), "authorization_servers": [advertised] }),
        )]
    })
    .await;
    (format!("{base}/mcp/v1"), auth)
}

#[tokio::test]
async fn without_a_pin_a_slash_spelling_difference_is_still_refused() {
    let (resource, _) = google_shaped().await;
    let e = err_text(init(&resource, None).await);
    assert!(e.contains("issuer mismatch"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_pin_resolves_the_slash_spelling_difference() {
    let (resource, auth) = google_shaped().await;
    init(&resource, Some(&auth))
        .await
        .expect("the pinned spelling matches the metadata exactly");
}

#[tokio::test]
async fn a_pin_must_equal_the_metadata_issuer_exactly() {
    let (resource, auth) = google_shaped().await;
    let e = err_text(init(&resource, Some(&format!("{auth}/"))).await);
    assert!(e.contains("issuer mismatch"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_pin_cannot_point_at_a_different_authorization_server() {
    let (resource, _) = google_shaped().await;
    let other = auth_server("").await;
    let e = err_text(init(&resource, Some(&other)).await);
    assert!(e.contains("pin"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_cleartext_pin_off_this_machine_is_refused() {
    let (resource, _) = google_shaped().await;
    let e = err_text(init(&resource, Some("http://accounts.example.com")).await);
    assert!(e.contains("must be https"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_path_aware_document_naming_only_the_origin_is_refused() {
    let auth = auth_server("").await;
    let base = serve(|b| {
        vec![
            (
                format!("{PRM}/mcp/v1"),
                json!({ "resource": b, "authorization_servers": [auth] }),
            ),
            (
                PRM.to_string(),
                json!({ "resource": b, "authorization_servers": [auth] }),
            ),
        ]
    })
    .await;
    let e = err_text(init(&format!("{base}/mcp/v1"), None).await);
    assert!(e.contains("different resource"), "unexpected error: {e}");
}

#[tokio::test]
async fn with_no_resource_metadata_the_origin_fallback_still_works() {
    let base = serve(|b| {
        vec![(
            ASM.to_string(),
            json!({
                "issuer": b,
                "authorization_endpoint": format!("{b}/authorize"),
                "token_endpoint": format!("{b}/token"),
            }),
        )]
    })
    .await;
    init(&format!("{base}/mcp"), None)
        .await
        .expect("servers without protected-resource metadata keep working");
}

// ── Nothing credential-bearing reaches errors or Debug output ──

/// The path-aware fetch error is what `initialize` logs when that lookup
/// fails; a backend path can be a secret (webhook-style MCP URLs).
#[tokio::test]
async fn a_failed_path_aware_fetch_does_not_echo_the_backend_path() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let resource = format!("{closed}/api/mcp/s/hunter2-secret/mcp");
    let e = ProtectedResourceMetadata::discover(&Client::new(), &resource)
        .await
        .expect_err("nothing listens on that port");
    assert!(!e.to_string().contains("hunter2"), "leaked: {e}");
}

#[test]
fn debug_output_redacts_an_issuer_pin() {
    let pin = Some("https://user:hunter2@idp.example/t?k=hunter2".to_string());
    let cfg = crate::config::OAuthConfig {
        issuer: pin.clone(),
        ..Default::default()
    };
    let client_cfg = OAuthClientConfig {
        issuer: pin,
        ..Default::default()
    };
    for dbg in [format!("{cfg:?}"), format!("{client_cfg:?}")] {
        assert!(!dbg.contains("hunter2"), "leaked: {dbg}");
    }
}
