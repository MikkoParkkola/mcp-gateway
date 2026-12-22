// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Issuer provenance through `initialize`: moved from `tests.rs` unchanged
//! (file-size ceiling, MIK-8320).

use super::*;

// =========================================================================
// Issuer provenance through `initialize`
// =========================================================================

/// What the protected-resource document says, which is what decides where
/// `initialize` gets its issuer string from. Three states because there are
/// three assignment sites, and an `Option` collapses two of them.
#[derive(Clone)]
enum ResourceDocument {
    /// No document at all: the endpoint answers 404.
    Absent,
    /// A valid document that names no authorization server.
    WithoutAuthorizationServer,
    /// A valid document advertising this authorization server identifier.
    Advertising(String),
}

/// Serve both well-known documents from one address: the protected-resource
/// document described by `resource_document`, and authorization-server
/// metadata claiming `issuer_claimed`.
///
/// Serving address and claimed identity are separate parameters so a test can
/// make them differ by exactly one character.
async fn serve_oauth_documents(
    listener: tokio::net::TcpListener,
    resource_document: ResourceDocument,
    issuer_claimed: &str,
) -> String {
    use axum::{Router, response::IntoResponse, routing::get};

    let base = format!("http://{}", listener.local_addr().unwrap());

    let as_body = serde_json::json!({
        "issuer": issuer_claimed,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
    });
    // The configured resource (every client here is built for `{base}/mcp`):
    // an origin-named document is refused for a path resource (MIK-8320).
    let resource = format!("{base}/mcp");
    let prm_body = match resource_document {
        ResourceDocument::Absent => None,
        ResourceDocument::WithoutAuthorizationServer => {
            Some(serde_json::json!({ "resource": resource }))
        }
        ResourceDocument::Advertising(auth_server) => Some(
            serde_json::json!({ "resource": resource, "authorization_servers": [auth_server] }),
        ),
    };

    let as_route = get(move || {
        let body = as_body.clone();
        async move { axum::Json(body) }
    });
    let app = Router::new()
        .route("/.well-known/oauth-authorization-server", as_route.clone())
        // An advertised issuer with a path (a tenant) puts it after the
        // well-known segment (RFC 8414 §3.1).
        .route("/.well-known/oauth-authorization-server/{*tenant}", as_route)
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let body = prm_body.clone();
                async move {
                    // No document is the fallback path, not an empty one: an
                    // empty body would parse into metadata advertising nothing.
                    body.map_or_else(
                        || axum::http::StatusCode::NOT_FOUND.into_response(),
                        |b| axum::Json(b).into_response(),
                    )
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

fn client_for(resource_url: &str, dir: &std::path::Path) -> OAuthClient {
    OAuthClient::new(
        Client::new(),
        "issuer-provenance".to_string(),
        resource_url.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    )
}

/// Bind and keep an ephemeral port: no parallel test can take it (MIK-7984).
async fn bound_base() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (listener, base)
}

/// The comparison arm is only half the control: which arm runs is decided by
/// three assignments in `initialize`, and a mis-tagged advertised identifier
/// would leave every metadata test green. Driven end to end from the resource
/// URL so the classification itself is under test.
#[tokio::test]
async fn an_issuer_advertised_by_protected_resource_metadata_is_compared_exactly() {
    let (listener, base) = bound_base().await;
    let served = serve_oauth_documents(
        listener,
        ResourceDocument::Advertising(base.clone()),
        &format!("{base}/"),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    let err = client
        .initialize()
        .await
        .expect_err("an advertised identifier differing by a trailing slash must be refused");
    assert!(
        err.to_string().contains("issuer mismatch"),
        "unexpected error: {err}"
    );
}

/// Same documents, minus the advertisement. Nothing then reflects the server's
/// own spelling, so the synthesised origin tolerates the slash and an Auth0-
/// shaped server stays reachable.
#[tokio::test]
async fn an_issuer_reached_by_the_origin_fallback_tolerates_a_trailing_slash() {
    let (listener, base) = bound_base().await;
    let served =
        serve_oauth_documents(listener, ResourceDocument::Absent, &format!("{base}/")).await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    client
        .initialize()
        .await
        .expect("the origin fallback tolerates a trailing slash");
}

/// The third assignment site: a valid protected-resource document that names no
/// authorization server. It reaches the same fallback as a missing document,
/// but by a different branch, and a mis-tag there would be invisible to both
/// tests above.
#[tokio::test]
async fn resource_metadata_naming_no_authorization_server_falls_back_to_the_origin() {
    let (listener, base) = bound_base().await;
    let served = serve_oauth_documents(
        listener,
        ResourceDocument::WithoutAuthorizationServer,
        &format!("{base}/"),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    client
        .initialize()
        .await
        .expect("a document naming no authorization server falls back to the origin");
}

// =========================================================================
// The `oauth.issuer` pin (Google: the resource advertises `<as>/`, the
// authorization server's metadata says `<as>`)
// =========================================================================

/// Serve Google's shape: the resource advertises `<base>/`, the metadata
/// claims `claimed(base)`. Returns the resource URL and the base.
async fn google_shaped(claimed: impl FnOnce(&str) -> String) -> (String, String) {
    let (listener, base) = bound_base().await;
    let advertised = ResourceDocument::Advertising(format!("{base}/"));
    let served = serve_oauth_documents(listener, advertised, &claimed(&base)).await;
    (format!("{served}/mcp"), base)
}

async fn initialize_pinned(resource_url: &str, pin: &str) -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(resource_url, dir.path()).with_pinned_issuer(Some(pin.into()));
    client.initialize().await
}

fn refusal(result: Result<()>) -> String {
    result.expect_err("initialize must refuse").to_string()
}

#[tokio::test]
async fn a_pin_resolves_a_trailing_slash_spelling_difference() {
    let (resource, base) = google_shaped(str::to_string).await;
    initialize_pinned(&resource, &base)
        .await
        .expect("the metadata repeats the pinned spelling exactly");
}

/// The pin replaces the advertised spelling as the one the metadata is held
/// to: metadata repeating the advertisement, but not the pin, is refused.
#[tokio::test]
async fn the_metadata_must_repeat_the_pin_exactly() {
    let (resource, base) = google_shaped(|b| format!("{b}/")).await;
    let e = refusal(initialize_pinned(&resource, &base).await);
    assert!(e.contains("issuer mismatch"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_pin_cannot_name_another_authorization_server() {
    let (resource, _) = google_shaped(str::to_string).await;
    let e = refusal(initialize_pinned(&resource, "http://127.0.0.1:1").await);
    assert!(e.contains("issuer pin refused"), "unexpected error: {e}");
}

#[tokio::test]
async fn a_cleartext_pin_off_this_machine_is_refused() {
    let (resource, _) = google_shaped(str::to_string).await;
    let e = refusal(initialize_pinned(&resource, "http://accounts.google.com").await);
    assert!(e.contains("must be https"), "unexpected error: {e}");
}

/// A pin respells an advertisement; it never stands in for a missing one.
#[tokio::test]
async fn a_pin_with_no_advertised_authorization_server_is_refused() {
    let (listener, base) = bound_base().await;
    let served = serve_oauth_documents(listener, ResourceDocument::Absent, &base).await;
    let e = refusal(initialize_pinned(&format!("{served}/mcp"), &base).await);
    assert!(
        e.contains("advertises no authorization server"),
        "unexpected error: {e}"
    );
}

/// Discovery's log lines and its issuer refusal name hosts, never paths: a
/// backend or tenant path can be a credential.
#[test]
fn discovery_logs_and_the_issuer_refusal_name_no_path() {
    let mut result = None;
    let records = crate::test_log_capture::records(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        result = Some(runtime.block_on(async {
            let (listener, base) = bound_base().await;
            let tenant = format!("{base}/tenant-hunter2");
            let advertised = ResourceDocument::Advertising(tenant.clone());
            let served = serve_oauth_documents(listener, advertised, &format!("{tenant}/")).await;
            let dir = tempfile::tempdir().unwrap();
            client_for(&format!("{served}/mcp"), dir.path())
                .initialize()
                .await
        }));
    });
    let e = refusal(result.expect("the work ran"));
    assert!(e.contains("issuer mismatch") && !e.contains("hunter2"), "{e}");
    assert!(e.contains("oauth.issuer"), "the refusal names the fix: {e}");
    let leaked: Vec<_> = records
        .iter()
        .filter(|r| r.to_string().contains("hunter2"))
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
}
