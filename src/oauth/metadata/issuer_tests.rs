// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The origin-only trailing-slash rule for an advertised issuer
//! (`same_origin_issuer`), and where it stops.

use super::*;

/// Serve authorization-server metadata claiming `issuer_claimed` at the root
/// well-known path and at the `/tenant` path-inserted one; return the base URL.
async fn serve_metadata_at(issuer_claimed: &str) -> String {
    use axum::{Router, routing::get};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let issuer = issuer_claimed.replace("BASE", &base);
    let body = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    });
    let at = |body: serde_json::Value| {
        get(move || {
            let body = body.clone();
            async move { axum::Json(body) }
        })
    };
    let app = Router::new()
        .route("/.well-known/oauth-authorization-server", at(body.clone()))
        .route("/.well-known/oauth-authorization-server/tenant", at(body));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

#[tokio::test]
async fn an_advertised_origin_only_issuer_matches_across_a_trailing_slash() {
    // Google's shape: the resource advertises `https://host/`, the metadata
    // says `https://host`. Same scheme and authority, so the same well-known
    // URL: one issuer, in both directions (design review).
    let served = serve_metadata_at("BASE/").await;
    let meta =
        AuthorizationServerMetadata::discover(&Client::new(), &served, IssuerSource::Advertised)
            .await
            .expect("an origin-only issuer differing by a trailing slash matches");
    // Downstream keeps the server's own spelling, never the advertised one.
    assert_eq!(meta.issuer, format!("{served}/"));

    let served = serve_metadata_at("BASE").await;
    let meta = AuthorizationServerMetadata::discover(
        &Client::new(),
        &format!("{served}/"),
        IssuerSource::Advertised,
    )
    .await
    .expect("the other direction matches too");
    assert_eq!(meta.issuer, served);
}

#[tokio::test]
async fn an_advertised_issuer_with_a_path_is_held_to_the_rfc_s_identical() {
    // With a path the slash can name another issuer (`/tenant` vs `/tenant/`),
    // so the literal comparison stays.
    let served = serve_metadata_at("BASE/tenant/").await;
    let err = AuthorizationServerMetadata::discover(
        &Client::new(),
        &format!("{served}/tenant"),
        IssuerSource::Advertised,
    )
    .await
    .expect_err("a path issuer differing by a trailing slash must be refused");
    assert!(
        err.to_string().contains("issuer mismatch"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn an_advertised_issuer_with_a_path_matches_when_it_is_exact() {
    let served = serve_metadata_at("BASE/tenant").await;
    let meta = AuthorizationServerMetadata::discover(
        &Client::new(),
        &format!("{served}/tenant"),
        IssuerSource::Advertised,
    )
    .await
    .expect("an exact path issuer still matches");
    assert_eq!(meta.issuer, format!("{served}/tenant"));
}

#[test]
fn only_a_bare_origin_matches_across_one_trailing_slash() {
    let same = same_origin_issuer;
    assert!(same("https://h", "https://h"));
    assert!(same("https://h/", "https://h"));
    assert!(same("https://h", "https://h/"));
    assert!(same("https://h/", "https://h/"));
    assert!(same("https://h:8443/", "https://h:8443"));
    assert!(same("a+b-c.d://h/", "a+b-c.d://h"), "RFC 3986 scheme tail");
    for (a, b) in [
        // Only the scheme-character allowlist can refuse this one.
        ("ht_tp://h/", "ht_tp://h"),
        ("https://h/tenant", "https://h/tenant/"),
        ("https://h//", "https://h"),
        ("https://h/.", "https://h"),
        ("https://h/%2F", "https://h"),
        ("https://u@h/", "https://u@h"),
        // Raw strings identical once one final slash is stripped: only the
        // forbidden character itself can refuse these.
        ("https://h?/", "https://h?"),
        ("https://h#/", "https://h#"),
        ("https://h\\/", "https://h\\"),
        ("https://h /", "https://h "),
        ("https://h\t/", "https://h\t"),
        ("https://h\n/", "https://h\n"),
        ("https://h\u{7f}/", "https://h\u{7f}"),
        ("ht tp://h/", "ht tp://h"),
        ("1http://h/", "1http://h"),
        ("://h/", "://h"),
        ("https://h/?q", "https://h?q"),
        ("https://h/#f", "https://h#f"),
        ("https://h\\", "https://h"),
        ("http://h/", "https://h"),
        ("HTTPS://h/", "https://h"),
        ("https://h./", "https://h"),
        ("https://%68/", "https://h"),
        ("https://h/", "https://other"),
        ("https://h:1/", "https://h:2"),
        ("https://H/", "https://h"),
        ("https://h:443/", "https://h"),
        ("https://h/t1/", "https://h/t2"),
    ] {
        assert!(!same(a, b), "{a} vs {b}");
        assert!(!same(b, a), "{b} vs {a}");
    }
}
