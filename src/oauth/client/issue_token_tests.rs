// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Exits of a login's code-issuing step that no other library row drives: a
//! callback server that cannot bind, a provider that answers the callback
//! with an error, and a sign-in server that does not announce S256.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::OAuthClient;
use super::authorize_tests::{BACKEND, RESOURCE, approve, client, token_endpoint};
use crate::oauth::storage::TokenInfo;
use crate::test_wait::HANG_BOUND;

/// Point `login` at `issuer`, announcing `methods` as its PKCE methods, or
/// leaving the field out for `None`.
fn announce(login: &mut OAuthClient, issuer: &str, methods: Option<&[&str]>) {
    let mut document = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    });
    if let Some(methods) = methods {
        document["code_challenge_methods_supported"] = methods.into();
    }
    login.auth_metadata = Some(serde_json::from_value(document).unwrap());
}

/// A registration endpoint that issues an id, and whether anyone asked it.
async fn registration_endpoint() -> (String, Arc<AtomicBool>) {
    use axum::{Json, Router, routing::post};
    let asked = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&asked);
    let app = Router::new().route(
        "/register",
        post(move || {
            flag.store(true, Ordering::SeqCst);
            async { Json(serde_json::json!({ "client_id": "registered" })) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/register", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, asked)
}

/// A sign-in server that announces no PKCE methods, or only `plain`, is
/// refused before a client is registered there or any link is shown (MCP
/// 2025-11-25, basic/authorization). The error names the backend and the fix.
/// The `plain` round also holds the callback port: the refusal comes before
/// anything would listen there, so it is the S256 one, not a bind error.
#[tokio::test]
async fn a_sign_in_server_without_s256_is_refused_before_registration() {
    let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let held = busy.local_addr().unwrap().port();
    for methods in [None, Some(&["plain"][..])] {
        let dir = tempfile::tempdir().unwrap();
        let (issuer, forms) = token_endpoint(Some("access-a")).await;
        let (registration, asked) = registration_endpoint().await;
        let mut login = client(dir.path(), Some(&issuer));
        announce(&mut login, &issuer, methods);
        login.callback_port = methods.map(|_| held);
        login.auth_metadata.as_mut().unwrap().registration_endpoint = Some(registration);
        *login.client_id.write() = None;
        *login.client_id_source.write() = None;
        let (link_tx, mut link_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        login.open_browser = Box::new(move |_| link_tx.send(()).is_ok());

        let outcome = tokio::select! {
            outcome = login.authorize() => outcome,
            _ = link_rx.recv() => panic!("{methods:?}: a sign-in link was shown"),
        };

        let error = outcome.expect_err("the sign-in is refused").to_string();
        for part in [
            BACKEND,
            "does not announce S256",
            "Ask that server's operator to support S256, then list it",
        ] {
            assert!(error.contains(part), "{methods:?}: {part:?} in {error}");
        }
        assert!(!asked.load(Ordering::SeqCst), "{methods:?}: registered");
        assert!(forms.lock().unwrap().is_empty(), "{methods:?}: token asked");
    }
}

/// S256 alone, or beside `plain`, signs in.
#[tokio::test]
async fn a_sign_in_server_announcing_s256_signs_in() {
    for methods in [&["S256"][..], &["plain", "S256"][..]] {
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _forms) = token_endpoint(Some("access-a")).await;
        let mut login = client(dir.path(), Some(&issuer));
        announce(&mut login, &issuer, Some(methods));

        let (outcome, query) = approve(&mut login, &issuer).await;

        assert_eq!(outcome.expect("signs in"), "access-a", "{methods:?}");
        assert_eq!(query["code_challenge_method"], "S256", "{methods:?}");
    }
}

/// Someone already signed in keeps renewing at a server that does not
/// announce S256: a renewal carries no challenge, so only sign-in is refused.
#[tokio::test]
async fn a_signed_in_user_still_renews_without_s256() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-b")).await;
    let mut login = client(dir.path(), Some(&issuer));
    announce(&mut login, &issuer, None);
    let mut expired = TokenInfo::from_response(
        "access-old".to_string(),
        Some("Bearer".to_string()),
        Some("r1".to_string()),
        Some(3600),
        None,
    );
    expired.expires_at = Some(1);
    let key = login.credential_key().unwrap();
    login.storage.save(&key, RESOURCE, &expired).unwrap();
    *login.current_token.write() = Some(expired);

    assert_eq!(login.get_token().await.expect("renews"), "access-b");
    let forms = forms.lock().unwrap().clone();
    assert_eq!(forms.len(), 1, "{forms:?}");
    assert_eq!(forms[0]["grant_type"], "refresh_token");
}

/// A backend that signs in with its own id and secret sends no challenge and
/// involves no person: it gets its token where S256 is not announced.
#[tokio::test]
async fn client_credentials_still_get_a_token_without_s256() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-c")).await;
    let mut login = client(dir.path(), Some(&issuer));
    announce(&mut login, &issuer, None);
    login.auth_metadata.as_mut().unwrap().grant_types_supported =
        vec!["client_credentials".to_string()];

    let renewal = login.attempt_background_renewal().await;

    assert_eq!(renewal, super::renewal::Renewal::Renewed);
    assert_eq!(login.get_token().await.expect("has a token"), "access-c");
    let forms = forms.lock().unwrap().clone();
    assert_eq!(forms.len(), 1, "{forms:?}");
    assert_eq!(forms[0]["grant_type"], "client_credentials");
}

/// A callback port some other listener already holds ends the login at once,
/// before any link is shown or any browser opens.
#[tokio::test]
async fn a_callback_server_that_cannot_bind_ends_the_login_before_any_browser() {
    let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = busy.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let (issuer, _forms) = token_endpoint(Some("access-a")).await;
    let mut login = client(dir.path(), Some(&issuer));
    login.callback_port = Some(port);
    let opened = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&opened);
    login.open_browser = Box::new(move |_| {
        flag.store(true, Ordering::SeqCst);
        true
    });

    let outcome = tokio::time::timeout(HANG_BOUND, login.authorize())
        .await
        .expect("the login ends at once");

    let error = outcome.expect_err("a held port is a failed login");
    assert!(error.to_string().contains("callback server"), "{error}");
    assert!(!opened.load(Ordering::SeqCst), "no browser opened");
}

/// A provider that answers the callback with an error code (and the right
/// state) ends the login with that code, and no code is ever redeemed.
#[tokio::test]
async fn a_provider_error_at_the_callback_ends_the_login_with_its_code() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-a")).await;
    let mut login = client(dir.path(), Some(&issuer));
    let (url_tx, mut url_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    login.open_browser = Box::new(move |url| {
        let _ = url_tx.send(url.to_owned());
        true
    });
    let person = async {
        let link = url_rx.recv().await.expect("a link is shown");
        let query: HashMap<String, String> = url::Url::parse(&link)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        let callback = url::Url::parse_with_params(
            &query["redirect_uri"],
            &[
                ("error", "access_denied"),
                ("state", query["state"].as_str()),
            ],
        )
        .unwrap();
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(callback)
            .send()
            .await
            .expect("the callback answers");
    };

    let (outcome, ()) = tokio::time::timeout(HANG_BOUND, async {
        tokio::join!(login.authorize(), person)
    })
    .await
    .expect("the login ends");

    let error = outcome.expect_err("a provider error is a failed login");
    assert!(error.to_string().contains("access_denied"), "{error}");
    assert!(forms.lock().unwrap().is_empty(), "no code was redeemed");
}
