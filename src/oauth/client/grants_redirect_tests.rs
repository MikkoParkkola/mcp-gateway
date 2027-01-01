// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The code, its verifier and the client secret go to the token endpoint
//! only: a grant follows no redirect, to another origin or on its own, and
//! says so. The answer's body is not read, so a redirect that also says
//! `invalid_client` does not delete the registration. The production route,
//! and the one of a client a caller supplied.

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, http::StatusCode, http::header::LOCATION, routing::any};

use super::super::*;

const BACKEND: &str = "redirected-backend";
const RESOURCE: &str = "https://backend.example.com/mcp";
const REGISTERED: &str = "registered-client";

/// The grant a row sends.
#[derive(Clone, Copy, Debug)]
enum Grant {
    Code,
    ClientCredentials,
}

/// How the client that sends it was made.
#[derive(Clone, Copy, Debug)]
enum Made {
    /// By the gateway, under the default posture.
    ByGateway,
    /// By the gateway, for a backend `hardened` lists as private.
    Hardened,
    /// By a caller of [`OAuthClient::new`], from a client that follows nothing.
    ByCaller,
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
async fn refuses(made: Made, grant: Grant, status: StatusCode, own_origin: bool) {
    let row = format!("{made:?}, {grant:?}, {status}, own origin: {own_origin}");
    let (asked, resent) = (Arc::default(), Arc::default());
    let landed = || answering(&resent, StatusCode::BAD_REQUEST, String::new());
    // port-check: both listeners serve on in the spawned tasks.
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
    let http = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (backend, resource) = (BACKEND.to_string(), RESOURCE.to_string());
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let cfg = OAuthClientConfig::default();
    let mut client = match made {
        Made::ByGateway => OAuthClient::with_destination(
            crate::security::ssrf::DestinationPolicy::Configured,
            http,
            backend,
            resource,
            vec![],
            storage,
            cfg,
        ),
        Made::Hardened => {
            let policy = crate::security::ssrf::DestinationPolicy::Private;
            let http = super::http_client(policy).unwrap();
            OAuthClient::with_destination(policy, http, backend, resource, vec![], storage, cfg)
        }
        Made::ByCaller => OAuthClient::new(http, backend, resource, vec![], storage, cfg),
    };
    client.auth_metadata = Some(
        serde_json::from_value(serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "grant_types_supported": ["client_credentials"],
            "code_challenge_methods_supported": ["S256"],
        }))
        .unwrap(),
    );
    let key = storage_key(BACKEND, &issuer);
    let store = &client.storage;
    store.save_client_id(&key, RESOURCE, REGISTERED).unwrap();
    *client.client_id.write() = Some(REGISTERED.to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Registered);

    let current = client.issuer_current().unwrap();
    let outcome = match grant {
        Grant::Code => {
            let spent = current.spend(&client).unwrap();
            client
                .exchange_code(spent, "code", "http://127.0.0.1:9/cb", "verifier")
                .await
                .map(|_| ())
        }
        Grant::ClientCredentials => client.try_client_credentials(current).await.map(|_| ()),
    };
    assert_eq!(asked.load(Ordering::SeqCst), 1, "sent once: {row}");
    assert_eq!(resent.load(Ordering::SeqCst), 0, "sent again: {row}");
    let error = outcome.expect_err(&row).to_string();
    let refusal = format!("HTTP {}; redirects are not followed", status.as_u16());
    assert!(error.contains(&refusal), "{row}: {error}");
    assert_eq!(client.client_id.read().as_deref(), Some(REGISTERED));
    let stored = client.storage.load_client_id(&key, RESOURCE);
    assert_eq!(stored.as_deref(), Some(REGISTERED), "{row}");
}

async fn refuses_every_redirect(grant: Grant) {
    for status in [
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        for own_origin in [true, false] {
            refuses(Made::ByGateway, grant, status, own_origin).await;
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

/// Discovery under `hardened` follows a redirect the policy allows; the
/// request that carries the client secret does not.
#[tokio::test]
async fn a_hardened_client_credentials_grant_sends_nothing_after_a_redirect() {
    for own_origin in [true, false] {
        let status = StatusCode::TEMPORARY_REDIRECT;
        refuses(Made::Hardened, Grant::ClientCredentials, status, own_origin).await;
    }
}

/// `http://` on a loopback host goes through the unproxied client made here,
/// not the supplied one: it follows no redirect either.
#[tokio::test]
async fn a_supplied_client_gets_no_redirect_followed_on_loopback() {
    for grant in [Grant::Code, Grant::ClientCredentials] {
        for own_origin in [true, false] {
            let status = StatusCode::TEMPORARY_REDIRECT;
            refuses(Made::ByCaller, grant, status, own_origin).await;
        }
    }
}

/// A grant redirected to an address the policy refuses is an SSRF refusal.
#[tokio::test]
async fn a_grant_redirected_to_a_refused_address_is_an_ssrf_refusal() {
    let policy = crate::security::ssrf::DestinationPolicy::Private;
    let dir = tempfile::tempdir().unwrap();
    let client = OAuthClient::with_destination(
        policy,
        super::http_client(policy).unwrap(),
        BACKEND.to_string(),
        RESOURCE.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    );
    let answer = axum::http::Response::builder()
        .status(307)
        .header(LOCATION, "https://169.254.169.254/token")
        .body("")
        .unwrap();
    let error = client.refusal("Grant", answer.into()).await.unwrap_err();
    assert!(crate::security::ssrf::is_ssrf_refusal(&error), "{error}");
}
