// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Login discovery against an in-process HTTPS server with a fixture CA.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum_server::tls_rustls::RustlsConfig;

use super::super::DISCOVERY_TTL;
use super::*;

const HOST: &str = "idp.test";
const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// What the discovery path answers.
#[derive(Clone)]
enum Answer {
    Doc(String),
    RedirectToMoved,
}

struct Server {
    addr: SocketAddr,
    origin: String,
    ca_pem: String,
    hits: Arc<AtomicUsize>,
    moved_hits: Arc<AtomicUsize>,
}

/// A CA and a leaf for [`HOST`]; nothing touches disk.
fn certificates() -> (Vec<Vec<u8>>, Vec<u8>, String) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.clone().self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let chain = vec![leaf.der().to_vec(), ca.der().to_vec()];
    (chain, leaf_key.serialize_der(), ca.pem())
}

/// A valid document for `issuer`, endpoints on `origin`.
fn doc(issuer: &str, auth: &str, token: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": auth,
        "token_endpoint": token,
        "jwks_uri": format!("{issuer}/jwks"),
    })
    .to_string()
}

fn json(body: String) -> axum::response::Response {
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Serve `answer` at the well-known path, a valid document at `/moved`.
async fn serve(answer: impl FnOnce(&str) -> Answer) -> Server {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("https://{HOST}:{}", addr.port());
    let answer = answer(&origin);
    let moved_doc = doc(&origin, &format!("{origin}/a"), &format!("{origin}/t"));
    let (hits, moved_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (h, m, moved_url) = (hits.clone(), moved_hits.clone(), format!("{origin}/moved"));
    let app = Router::new()
        .route(
            WELL_KNOWN,
            get(move || async move {
                h.fetch_add(1, Ordering::SeqCst);
                match answer {
                    Answer::Doc(body) => json(body),
                    Answer::RedirectToMoved => {
                        (StatusCode::FOUND, [(header::LOCATION, moved_url)]).into_response()
                    }
                }
            }),
        )
        .route(
            "/moved",
            get(move || async move {
                m.fetch_add(1, Ordering::SeqCst);
                json(moved_doc)
            }),
        );
    let (chain, key, ca_pem) = certificates();
    let tls = RustlsConfig::from_der(chain, key).await.unwrap();
    tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)
            .unwrap()
            .serve(app.into_make_service()),
    );
    Server {
        addr,
        origin,
        ca_pem,
        hits,
        moved_hits,
    }
}

/// The production client trusting the fixture CA, [`HOST`] mapped to it.
fn discovery(server: &Server) -> LoginDiscovery {
    let ca = reqwest::Certificate::from_pem(server.ca_pem.as_bytes()).unwrap();
    let addr = server.addr;
    LoginDiscovery::for_test(|b| b.add_root_certificate(ca).resolve(HOST, addr)).unwrap()
}

fn provider(issuer: &str) -> KeyServerProviderConfig {
    KeyServerProviderConfig {
        issuer: issuer.to_string(),
        jwks_uri: None,
        discovery_url: None,
        auto_discover: true,
        audiences: vec!["gw".to_string()],
        allowed_domains: Vec::new(),
        allowed_tenants: Vec::new(),
        login: None,
    }
}

/// Refused with `want`, and the message carries no URL.
async fn assert_refused(server: &Server, want: &LoginDiscoveryError) {
    let err = discovery(server)
        .endpoints(&provider(&server.origin))
        .await
        .unwrap_err();
    assert_eq!(&err, want);
    assert!(!err.to_string().contains("://"), "URL in refusal: {err}");
}

#[tokio::test]
async fn login_discovery_refuses_discovery_url_with_userinfo() {
    let server = serve(valid).await;
    let d = discovery(&server);
    let mut p = provider(&server.origin);
    let authority = server.origin.trim_start_matches("https://");
    p.discovery_url = Some(format!("https://u:p@{authority}{WELL_KNOWN}"));
    let err = d.endpoints(&p).await.unwrap_err();
    assert_eq!(err, LoginDiscoveryError::InsecureDiscoveryUrl);
    assert_eq!(server.hits.load(Ordering::SeqCst), 0, "nothing fetched");
    // Falsifier: the same URL without userinfo is fetched and accepted.
    p.discovery_url = Some(format!("{}{WELL_KNOWN}", server.origin));
    d.endpoints(&p).await.expect("no userinfo accepted");
}

#[tokio::test]
async fn login_discovery_refuses_http() {
    let d = LoginDiscovery::new().unwrap();
    let err = d.endpoints(&provider("http://idp.test")).await.unwrap_err();
    assert_eq!(err, LoginDiscoveryError::InsecureDiscoveryUrl);
    assert!(!err.to_string().contains("://"), "URL in refusal: {err}");
}

#[tokio::test]
async fn login_discovery_refuses_redirect() {
    let server = serve(|_| Answer::RedirectToMoved).await;
    assert_refused(&server, &LoginDiscoveryError::Redirected).await;
    assert_eq!(
        server.moved_hits.load(Ordering::SeqCst),
        0,
        "redirect followed"
    );
}

#[tokio::test]
async fn login_discovery_refuses_issuer_mismatch() {
    let server = serve(|o| {
        Answer::Doc(doc(
            "https://other.test",
            &format!("{o}/a"),
            &format!("{o}/t"),
        ))
    })
    .await;
    assert_refused(&server, &LoginDiscoveryError::IssuerMismatch).await;
}

#[tokio::test]
async fn login_discovery_refuses_non_https_endpoints() {
    let token = serve(|o| Answer::Doc(doc(o, &format!("{o}/a"), "http://idp.test/t"))).await;
    let want = LoginDiscoveryError::InsecureEndpoint("token_endpoint");
    assert_refused(&token, &want).await;
    let auth = serve(|o| Answer::Doc(doc(o, "http://idp.test/a", &format!("{o}/t")))).await;
    let want = LoginDiscoveryError::InsecureEndpoint("authorization_endpoint");
    assert_refused(&auth, &want).await;
}

#[tokio::test]
async fn login_discovery_accepts_valid_and_caches() {
    let server = serve(|o| Answer::Doc(doc(o, &format!("{o}/a"), &format!("{o}/t")))).await;
    let d = discovery(&server);
    let p = provider(&server.origin);
    let first = d.endpoints(&p).await.unwrap();
    let second = d.endpoints(&p).await.unwrap();
    assert_eq!(first.token_endpoint(), format!("{}/t", server.origin));
    assert_eq!(
        first.authorization_endpoint(),
        format!("{}/a", server.origin)
    );
    assert_eq!(first, second);
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        1,
        "second call served from cache"
    );
}

fn valid(o: &str) -> Answer {
    Answer::Doc(doc(o, &format!("{o}/a"), &format!("{o}/t")))
}

#[tokio::test]
async fn login_discovery_entry_expires_after_ttl() {
    let server = serve(valid).await;
    let (d, p, t0) = (discovery(&server), provider(&server.origin), Instant::now());
    d.endpoints_at(&p, t0).await.unwrap();
    let just_fresh = t0 + DISCOVERY_TTL.saturating_sub(Duration::from_secs(1));
    d.endpoints_at(&p, just_fresh).await.unwrap();
    assert_eq!(server.hits.load(Ordering::SeqCst), 1, "fresh entry cached");
    d.endpoints_at(&p, t0 + DISCOVERY_TTL).await.unwrap();
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        2,
        "expired entry refetched"
    );
}

/// An expired entry is not reused: the refetched document is validated in
/// full, and a document that now fails is a refusal, not the stale value.
#[tokio::test]
async fn login_discovery_expired_entry_is_revalidated() {
    let server = serve(|o| {
        Answer::Doc(doc(
            "https://other.test",
            &format!("{o}/a"),
            &format!("{o}/t"),
        ))
    })
    .await;
    let (d, p, t0) = (discovery(&server), provider(&server.origin), Instant::now());
    let good = LoginDiscoveryDocument {
        issuer: server.origin.clone(),
        authorization_endpoint: format!("{}/a", server.origin),
        token_endpoint: format!("{}/t", server.origin),
    };
    let cached = Arc::new(validate(&server.origin, &good).unwrap());
    d.cache.insert(p.issuer.clone(), (t0, cached));
    d.endpoints_at(&p, t0).await.expect("fresh entry served");
    let err = d.endpoints_at(&p, t0 + DISCOVERY_TTL).await.unwrap_err();
    assert_eq!(err, LoginDiscoveryError::IssuerMismatch);
}

#[test]
fn login_discovery_endpoint_needs_https_host_and_no_userinfo() {
    let iss = "https://idp.test";
    let with = |endpoint: &str| LoginDiscoveryDocument {
        issuer: iss.to_string(),
        authorization_endpoint: "https://idp.test/a".to_string(),
        token_endpoint: endpoint.to_string(),
    };
    for bad in [
        "https://",
        "https://:443/t",
        "https://user@idp.test/t",
        "https://user:pw@idp.test/t",
        "http://idp.test/t",
        "not a url",
    ] {
        let err = validate(iss, &with(bad)).unwrap_err();
        assert_eq!(
            err,
            LoginDiscoveryError::InsecureEndpoint("token_endpoint"),
            "{bad}"
        );
    }
    // Falsifier: a plain HTTPS endpoint with a host is accepted.
    let ok = validate(iss, &with("https://idp.test:8443/t")).unwrap();
    assert_eq!(ok.token_endpoint(), "https://idp.test:8443/t");
}
