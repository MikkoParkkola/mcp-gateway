// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a server may name follows from where its answer came from.
//!
//! Every server here listens on loopback; `peer_seam` says what address the
//! connection is taken to have come from.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::http::{StatusCode, Uri, header};
use axum::response::IntoResponse;
use serde_json::{Value, json};

use super::super::destination::http_client;
use super::super::destination::tests::{counting_listener, redirecting_listener};
use super::PeerSeam;
use crate::oauth::{OAuthClient, OAuthClientConfig, TokenStorage};
use crate::security::ssrf::env_proxy::EnvProxies;
use crate::security::ssrf::{DestinationPolicy, is_ssrf_refusal};

const PUBLIC: PeerSeam = |_| Some(SocketAddr::from(([8, 8, 8, 8], 443)));
const PRIVATE: PeerSeam = |_| Some(SocketAddr::from(([10, 0, 0, 9], 443)));
const MISSING: PeerSeam = |_| None;

const RESOURCE_DOC: &str = "/.well-known/oauth-protected-resource/mcp";
const SERVER_DOC: &str = "/.well-known/oauth-authorization-server";

enum Answer {
    Doc(Value),
    To(String),
    SignIn(String),
}

/// Serve `routes`, given the server's own base address; anything else is 404.
async fn site(routes: impl FnOnce(&str) -> Vec<(&'static str, Answer)>) -> String {
    // port-check: the listener serves on in the spawned task
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes(&base));
    let app = axum::Router::new().fallback(move |uri: Uri| {
        let routes = Arc::clone(&routes);
        async move {
            let found = routes.iter().find(|(path, _)| *path == uri.path());
            match found.map(|(_, answer)| answer) {
                Some(Answer::Doc(doc)) => axum::Json(doc.clone()).into_response(),
                Some(Answer::To(to)) => {
                    let location = [(header::LOCATION, to.clone())];
                    (StatusCode::TEMPORARY_REDIRECT, location).into_response()
                }
                Some(Answer::SignIn(challenge)) => {
                    let challenge = [(header::WWW_AUTHENTICATE, challenge.clone())];
                    (StatusCode::UNAUTHORIZED, challenge).into_response()
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// The authorization server's document: public addresses, but `address` in
/// `place`.
fn server_doc(base: &str, place: &str, address: &str) -> Value {
    let mut doc = json!({
        "issuer": base,
        "authorization_endpoint": "https://auth.example/authorize",
        "token_endpoint": "https://auth.example/token",
        "registration_endpoint": "https://auth.example/register",
        "code_challenge_methods_supported": ["S256"],
    });
    if doc.get(place).is_some() {
        doc[place] = json!(address);
    }
    doc
}

/// A server that names `address` in `place`.
pub(in crate::oauth::client) async fn naming(place: &'static str, address: String) -> String {
    site(|base| {
        let mut routes = vec![(SERVER_DOC, Answer::Doc(server_doc(base, place, &address)))];
        match place {
            "hint" => {
                let challenge = format!("Bearer resource_metadata=\"{address}\"");
                routes.push(("/mcp", Answer::SignIn(challenge)));
            }
            "authorization server" => routes.push((
                RESOURCE_DOC,
                Answer::Doc(json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [address],
                })),
            )),
            "resource redirect" => routes.push((RESOURCE_DOC, Answer::To(address))),
            "server redirect" => routes = vec![(SERVER_DOC, Answer::To(address))],
            _ => {}
        }
        routes
    })
    .await
}

pub(in crate::oauth::client) fn client(
    base: &str,
    seam: Option<PeerSeam>,
) -> (tempfile::TempDir, OAuthClient) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let mut client = OAuthClient::with_destination(
        DestinationPolicy::Configured,
        http_client(DestinationPolicy::Configured).unwrap(),
        "shop".to_string(),
        format!("{base}/mcp"),
        vec![],
        storage,
        OAuthClientConfig {
            client_id: Some("configured-id".to_string()),
            ..OAuthClientConfig::default()
        },
    );
    client.peer_seam = seam;
    (dir, client)
}

/// On a machine without usable TLS a sign-in is told why, and gets no client.
#[test]
fn a_client_that_cannot_be_built_says_so() {
    let broken = crate::outgoing_tls::broken(reqwest::Client::builder());
    let told = super::finish(broken).expect_err("no usable TLS");
    let words = "Failed to create OAuth HTTP client: ";
    assert!(told.to_string().contains(words), "another reason");
}

const FETCHED: [&str; 4] = [
    "hint",
    "authorization server",
    "resource redirect",
    "server redirect",
];
const KEPT: [&str; 3] = [
    "authorization_endpoint",
    "token_endpoint",
    "registration_endpoint",
];

/// Whatever part of the sign-in a public server points inside: refused with
/// the way out, and nothing is sent there.
#[tokio::test]
async fn what_a_public_server_names_inside_is_never_contacted() {
    for place in FETCHED.into_iter().chain(KEPT) {
        let (port, seen) = counting_listener().await;
        for address in [
            format!("http://127.0.0.1:{port}"),
            format!("https://127.0.0.1:{port}"),
            format!("https://[::1]:{port}"),
            format!("https://[::ffff:127.0.0.1]:{port}"),
            "https://10.0.0.5".to_string(),
            "https://198.18.0.5".to_string(),
            "https://169.254.169.254".to_string(),
        ] {
            for source in [PUBLIC, MISSING] {
                let base = naming(place, address.clone()).await;
                let (_dir, mut client) = client(&base, Some(source));
                let refused = client.initialize().await;
                let refused = refused.expect_err("an internal address");
                assert!(is_ssrf_refusal(&refused), "{place} {address}");
                let text = refused.to_string();
                assert!(text.contains("'shop'"), "{place}: names no backend");
                assert!(
                    text.contains("security.hardened.private_backends"),
                    "{place}: names no way out"
                );
                assert!(!text.contains(&address), "{place}: names the address");
            }
        }
        assert_eq!(seen.load(Ordering::SeqCst), 0, "{place} was contacted");
    }
}

/// Control: a server on this machine may name this machine and the private
/// network, as local development and self-hosted sign-in servers do.
#[tokio::test]
async fn a_local_server_may_name_local_and_private_addresses() {
    for place in KEPT {
        for address in ["http://127.0.0.1:9/x", "https://10.0.0.5/x"] {
            let base = naming(place, address.to_string()).await;
            let (_dir, mut client) = client(&base, None);
            assert!(client.initialize().await.is_ok(), "{place} {address}");
        }
    }
    for place in FETCHED {
        let (port, seen) = counting_listener().await;
        let base = naming(place, format!("http://127.0.0.1:{port}")).await;
        let (_dir, mut client) = client(&base, None);
        let _ = client.initialize().await;
        assert!(seen.load(Ordering::SeqCst) > 0, "{place} was not asked");
    }
}

/// A server on the private network may name that network, not this machine or
/// a cloud metadata address.
#[tokio::test]
async fn a_private_server_may_name_its_own_network_only() {
    for (address, allowed) in [
        ("https://10.0.0.5/token", true),
        ("https://auth.example/token", true),
        ("http://127.0.0.1:9/token", false),
        ("https://198.18.0.5/token", false),
        ("https://169.254.169.254/token", false),
    ] {
        let base = naming("token_endpoint", address.to_string()).await;
        let (_dir, mut client) = client(&base, Some(PRIVATE));
        assert_eq!(client.initialize().await.is_ok(), allowed, "{address}");
    }
}

/// A listed backend may name this machine wherever it is, but still no cloud
/// metadata address.
#[tokio::test]
async fn a_listed_backend_may_name_internal_addresses() {
    for (address, allowed) in [
        ("http://127.0.0.1:9/token", true),
        ("https://10.0.0.5/token", true),
        ("https://169.254.169.254/token", false),
    ] {
        let base = naming("token_endpoint", address.to_string()).await;
        let (_dir, mut client) = client(&base, Some(PUBLIC));
        client.listed_private = true;
        assert_eq!(client.initialize().await.is_ok(), allowed, "{address}");
    }
}

/// The resolver does not judge a proxy's own name, so no document may name it,
/// listed backend or not. The refusal's way out works: a proxy given by address.
#[test]
fn a_document_may_not_name_the_proxys_host() {
    let proxies = |value: &str| EnvProxies::from_values(std::iter::once(value.to_string()));
    let (_dir, client) = client("https://backend.example", None);
    for policy in [DestinationPolicy::Public, DestinationPolicy::Private] {
        let check = |proxy: &str| {
            let url = "https://relay.example/token";
            client.check_beside(&proxies(proxy), policy, url, "token endpoint")
        };
        let refused = check("http://relay.example:3128").expect_err("the proxy's name");
        assert!(is_ssrf_refusal(&refused));
        let text = refused.to_string();
        assert!(text.contains("HTTP_PROXY"), "names no variable");
        assert!(text.contains("by its IP address"), "names no way out");
        assert!(!text.contains("private_backends"), "names no help");
        for other in ["http://10.0.0.1:3128", "http://proxy.example:3128"] {
            assert!(check(other).is_ok(), "{other}");
        }
    }
}

/// Only a proxy given by name is exempt from judgement, so one given by address
/// stands in no sign-in server's way: here both are on this machine.
#[test]
fn a_proxy_given_by_address_refuses_no_sign_in_server() {
    let (_dir, client) = client("https://backend.example", None);
    let local = EnvProxies::from_values(std::iter::once("http://127.0.0.1:8080".to_string()));
    let url = "http://127.0.0.1:9000/token";
    let checked = client.check_beside(&local, DestinationPolicy::Private, url, "token endpoint");
    assert!(checked.is_ok(), "a proxy given by address got in the way");
}

/// Whether the caller is the row `name`'s own process, whose only proxy
/// variable is `HTTPS_PROXY`. Elsewhere it runs that process and answers no.
fn alone_behind(name: &str, proxy: &str) -> bool {
    let every = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];
    let row = format!("oauth::client::judged::tests::{name}");
    crate::test_home::isolate(&row, &every, &[("HTTPS_PROXY", proxy)]).is_none()
}

/// An answer the environment's proxy carried says nothing of where the server
/// is, so it counts as public. Mutant: the connection's peer is taken as it is.
#[test]
fn an_answer_through_a_proxy_counts_as_public() {
    let row = "an_answer_through_a_proxy_counts_as_public";
    if !alone_behind(row, "http://127.0.0.1:3128") {
        return;
    }
    let (_dir, client) = client("https://backend.example", None);
    let url = "https://backend.example/doc";
    let named_by = |port| client.named_from(Some(SocketAddr::from(([127, 0, 0, 1], port))), url);
    assert_eq!(named_by(3128), DestinationPolicy::Public);
    // Control: another server on this machine is no proxy.
    assert_eq!(named_by(3129), DestinationPolicy::Private);
}

/// A server on this machine that has the port of a proxy given by name: no
/// proxy carries that request. Mutant: the address asked for is not looked at.
#[test]
fn a_local_server_on_the_proxys_port_is_still_local() {
    let row = "a_local_server_on_the_proxys_port_is_still_local";
    if !alone_behind(row, "http://relay.example:8080") {
        return;
    }
    let (_dir, client) = client("http://localhost:8080", None);
    let peer = SocketAddr::from(([127, 0, 0, 1], 8080));
    let served = |url| client.named_from(Some(peer), url);
    assert_eq!(
        served("http://localhost:8080/doc"),
        DestinationPolicy::Private
    );
    // Control: any other address may have come through the proxy.
    let elsewhere = served("https://backend.example/doc");
    assert_eq!(elsewhere, DestinationPolicy::Public);
}

/// The proxies are the environment's own. Mutant: `check_named` passes none.
#[test]
fn a_document_may_not_name_the_environments_proxy() {
    let row = "a_document_may_not_name_the_environments_proxy";
    if !alone_behind(row, "http://relay.example:3128") {
        return;
    }
    let (_dir, client) = client("https://backend.example", None);
    let check = |policy, url| client.check_named(policy, url, "token endpoint");
    let relay = "https://relay.example/token";
    for policy in [DestinationPolicy::Public, DestinationPolicy::Private] {
        assert!(check(policy, relay).is_err(), "{policy:?}");
        assert!(check(policy, "https://auth.example/token").is_ok());
    }
    assert!(check(DestinationPolicy::Configured, relay).is_ok());
}

/// On a network that reaches IPv4 only through NAT64, every public server
/// without IPv6 has such an address. One that leads inside is never genuine.
#[test]
fn a_nat64_address_is_judged_by_the_ipv4_address_in_it() {
    let (_dir, client) = client("https://backend.example", None);
    for policy in [
        DestinationPolicy::Configured,
        DestinationPolicy::Public,
        DestinationPolicy::Private,
        DestinationPolicy::of_source(Some([198, 18, 0, 1].into())),
    ] {
        for (address, allowed) in [
            ("64:ff9b::8.8.8.8", true),
            ("64:ff9b::10.0.0.5", false),
            ("64:ff9b::127.0.0.1", false),
            ("64:ff9b::169.254.169.254", false),
            ("64:ff9b::168.63.129.16", false),
            ("64:ff9b::198.18.0.1", false),
        ] {
            let judged = client.check_named(policy, &format!("https://[{address}]/"), "token host");
            assert_eq!(judged.is_ok(), allowed, "{policy:?} {address}");
        }
        if policy != DestinationPolicy::Configured {
            let local_use = client.check_named(policy, "https://[64:ff9b:1::1]/", "token host");
            assert!(local_use.is_err(), "{policy:?}");
        }
    }
}

/// A redirect between local servers still leads to the document.
#[tokio::test]
async fn discovery_follows_a_redirect_its_source_allows() {
    let base = site(|base| {
        let moved = "/moved";
        vec![
            (SERVER_DOC, Answer::To(moved.to_string())),
            (moved, Answer::Doc(server_doc(base, "", ""))),
        ]
    })
    .await;
    let (_dir, mut client) = client(&base, None);
    assert!(client.initialize().await.is_ok());
}

#[tokio::test]
async fn discovery_gives_up_on_a_redirect_loop() {
    static ANSWERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let base = site(|_| vec![("/loop", Answer::To("/loop".to_string()))]).await;
    let (_dir, client) = client(
        &base,
        Some(|peer| {
            ANSWERS.fetch_add(1, Ordering::SeqCst);
            peer
        }),
    );
    let fetched = client
        .fetch_document(
            DestinationPolicy::Configured,
            &format!("{base}/loop"),
            ("a", "b"),
        )
        .await;
    let error = fetched.expect_err("a loop").to_string();
    assert!(error.contains("too many redirects"));
    // The first request and ten redirects.
    assert_eq!(ANSWERS.load(Ordering::SeqCst), 11);
}

/// A name is judged by what it resolves to, and a connection made for a local
/// server is not reused once the source is public.
#[tokio::test]
async fn a_client_for_one_source_never_serves_another() {
    let (port, seen) = counting_listener().await;
    let url = format!("http://localhost:{port}/token");
    let (_dir, mut client) = client("https://backend.example", None);
    for (named, connections) in [
        (DestinationPolicy::Private, 1),
        (DestinationPolicy::Public, 1),
    ] {
        client.named = named;
        let sent = client.refresh_client_for(&url).unwrap().post(&url).send();
        assert!(sent.await.is_err(), "the listener answers nobody");
        assert_eq!(seen.load(Ordering::SeqCst), connections, "{named:?}");
    }
}

/// The code and the client secret go to the token endpoint and nowhere else.
#[tokio::test]
async fn the_code_exchange_follows_no_redirect() {
    let (port, seen) = counting_listener().await;
    let target = format!("http://127.0.0.1:{port}/token");
    let base = site(|base| {
        let doc = server_doc(base, "token_endpoint", &format!("{base}/token"));
        vec![
            (SERVER_DOC, Answer::Doc(doc)),
            ("/token", Answer::To(target)),
        ]
    })
    .await;
    let (_dir, mut client) = client(&base, None);
    assert!(client.initialize().await.is_ok());
    let spent = client.issuer_current().unwrap().spend(&client).unwrap();
    let exchanged = client
        .exchange_code(spent, "code", "http://127.0.0.1:9/callback", "verifier")
        .await;
    assert!(exchanged.is_err());
    assert_eq!(seen.load(Ordering::SeqCst), 0, "the redirect was followed");
}

/// What the judgement rests on: the connection names its peer, also when it
/// is used again and after a redirect to another server.
#[tokio::test]
async fn an_answer_knows_which_server_sent_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    // Takes a single connection, so a second request has to use it again.
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4096];
        while stream.read(&mut buffer).await.is_ok_and(|read| read > 0) {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            stream.write_all(reply).await.unwrap();
        }
    });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..2 {
        let response = http.get(format!("http://{server}")).send().await.unwrap();
        assert_eq!(response.remote_addr(), Some(server));
        response.bytes().await.unwrap();
    }

    let base = site(|_| vec![("/doc", Answer::Doc(json!({})))]).await;
    let first = redirecting_listener(format!("{base}/doc")).await;
    let response = http.get(format!("http://127.0.0.1:{first}")).send().await;
    let peer = response.unwrap().remote_addr().unwrap();
    assert_eq!(format!("http://{peer}"), base);
}
