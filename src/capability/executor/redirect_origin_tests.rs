// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A redirect to another origin (scheme, host, port) never receives what a
//! capability call sent to the first one: not a credential header under any
//! name, and not a body. A redirect on the same origin is still followed.
//!
//! REST, GraphQL and JSON-RPC all send through the client built here, with
//! the production settings and redirect policy; only name resolution, the
//! proxy and the trusted test CA are the test's.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use reqwest::ClientBuilder;

use super::{CapabilityExecutor, send_with_retry};

const KEY_HEADER: &str = "x-api-key";
const KEY: &str = "fixture-key";
/// Long enough that only a hang reaches it.
const HANG_BOUND: Duration = Duration::from_secs(60);

/// The headers of every request one path received.
type Seen = Arc<Mutex<Vec<HeaderMap>>>;

/// How many requests `seen` holds, and how many carried the key.
fn counts(seen: &Seen) -> (usize, usize) {
    let seen = seen.lock().unwrap();
    let keyed = seen
        .iter()
        .filter(|h| h.get(KEY_HEADER).is_some_and(|v| v == KEY))
        .count();
    (seen.len(), keyed)
}

/// A server whose `/hop` redirects to its own `/start`, whose `/start` answers
/// `status` with `location` (`{port}` is its own port) and whose `/landed`
/// answers `{}`: its port and what the last two received.
async fn site(status: StatusCode, location: &str) -> (u16, Seen, Seen) {
    use axum::routing::any;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let location = location.replace("{port}", &port.to_string());
    let (started, landed) = (Seen::default(), Seen::default());
    let (at_start, at_landed) = (Arc::clone(&started), Arc::clone(&landed));
    let app = axum::Router::new()
        .route(
            "/hop",
            any(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, "/start")],
                )
            }),
        )
        .route(
            "/start",
            any(move |headers: HeaderMap| async move {
                at_start.lock().unwrap().push(headers);
                (status, [(header::LOCATION, location)])
            }),
        )
        .route(
            "/landed",
            any(move |headers: HeaderMap| async move {
                at_landed.lock().unwrap().push(headers);
                "{}"
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (port, started, landed)
}

/// Direct, resolving two test names to this machine.
fn direct(builder: ClientBuilder) -> ClientBuilder {
    let here = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    builder
        .no_proxy()
        .resolve("first.test", here)
        .resolve("second.test", here)
}

/// Posts the key and a body to `url` with the production client over `route`.
async fn call(
    route: impl FnOnce(ClientBuilder) -> ClientBuilder,
    url: String,
) -> crate::Result<reqwest::Response> {
    let request = CapabilityExecutor::configured(route)
        .post(url)
        .header(KEY_HEADER, KEY)
        .body("fixture-body");
    let health = crate::failsafe::HealthTracker::new("test");
    tokio::time::timeout(HANG_BOUND, send_with_retry(request, "test", false, &health))
        .await
        .expect("bounded")
}

/// Another host on the same port, the same host on another port, and only the
/// scheme changed to `https`: none is asked, and the refusal is the origin rule's own.
#[tokio::test]
async fn a_capability_call_sends_nothing_to_another_origin() {
    for status in [
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let (other, _, away) = site(StatusCode::FOUND, "/landed").await;
        for origin in [
            "http://second.test:{port}".to_owned(),
            format!("http://first.test:{other}"),
            "https://first.test:{port}".to_owned(),
        ] {
            let (port, started, landed) = site(status, &format!("{origin}/landed")).await;
            let origin = origin.replace("{port}", &port.to_string());
            let row = format!("{status} to {origin}");
            let outcome = call(direct, format!("http://first.test:{port}/start")).await;
            assert_eq!(counts(&started), (1, 1), "premise, {row}");
            assert_eq!(counts(&landed), (0, 0), "{row}");
            assert_eq!(counts(&away), (0, 0), "{row}");
            let text = outcome.expect_err(&row).to_string();
            let refusal = format!("refusing a redirect to another origin, {origin}:");
            assert!(text.contains(&refusal), "{row}: {text}");
            assert!(text.contains("tool file"), "{row}: {text}");
        }
    }
}

/// From `https://` to `http://`: the key would go out readable.
#[tokio::test]
async fn a_redirect_from_https_to_http_is_refused() {
    let (port, _, landed) = site(StatusCode::FOUND, "/landed").await;
    let to = format!("http://second.test:{port}/landed");
    let app = axum::Router::new().route(
        "/start",
        axum::routing::any(move || async move {
            (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)])
        }),
    );
    let (base, ca) = crate::test_tls::https_server(app).await;
    let ca = reqwest::Certificate::from_pem(ca.as_bytes()).unwrap();
    let outcome = call(
        |builder| direct(builder).add_root_certificate(ca),
        format!("{base}/start"),
    )
    .await;
    assert_eq!(counts(&landed), (0, 0));
    let text = outcome.expect_err("refused").to_string();
    let refusal = format!("another origin, http://second.test:{port}:");
    assert!(text.contains(&refusal), "{text}");
}

/// A key in the query or in a header, both queries and both paths stay out of
/// the refusal: it shows the new origin and nothing else of either address.
#[tokio::test]
async fn the_refusal_shows_no_key_no_query_and_no_path() {
    let to = "http://second.test:{port}/landed?sig=fixture-sig";
    let (port, ..) = site(StatusCode::FOUND, to).await;
    let from = format!("http://first.test:{port}/start?key=fixture-query-key");
    let text = call(direct, from).await.expect_err("refused").to_string();
    let refusal = format!("another origin, http://second.test:{port}:");
    assert!(text.contains(&refusal), "{text}");
    for hidden in [
        KEY,
        "fixture-query-key",
        "fixture-sig",
        "?",
        "/start",
        "/landed",
    ] {
        assert!(!text.contains(hidden), "{hidden} in: {text}");
    }
}

/// A hop on the first origin opens no way off it: the next one is refused.
#[tokio::test]
async fn a_hop_on_the_same_origin_does_not_lead_to_another() {
    let to = "http://second.test:{port}/landed";
    let (port, started, landed) = site(StatusCode::TEMPORARY_REDIRECT, to).await;
    let outcome = call(direct, format!("http://first.test:{port}/hop")).await;
    assert_eq!(counts(&started), (1, 1), "the first hop is followed");
    assert_eq!(counts(&landed), (0, 0), "the second one is not");
    let text = outcome.expect_err("refused").to_string();
    assert!(
        text.contains("refusing a redirect to another origin"),
        "{text}"
    );
}

/// The control: a redirect on the same origin is followed, key included, and
/// the target is not told the previous URL.
#[tokio::test]
async fn a_redirect_on_the_same_origin_is_followed_with_its_key() {
    for status in [StatusCode::FOUND, StatusCode::TEMPORARY_REDIRECT] {
        let (port, _, landed) = site(status, "/landed").await;
        let from = format!("http://first.test:{port}/start");
        call(direct, from).await.expect("followed");
        assert_eq!(counts(&landed), (1, 1), "{status}");
        assert_eq!(landed.lock().unwrap()[0].get(header::REFERER), None);
    }
}

/// The control for a port written out: `:80` is the origin of an `http://`
/// address without one. The site is the proxy, so no port 80 is bound.
#[tokio::test]
async fn a_redirect_that_writes_out_the_default_port_is_followed() {
    let (port, started, landed) = site(StatusCode::FOUND, "http://first.test:80/landed").await;
    let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).unwrap();
    call(
        |builder| builder.no_proxy().proxy(proxy),
        "http://first.test/start".to_owned(),
    )
    .await
    .expect("followed");
    assert_eq!(counts(&started), (1, 1), "premise: the proxy was asked");
    assert_eq!(counts(&landed), (1, 1));
}

/// A refresh carries the refresh token and the client secret: the redirect
/// itself is the answer, on the endpoint's own origin too. A name that
/// resolves to this machine is still refused, as for a capability call.
#[tokio::test]
async fn a_token_refresh_follows_no_redirect_and_keeps_the_name_check() {
    let (port, started, landed) = site(StatusCode::TEMPORARY_REDIRECT, "/landed").await;
    let client = CapabilityExecutor::new().refresh_client().expect("client");
    let post = |host: &str| {
        client
            .post(format!("http://{host}:{port}/start"))
            .body("refresh_token=fixture")
            .send()
    };
    post("localhost").await.expect_err("refused by its address");
    assert_eq!(counts(&started).0, 0, "nothing was sent to the name");
    let answer = post("127.0.0.1").await.expect("the redirect is the answer");
    assert_eq!(answer.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!((counts(&started).0, counts(&landed).0), (1, 0));
}

/// The test above asks `refresh_client` itself. That the refresh uses it is
/// read off the source: running one would ask the Mac's real keychain for a
/// client secret.
#[test]
fn a_token_refresh_is_sent_through_the_refresh_client() {
    let source = include_str!("credentials.rs");
    let (_, rest) = source
        .split_once("async fn perform_token_refresh(")
        .expect("the refresh");
    let (body, _) = rest.split_once("\n    }\n").expect("its end");
    let body: String = body.split_whitespace().collect();
    assert!(body.contains("self.refresh_client()?.post(token_endpoint)"));
    assert!(!body.contains("self.client"), "the redirecting client");
}
