// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A redirect to another origin (scheme, host, port) never receives what a
//! capability call sent to the first one: not a credential header under any
//! name, and not a body. A redirect on the same origin is still followed.
//!
//! The keys here are typed as plain values on purpose: nothing marks them as
//! secrets, so a rule that first has to recognise a credential would miss
//! them. Driven through the executor, so the redirect policy is the
//! production one.

use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode, Uri, header};
use parking_lot::Mutex;
use serde_json::json;

use crate::capability::CapabilityExecutor;
use crate::capability::maps_harness::{Names, executor};

const KEY_HEADER: &str = "x-api-key";
const KEY: &str = "fixture-key";

/// The address and headers of every request one path received.
type Seen = Arc<Mutex<Vec<(Uri, HeaderMap)>>>;

/// How many requests `seen` holds, and how many carried the key.
fn counts(seen: &Seen) -> (usize, usize) {
    let seen = seen.lock();
    let keyed = seen
        .iter()
        .filter(|(_, h)| h.get(KEY_HEADER).is_some_and(|v| v == KEY))
        .count();
    (seen.len(), keyed)
}

/// A server whose `/hop` redirects to its own `/start`, whose `/start`
/// redirects elsewhere and whose `/landed` answers `{}`.
struct Site {
    port: u16,
    started: Seen,
    landed: Seen,
}

impl Site {
    /// `/start` answers `status` with `location`, in which `{port}` is this
    /// server's own port.
    async fn start(status: StatusCode, location: &str) -> Self {
        use axum::routing::any;
        // port-check: the listener serves on in the spawned task.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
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
                any(move |uri: Uri, headers: HeaderMap| async move {
                    at_start.lock().push((uri, headers));
                    (status, [(header::LOCATION, location)])
                }),
            )
            .route(
                "/landed",
                any(move |uri: Uri, headers: HeaderMap| async move {
                    at_landed.lock().push((uri, headers));
                    ([(header::CONTENT_TYPE, "application/json")], "{}")
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            port,
            started,
            landed,
        }
    }

    /// `path` on this server, as `first.test`.
    fn url(&self, path: &str) -> String {
        format!("http://first.test:{}{path}", self.port)
    }
}

/// Each protocol, with its remaining provider settings; REST sends a body.
const REST: (&str, &str) = (
    "rest",
    "method: POST\n      body:\n        note: fixture-body",
);
const GRAPHQL: (&str, &str) = ("graphql", "body: \"{ q }\"");
const JSONRPC: (&str, &str) = ("jsonrpc", "method: m");

/// Calls a capability at `endpoint` that sends the key in a header.
async fn call(
    executor: &CapabilityExecutor,
    (service, request): (&str, &str),
    endpoint: &str,
) -> crate::Result<serde_json::Value> {
    let yaml = format!(
        "fulcrum: \"1.0\"\nname: redirected\ndescription: d\nschema:\n  input:\n    \
         type: object\nproviders:\n  primary:\n    service: {service}\n    config:\n      \
         endpoint: {endpoint}\n      headers:\n        {KEY_HEADER}: {KEY}\n      \
         {request}\n"
    );
    let capability = crate::capability::parse_capability(&yaml).expect("capability");
    tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        Box::pin(executor.execute(&capability, json!({}))),
    )
    .await
    .expect("bounded")
}

/// Another host on the same port, the same host on another port, and only the
/// scheme changed to `https`: none is asked, on a 302 (headers only) or on a 307 or
/// 308 (headers, method and body). The refusal is the origin rule's own, and
/// names the origin to look at.
async fn stays_on_its_origin(protocol: (&str, &str)) {
    for status in [
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let other = Site::start(StatusCode::FOUND, "/landed").await;
        for origin in [
            "http://second.test:{port}".to_owned(),
            format!("http://first.test:{}", other.port),
            "https://first.test:{port}".to_owned(),
        ] {
            let first = Site::start(status, &format!("{origin}/landed")).await;
            let origin = origin.replace("{port}", &first.port.to_string());
            let row = format!("{} {status} to {origin}", protocol.0);
            let outcome = call(&executor(Names::default()), protocol, &first.url("/start")).await;
            assert_eq!(counts(&first.started), (1, 1), "premise, {row}");
            assert_eq!(counts(&first.landed), (0, 0), "{row}");
            assert_eq!(counts(&other.landed), (0, 0), "{row}");
            let error = outcome.expect_err(&row);
            assert!(matches!(error, crate::Error::Protocol(_)), "{row}: {error}");
            assert_eq!(error.to_rpc_code(), -32600, "{row}: {error}");
            let text = error.to_string();
            let refusal = format!("refusing a redirect to another origin, {origin}:");
            assert!(text.contains(&refusal), "{row}: {text}");
            assert!(text.contains("tool file"), "{row}: {text}");
        }
    }
}

#[tokio::test]
async fn a_rest_call_sends_nothing_to_another_origin() {
    stays_on_its_origin(REST).await;
}

#[tokio::test]
async fn a_graphql_call_sends_nothing_to_another_origin() {
    stays_on_its_origin(GRAPHQL).await;
}

#[tokio::test]
async fn a_jsonrpc_call_sends_nothing_to_another_origin() {
    stays_on_its_origin(JSONRPC).await;
}

/// A key in the query or in a header, both queries and both paths stay out of
/// the refusal: it shows the new origin and nothing else of either address.
#[tokio::test]
async fn the_refusal_shows_no_key_no_query_and_no_path() {
    let keyed = (
        "rest",
        "method: GET\n      params:\n        key: fixture-query-key",
    );
    let to = "http://second.test:{port}/landed?sig=fixture-sig";
    let first = Site::start(StatusCode::FOUND, to).await;
    let outcome = call(&executor(Names::default()), keyed, &first.url("/start")).await;
    let asked = first.started.lock()[0].0.to_string();
    assert!(asked.contains("key=fixture-query-key"), "premise: {asked}");
    let text = outcome.expect_err("refused").to_string();
    let refusal = format!("another origin, http://second.test:{}:", first.port);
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
    let first = Site::start(StatusCode::TEMPORARY_REDIRECT, to).await;
    let outcome = call(&executor(Names::default()), REST, &first.url("/hop")).await;
    assert_eq!(counts(&first.started), (1, 1), "the first hop is followed");
    assert_eq!(counts(&first.landed), (0, 0), "the second one is not");
    let text = outcome.expect_err("refused").to_string();
    assert!(
        text.contains("refusing a redirect to another origin"),
        "{text}"
    );
}

/// The control: a redirect on the same origin is followed, key included.
#[tokio::test]
async fn a_redirect_on_the_same_origin_is_followed_with_its_key() {
    for protocol in [REST, GRAPHQL, JSONRPC] {
        for status in [StatusCode::FOUND, StatusCode::TEMPORARY_REDIRECT] {
            let site = Site::start(status, "/landed").await;
            // The answer's shape is not the row: `{}` is no JSON-RPC result.
            let _ = call(&executor(Names::default()), protocol, &site.url("/start")).await;
            assert_eq!(counts(&site.landed), (1, 1), "{} {status}", protocol.0);
        }
    }
}

/// The control for a port written out: `:80` is the origin of an `http://`
/// address without one. The site is the egress proxy, so no port 80 is bound.
#[tokio::test]
async fn a_redirect_that_writes_out_the_default_port_is_followed() {
    use crate::config::CapabilityConfig;
    let site = Site::start(StatusCode::FOUND, "http://first.test:80/landed").await;
    let proxied = CapabilityExecutor::for_config(&CapabilityConfig {
        egress_proxy: Some(format!("http://127.0.0.1:{}", site.port)),
        ..CapabilityConfig::default()
    });
    let _ = call(&proxied, REST, "http://first.test/start").await;
    assert_eq!(
        counts(&site.started),
        (1, 1),
        "premise: the proxy was asked"
    );
    assert_eq!(counts(&site.landed), (1, 1));
}

/// The shared client builder names no previous URL to a redirect target: a
/// spec or registry address can carry a token in its query.
#[tokio::test]
async fn a_followed_redirect_names_no_previous_url() {
    use crate::outgoing_tls::{OutgoingTls, client_builder};
    let second = Site::start(StatusCode::FOUND, "/landed").await;
    let to = format!("http://127.0.0.1:{}/landed", second.port);
    let first = Site::start(StatusCode::FOUND, &to).await;
    let client = client_builder(OutgoingTls::system())
        .expect("TLS")
        .no_proxy()
        .build()
        .expect("client");
    let sent = client
        .get(format!(
            "http://127.0.0.1:{}/start?token=fixture-token",
            first.port
        ))
        .send();
    tokio::time::timeout(crate::test_wait::HANG_BOUND, sent)
        .await
        .expect("bounded")
        .expect("followed");
    let seen = second.landed.lock();
    assert_eq!(seen.len(), 1, "premise: the hop was followed");
    assert_eq!(seen[0].1.get(header::REFERER), None);
}
