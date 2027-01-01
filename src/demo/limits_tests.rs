// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's limits, through the normal executor: redirects, the time
//! between calls, the time for one call, and the size of an answer.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::get;

use super::small_pack::{TOOL, backend, call, changed, manifest, manifest_of, running, tool};
use crate::capability::maps_harness::{Reply, Stub};

/// The most one service may answer.
const LIMIT: usize = 1024 * 1024;

/// Control, passes without the demo's own code: a paced call never followed
/// redirects.
#[tokio::test]
async fn a_redirect_is_not_followed() {
    let host = "moved.demo.test";
    let asked: Arc<[AtomicUsize; 2]> = Arc::default();
    let counts = || [0, 1].map(|at: usize| asked[at].load(Ordering::SeqCst));
    let (first, second) = (Arc::clone(&asked), Arc::clone(&asked));
    let app = axum::Router::new()
        .route(
            "/items/a",
            get(move || {
                first[0].fetch_add(1, Ordering::SeqCst);
                let to = [(header::LOCATION, "/items/z?q=x&format=json")];
                async move { (StatusCode::FOUND, to) }
            }),
        )
        .route(
            "/items/z",
            get(move || {
                second[1].fetch_add(1, Ordering::SeqCst);
                async { axum::Json(serde_json::json!({ "found": "second path" })) }
            }),
        );
    let (port, ca) = crate::test_tls::https_server_for(app, &[host]).await;
    let servers = [(host, port)];

    // An ordinary tool without a limit follows this very redirect.
    let unpaced = changed(host, "    rate_limit:\n      interval_ms: 60000\n", "");
    let ordinary = backend(None, &[&unpaced], &servers, &ca);
    let answer = call(&ordinary, TOOL, "a").await.expect("an answer");
    assert!(answer.to_string().contains("second path"), "{answer}");
    assert_eq!(counts(), [1, 1]);

    let (backend, demo) = running(manifest(host), &[&tool(host)], &servers, &ca);
    let refused = call(&backend, TOOL, "a")
        .await
        .expect_err("a redirect is no answer")
        .to_string();
    // The host has a limit now, so the client that follows redirects would
    // stop here too: only the text tells which one the call left on.
    assert!(refused.contains("does not follow redirects"), "{refused}");
    assert_eq!(demo.handed.lock().len(), 1);
    assert_eq!(counts(), [2, 1], "the redirect was followed");
}

/// Control, passes without the demo's own code: the tool's one-call-a-minute
/// limit belongs to its host, whichever tool calls.
#[tokio::test]
async fn one_host_has_one_slot() {
    let (host, free) = ("slot.demo.test", "free.demo.test");
    let (stub, ca) = Stub::start_tls(Reply::json("{}"), &[host, free]).await;
    let servers = [(host, stub.port), (free, stub.port)];
    let second = changed(host, "name: demo_item", "name: demo_other");
    let mut reviewed = manifest(host);
    let entry = manifest_of(host, &second).entries[TOOL].clone();
    reviewed.entries.insert("demo_other".to_owned(), entry);
    let (backend, _) = running(reviewed, &[&tool(host), &second], &servers, &ca);

    call(&backend, TOOL, "a").await.expect("the first call");
    for name in [TOOL, "demo_other"] {
        let text = call(&backend, name, "b")
            .await
            .expect_err("too early")
            .to_string();
        assert!(
            text.contains("one request per 60000 ms; retry after "),
            "{text}"
        );
    }
    assert_eq!(stub.count(), 1);

    let (backend, _) = running(manifest(free), &[&tool(free)], &servers, &ca);
    let (one, two) = tokio::join!(call(&backend, TOOL, "a"), call(&backend, TOOL, "b"));
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    assert_eq!(stub.count(), 2);
}

/// Control, green before the check has rules: each tool brings its timeout.
#[tokio::test]
async fn a_silent_service_is_given_up() {
    let host = "silent.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::Stall, &[host]).await;
    let text = changed(host, "timeout: 15", "timeout: 1");
    let reviewed = manifest_of(host, &text);
    let (backend, _) = running(reviewed, &[&text], &[(host, stub.port)], &ca);
    tokio::time::timeout(crate::test_wait::HANG_BOUND, call(&backend, TOOL, "a"))
        .await
        .expect("the client ends the call itself")
        .expect_err("silence is no answer");
    assert_eq!(stub.count(), 1, "one attempt");
}

/// Whether the demo delivers `body`, sent with `headers`.
async fn delivers(host: &str, headers: HeaderMap, body: Bytes) -> bool {
    let app = axum::Router::new().fallback(move || {
        let answer = (headers.clone(), body.clone());
        async move { answer }
    });
    let (port, ca) = crate::test_tls::https_server_for(app, &[host]).await;
    let (backend, _) = running(manifest(host), &[&tool(host)], &[(host, port)], &ca);
    match call(&backend, TOOL, "a").await {
        Ok(_) => true,
        Err(crate::Error::ResponseTooLarge { .. }) => false,
        Err(other) => panic!("{host}: {other}"),
    }
}

/// A JSON text of `len` bytes.
fn json_text(len: usize) -> Bytes {
    Bytes::from(format!("\"{}\"", "a".repeat(len - 2)))
}

#[tokio::test]
async fn an_answer_over_one_megabyte_is_refused() {
    let json =
        || HeaderMap::from_iter([(header::CONTENT_TYPE, "application/json".parse().unwrap())]);
    assert!(delivers("fits.demo.test", json(), json_text(LIMIT)).await);
    assert!(!delivers("over.demo.test", json(), json_text(LIMIT + 1)).await);

    let mut zip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    zip.write_all(&json_text(2 * LIMIT)).expect("compressed");
    let small = Bytes::from(zip.finish().expect("compressed"));
    assert!(small.len() < LIMIT, "premise: small on the wire");
    let mut headers = json();
    headers.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
    assert!(!delivers("zipped.demo.test", headers, small).await);
}

/// Refusing is not enough: the reading itself ends. The service offers 64 MiB
/// piece by piece and counts what the connection took.
#[tokio::test]
async fn reading_stops_at_one_megabyte() {
    const PIECE: usize = 64 * 1024;
    let host = "endless.demo.test";
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    let app = axum::Router::new().fallback(move || {
        let count = Arc::clone(&count);
        async move {
            Body::from_stream(futures::stream::iter((0..1024).map(move |_| {
                count.fetch_add(PIECE, Ordering::SeqCst);
                Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; PIECE]))
            })))
        }
    });
    let (port, ca) = crate::test_tls::https_server_for(app, &[host]).await;
    let (backend, _) = running(manifest(host), &[&tool(host)], &[(host, port)], &ca);
    let error = call(&backend, TOOL, "a").await.expect_err("too large");
    assert!(
        matches!(error, crate::Error::ResponseTooLarge { .. }),
        "{error}"
    );
    // What the sockets buffer on the way comes on top of the limit.
    let taken = taken.load(Ordering::SeqCst);
    assert!(
        (LIMIT..12 * LIMIT).contains(&taken),
        "{taken} bytes were taken"
    );
}
