// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! w2: a capability write strands the cached reads of both caches, each
//! proved on its own: the gateway's response cache (w2a), and the executor's
//! own cache with the response cache off (w2b), so only the inner copy can
//! have answered the hit.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use super::*;

/// Two capabilities on one capability backend at counting endpoints:
/// `lookup` (read-only, ttl 60, so the executor's own cache is on too) and
/// `mark` (a write). Returns the two endpoints' hit counts, read then write.
pub(super) async fn capability_pair(meta: &MetaMcp) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (hits, marks) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (counter, marked) = (Arc::clone(&hits), Arc::clone(&marks));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let app = axum::Router::new()
            .route(
                "/probe",
                axum::routing::get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        axum::Json(json!({"ok": true}))
                    }
                }),
            )
            .route(
                "/mark",
                axum::routing::post(move || {
                    let marked = Arc::clone(&marked);
                    async move {
                        marked.fetch_add(1, Ordering::SeqCst);
                        axum::Json(json!({"marked": true}))
                    }
                }),
            );
        axum::serve(listener, app).await.expect("serve");
    });
    let base_url = crate::test_fixture_host::fixture_url(port);
    let define = |name: &str, metadata: &str, path: &str, method: &str| {
        crate::capability::parse_capability(&format!(
            "name: {name}\ndescription: d\nmetadata:\n{metadata}\
             providers:\n  primary:\n    service: rest\n    config:\n      \
             base_url: {base_url}\n      path: {path}\n      method: {method}\n"
        ))
        .expect("fixture capability")
    };
    let client = crate::test_fixture_host::fixture_client(Duration::from_secs(5));
    let executor =
        Arc::new(crate::capability::CapabilityExecutor::new().with_test_http_client(client));
    let capabilities = Arc::new(crate::capability::CapabilityBackend::new(
        "capabilities",
        executor,
    ));
    let lookup = "  read_only: true\ncache:\n  strategy: exact\n  ttl: 60\n";
    for definition in [
        define("lookup", lookup, "/probe", "GET"),
        define("mark", "  read_only: false\n", "/mark", "POST"),
    ] {
        capabilities
            .register_capability(definition)
            .expect("register");
    }
    meta.set_capabilities(capabilities);
    (hits, marks)
}

/// Read, read (a hit), write, read: the read endpoint's count at the end.
async fn read_write_read(meta: &MetaMcp) -> usize {
    let (hits, marks) = capability_pair(meta).await;
    for _ in 0..2 {
        invoke_as(meta, "capabilities", "lookup", "alice")
            .await
            .expect("the read is answered");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "premise: the second read is a hit"
    );
    let answer = invoke_as(meta, "capabilities", "mark", "alice")
        .await
        .expect("the write is answered");
    assert_ne!(
        answer["isError"],
        json!(true),
        "premise: the write succeeded: {answer}"
    );
    assert_eq!(marks.load(Ordering::SeqCst), 1, "premise: the write ran");
    invoke(meta, "capabilities", "lookup").await;
    let after = hits.load(Ordering::SeqCst);
    // The read after that one is a hit again: the cache still caches.
    invoke(meta, "capabilities", "lookup").await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        after,
        "the next read was not a hit"
    );
    after
}

/// w2a: the response cache. Mutant: the guard removed from the meta send.
/// (The executor's copy is stranded too, so a single missing guard shows.)
#[tokio::test]
async fn w2a_a_capability_write_strands_the_response_cache() {
    let (meta, _) = gateway(&[]).await;
    assert_eq!(
        read_write_read(&meta).await,
        2,
        "the response cache served the read"
    );
}

/// A meta route with no response cache in front, so any hit is the
/// executor's own.
pub(super) fn without_response_cache() -> MetaMcp {
    MetaMcp::with_features(
        Arc::new(crate::backend::BackendRegistry::new()),
        None,
        None,
        None,
        Duration::from_secs(300),
    )
}

/// w2b: the executor's own cache, with no response cache in front, so the
/// hit can only be the inner copy. Mutant: the executor's key without the
/// count, or its guard removed.
#[tokio::test]
async fn w2b_a_capability_write_strands_the_executors_cache() {
    let meta = without_response_cache();
    assert_eq!(
        read_write_read(&meta).await,
        2,
        "the executor's cache served the read"
    );
}
