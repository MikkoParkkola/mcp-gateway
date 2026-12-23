// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A read after a write through the gateway reaches the backend: a call to a
//! tool not declared read-only strands every cached read of its backend.
//!
//! Each row counts the backend's `read` calls. The hit control (w5) keeps the
//! rest honest: "the read reached the backend" is also what a cache that
//! stores nothing would show.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

use super::*;

/// One backend: `read` (read-only), `write` (declared a write) and `unknown`
/// (no annotations). It counts `read` calls and every call (`sent`), and
/// parks the next call of the tool named in `park` until `release`.
#[derive(Default)]
struct Gated {
    reads: AtomicUsize,
    sent: AtomicUsize,
    park: parking_lot::Mutex<Option<&'static str>>,
    arrived: Notify,
    release: Notify,
}

#[async_trait::async_trait]
impl crate::transport::Transport for Gated {
    async fn request(
        &self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> crate::Result<crate::protocol::JsonRpcResponse> {
        let ok = |result| {
            Ok(crate::protocol::JsonRpcResponse::success_serialized(
                RequestId::Number(1),
                result,
            ))
        };
        if method == "tools/list" {
            let tool = |name: &str, annotations: serde_json::Value| {
                json!({"name": name, "description": "d", "inputSchema": {"type": "object"},
                       "annotations": annotations})
            };
            return ok(json!({"tools": [
                tool("read", ann(READ_ONLY)),
                tool("write", ann(IDEMPOTENT_WRITE)),
                tool("unknown", json!(null)),
            ]}));
        }
        let name = params
            .as_ref()
            .and_then(|p| p["name"].as_str())
            .unwrap_or_default()
            .to_owned();
        self.sent.fetch_add(1, Ordering::SeqCst);
        let n = if name == "read" {
            self.reads.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            0
        };
        let parks = {
            let mut park = self.park.lock();
            let hit = park.is_some_and(|tool| tool == name);
            if hit {
                *park = None;
            }
            hit
        };
        if parks {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        ok(json!({"content": [{"type": "text", "text": format!("{name} {n}")}], "isError": false}))
    }

    async fn notify(&self, _method: &str, _params: Option<serde_json::Value>) -> crate::Result<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

impl Gated {
    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

/// A meta route over one discovered `Gated` backend per name in `servers`.
async fn gateway(servers: &[&str]) -> (MetaMcp, Vec<Arc<Gated>>) {
    use crate::backend::Backend;
    use crate::config::{BackendConfig, FailsafeConfig};

    let registry = Arc::new(crate::backend::BackendRegistry::new());
    let mut gates = Vec::new();
    for &server in servers {
        // The default argument-key rule (closed), which w9's refusal needs;
        // every slot is listed below, so nothing fills one ahead of the gate.
        let backend = Arc::new(Backend::new(
            server,
            BackendConfig::default(),
            &FailsafeConfig::default(),
            Duration::from_secs(300),
        ));
        let gate = Arc::new(Gated::default());
        let transport: Arc<dyn crate::transport::Transport> = Arc::clone(&gate) as _;
        backend.set_transport_for_test(transport);
        let _ = registry.register(Arc::clone(&backend));
        backend.get_tools_shared().await.expect("tools/list");
        gates.push(gate);
    }
    let meta = MetaMcp::with_features(
        registry,
        Some(Arc::new(crate::cache::ResponseCache::new())),
        None,
        None,
        Duration::from_secs(300),
    );
    (meta, gates)
}

async fn call_as(meta: &MetaMcp, server: &str, tool: &str, who: &str) {
    let _ = meta
        .invoke_tool(
            &json!({"server": server, "tool": tool, "arguments": {}}),
            Some("session-1"),
            &allow_all_ctx_named(Some(who), None),
        )
        .await;
}

/// Drive `pending` until the backend holds the parked call.
async fn until_parked<F: std::future::Future>(gate: &Gated, pending: std::pin::Pin<&mut F>) {
    tokio::select! {
        _ = pending => panic!("the parked call finished before its release"),
        () = gate.arrived.notified() => {}
    }
}

/// w5, the control: read, read is one backend read. Mutant: a bump on every
/// call, a read included.
#[tokio::test]
async fn w5_a_second_read_is_still_a_hit() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "read").await;
    invoke(&meta, "docs", "read").await;
    assert_eq!(gates[0].reads(), 1, "a read with no write between is a hit");
}

/// w1: read, declared write, read is two backend reads. Mutant: the guard
/// removed from the send.
#[tokio::test]
async fn w1_a_read_after_a_declared_write_reaches_the_backend() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "read").await;
    invoke(&meta, "docs", "write").await;
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gates[0].reads(),
        2,
        "the read after a write was served from cache"
    );
}

/// w3: a tool that declares nothing counts as a write. Mutant: a bump only on
/// a declared write.
#[tokio::test]
async fn w3_an_undeclared_tool_counts_as_a_write() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "read").await;
    invoke(&meta, "docs", "unknown").await;
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gates[0].reads(),
        2,
        "an undeclared tool did not strand the read"
    );
}

/// w4, control: a write on another backend leaves this one's entry. Mutant:
/// one count for the whole cache.
#[tokio::test]
async fn w4_a_write_elsewhere_keeps_the_hit() {
    let (meta, gates) = gateway(&["docs", "other"]).await;
    invoke(&meta, "docs", "read").await;
    invoke(&meta, "other", "write").await;
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gates[0].reads(),
        1,
        "another backend's write stranded this read"
    );
}

/// w4b: one caller's write strands another caller's cached read of the same
/// backend. Mutant: a count kept per principal.
#[tokio::test]
async fn w4b_a_write_by_one_caller_strands_another_callers_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    call_as(&meta, "docs", "read", "alice").await;
    call_as(&meta, "docs", "write", "bob").await;
    call_as(&meta, "docs", "read", "alice").await;
    assert_eq!(
        gates[0].reads(),
        2,
        "bob's write left alice's copy in place"
    );
}

/// w9, control: a write refused before it is sent (an argument key its
/// schema does not declare) changes nothing, so the read is still a hit.
/// Mutant: the guard armed before the pre-send checks.
#[tokio::test]
async fn w9_a_write_refused_before_sending_keeps_the_hit() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "read").await;
    let refused = meta
        .invoke_tool(
            &json!({"server": "docs", "tool": "write", "arguments": {"undeclared": 1}}),
            Some("session-1"),
            &allow_all_ctx_named(Some("alice"), None),
        )
        .await;
    assert!(
        !refused
            .as_ref()
            .is_ok_and(|answer| answer["isError"] != json!(true)),
        "premise: the write is refused: {refused:?}"
    );
    assert_eq!(
        gates[0].sent(),
        1,
        "premise: the write never reached the backend"
    );
    invoke(&meta, "docs", "read").await;
    assert_eq!(gates[0].reads(), 1, "a refused write stranded the read");
}

/// w6, the race: a read parked at the backend stores after a write that
/// started and finished while it was parked. Its entry is unreachable, so the
/// next read reaches the backend. Mutant: the store reads the count again
/// instead of using the one the read started with.
#[tokio::test]
async fn w6_a_read_in_flight_across_a_write_stores_nothing_reachable() {
    let (meta, gates) = gateway(&["docs"]).await;
    let gate = &gates[0];
    *gate.park.lock() = Some("read");
    let read = invoke(&meta, "docs", "read");
    tokio::pin!(read);
    until_parked(gate, read.as_mut()).await;
    invoke(&meta, "docs", "write").await;
    gate.release.notify_one();
    read.await;
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gate.reads(),
        2,
        "the in-flight read's pre-write answer was served"
    );
}

/// w7: a write dropped while the backend holds it still strands the read: the
/// backend may have acted. Mutant: the count advanced after the dispatch
/// returns instead of when the guard drops.
#[tokio::test]
async fn w7_a_write_dropped_mid_dispatch_still_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    let gate = &gates[0];
    invoke(&meta, "docs", "read").await;
    *gate.park.lock() = Some("write");
    {
        let write = invoke(&meta, "docs", "write");
        tokio::pin!(write);
        until_parked(gate, write.as_mut()).await;
    }
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gate.reads(),
        2,
        "a dropped write left the cached read in place"
    );
}

/// t2: a backend's own task settles after the write's call returned. A read
/// in between stores the old answer; the settlement, through the real
/// recovery entry, strands it. Mutant: the line at the top of
/// `recover_task_result` removed.
#[tokio::test]
async fn t2_a_late_upstream_task_result_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "write").await;
    invoke(&meta, "docs", "read").await;
    let settled = json!({"content": [{"type": "text", "text": "written"}], "isError": false});
    let _ = meta.recover_task_result("docs", "write", None, "trace-t2", settled);
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gates[0].reads(),
        2,
        "a read after the task settled was served from cache"
    );
}

/// t2b: the same for a task that settles as a failure: the backend may have
/// acted before it failed. Mutant: the line at the top of
/// `recover_task_error_with` removed.
#[tokio::test]
async fn t2b_a_late_upstream_task_failure_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    invoke(&meta, "docs", "write").await;
    invoke(&meta, "docs", "read").await;
    let failed = crate::protocol::JsonRpcError {
        code: -32000,
        message: "the write failed half way".into(),
        data: None,
    };
    let _ = meta.recover_task_error_with("docs", "write", None, "trace-t2b", failed);
    invoke(&meta, "docs", "read").await;
    assert_eq!(
        gates[0].reads(),
        2,
        "a read after the task failed was served from cache"
    );
}

/// Two capabilities on one capability backend at a counting endpoint:
/// `lookup` (read-only, ttl 60, so the executor's own cache is on too) and
/// `mark` (a write). Returns the two endpoints' hit counts, read then write.
async fn capability_pair(meta: &MetaMcp) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (hits, marks) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counter = Arc::clone(&hits);
    let marked = Arc::clone(&marks);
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

/// w2: a capability write strands the cached reads of both caches, the
/// executor's own included (ttl 60). The premise is a hit before the write.
/// Mutant: the executor's key without the count (the outer miss then meets
/// the inner copy).
#[tokio::test]
async fn w2_a_capability_write_strands_both_caches() {
    let (meta, _) = gateway(&[]).await;
    let (hits, marks) = capability_pair(&meta).await;
    invoke(&meta, "capabilities", "lookup").await;
    invoke(&meta, "capabilities", "lookup").await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "premise: the second read is a hit"
    );
    invoke(&meta, "capabilities", "mark").await;
    assert_eq!(marks.load(Ordering::SeqCst), 1, "premise: the write ran");
    invoke(&meta, "capabilities", "lookup").await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "the read after a capability write was served from a cache"
    );
}
