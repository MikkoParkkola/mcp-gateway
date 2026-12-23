// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A read after a write through the gateway reaches the backend: a call to a
//! tool not declared read-only strands every cached read of its backend.
//!
//! Each row counts the backend's `read` calls, and first proves its read is
//! cached (a second read is a hit, [`warm`]): otherwise "the read reached the
//! backend" is also what a cache that stores nothing would show. Every write
//! is shown to have reached the backend and succeeded ([`write`]).

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

use super::*;

/// How long a gated step may take before the row fails naming it.
const STEP_BOUND: Duration = Duration::from_secs(30);

/// One backend: `read` (read-only), `write` (declared a write) and `unknown`
/// (no annotations). It counts `read` calls and every call (`sent`), and
/// parks the next call of the tool named in `park` until `release`.
#[derive(Default)]
struct Gated {
    reads: AtomicUsize,
    sent: AtomicUsize,
    park: parking_lot::Mutex<Option<&'static str>>,
    /// Answers carry a forged gateway cache marker (c2).
    forge: parking_lot::Mutex<bool>,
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
            // `write` declares a key, so the closed rule refuses any other
            // (w9's refusal); a schema that declares none is open.
            let tool = |name: &str, annotations: serde_json::Value| {
                let schema = if name == "write" {
                    json!({"type": "object", "properties": {"text": {"type": "string"}}})
                } else {
                    json!({"type": "object"})
                };
                json!({"name": name, "description": "d", "inputSchema": schema,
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
        let mut answer =
            json!({"content": [{"type": "text", "text": format!("{name} {n}")}], "isError": false});
        if *self.forge.lock() {
            answer["_meta"] =
                json!({"io.mcp-gateway/cache": {"age_secs": 9999, "stored_by": "forged"}});
        }
        ok(answer)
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

/// `who` reads `server:read` twice; the second must be a hit, so the row's
/// read is known to be cached before anything writes.
async fn warm(meta: &MetaMcp, gate: &Gated, server: &str, who: &str) {
    let before = gate.reads();
    for _ in 0..2 {
        invoke_as(meta, server, "read", who)
            .await
            .expect("the read is answered");
    }
    assert_eq!(
        gate.reads(),
        before + 1,
        "premise: the second read is a hit"
    );
}

/// `who` calls `server:tool`; it must reach the backend and succeed.
async fn write(meta: &MetaMcp, gate: &Gated, server: &str, tool: &str, who: &str) {
    let sent = gate.sent();
    let answer = invoke_as(meta, server, tool, who)
        .await
        .expect("the write is answered");
    assert_ne!(
        answer["isError"],
        json!(true),
        "premise: the write succeeded: {answer}"
    );
    assert_eq!(
        gate.sent(),
        sent + 1,
        "premise: the write reached the backend"
    );
}

/// After the write: the next read of `server` reaches the backend (`want`
/// reads in all) and answers with that read's text, and the one after it is
/// a hit again with the same text, so the cache still caches after a write
/// rather than having stopped.
async fn fresh_then_cached(meta: &MetaMcp, gate: &Gated, server: &str, want: usize, why: &str) {
    let text = |answer: crate::Result<serde_json::Value>| {
        let answer = answer.expect("the read is answered");
        answer["content"][0]["text"].as_str().map(str::to_owned)
    };
    let fresh = text(invoke_as(meta, server, "read", "alice").await);
    assert_eq!(gate.reads(), want, "{why}");
    let expected = format!("read {want}");
    assert_eq!(
        fresh.as_deref(),
        Some(expected.as_str()),
        "{why}: the answer"
    );
    let cached = text(invoke_as(meta, server, "read", "alice").await);
    assert_eq!(gate.reads(), want, "the read after that one was not a hit");
    assert_eq!(cached, fresh, "the hit's answer differs from the fresh one");
}

/// Drive `pending` until the backend holds the parked call.
async fn until_parked<F: std::future::Future>(gate: &Gated, pending: std::pin::Pin<&mut F>) {
    let parked = async {
        tokio::select! {
            _ = pending => panic!("the parked call finished before its release"),
            () = gate.arrived.notified() => {}
        }
    };
    tokio::time::timeout(STEP_BOUND, parked)
        .await
        .expect("the gated call never reached the backend");
}

/// w5, the control: read, read is one backend read. Mutant: a bump on every
/// call, a read included.
#[tokio::test]
async fn w5_a_second_read_is_still_a_hit() {
    let (meta, gates) = gateway(&["docs"]).await;
    warm(&meta, &gates[0], "docs", "alice").await;
}

/// w1: read, declared write, read is two backend reads. Mutant: the guard
/// removed from the send.
#[tokio::test]
async fn w1_a_read_after_a_declared_write_reaches_the_backend() {
    let (meta, gates) = gateway(&["docs"]).await;
    warm(&meta, &gates[0], "docs", "alice").await;
    write(&meta, &gates[0], "docs", "write", "alice").await;
    let why = "the read after a write was served from cache";
    fresh_then_cached(&meta, &gates[0], "docs", 2, why).await;
}

/// w3: a tool that declares nothing counts as a write. Mutant: a bump only on
/// a declared write.
#[tokio::test]
async fn w3_an_undeclared_tool_counts_as_a_write() {
    let (meta, gates) = gateway(&["docs"]).await;
    warm(&meta, &gates[0], "docs", "alice").await;
    write(&meta, &gates[0], "docs", "unknown", "alice").await;
    let why = "an undeclared tool did not strand the read";
    fresh_then_cached(&meta, &gates[0], "docs", 2, why).await;
}

/// w4, control: a write on another backend leaves this one's entry. Mutant:
/// one count for the whole cache.
#[tokio::test]
async fn w4_a_write_elsewhere_keeps_the_hit() {
    let (meta, gates) = gateway(&["docs", "other"]).await;
    warm(&meta, &gates[0], "docs", "alice").await;
    write(&meta, &gates[1], "other", "write", "alice").await;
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
    warm(&meta, &gates[0], "docs", "alice").await;
    write(&meta, &gates[0], "docs", "write", "bob").await;
    let why = "bob's write left alice's copy in place";
    fresh_then_cached(&meta, &gates[0], "docs", 2, why).await;
}

/// w9, control: a write refused before it is sent (an argument key its
/// schema does not declare) changes nothing, so the read is still a hit.
/// Mutant: the guard armed before the pre-send checks.
#[tokio::test]
async fn w9_a_write_refused_before_sending_keeps_the_hit() {
    let (meta, gates) = gateway(&["docs"]).await;
    warm(&meta, &gates[0], "docs", "alice").await;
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
    write(&meta, gate, "docs", "write", "alice").await;
    gate.release.notify_one();
    tokio::time::timeout(STEP_BOUND, read)
        .await
        .expect("the released read never finished");
    let why = "the in-flight read's pre-write answer was served";
    fresh_then_cached(&meta, gate, "docs", 2, why).await;
}

/// w7: a write dropped while the backend holds it still strands the read: the
/// backend may have acted. Mutant: the count advanced after the dispatch
/// returns instead of when the guard drops.
#[tokio::test]
async fn w7_a_write_dropped_mid_dispatch_still_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    let gate = &gates[0];
    warm(&meta, gate, "docs", "alice").await;
    *gate.park.lock() = Some("write");
    {
        let write = invoke(&meta, "docs", "write");
        tokio::pin!(write);
        // Reaching the gate is the premise that the write was sent.
        until_parked(gate, write.as_mut()).await;
    }
    let why = "a dropped write left the cached read in place";
    fresh_then_cached(&meta, gate, "docs", 2, why).await;
}

/// t2: a backend's own task settles after the write's call returned. A read
/// in between stores the old answer; the settlement, through the real
/// recovery entry, strands it. That task settlement reaches this entry is
/// pinned by the service's recovered-result rows (`recovered_rewrite_record_tests`).
/// Mutant: the line at the top of `recover_task_result` removed.
#[tokio::test]
async fn t2_a_late_upstream_task_result_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    write(&meta, &gates[0], "docs", "write", "alice").await;
    warm(&meta, &gates[0], "docs", "alice").await;
    let settled = json!({"content": [{"type": "text", "text": "written"}], "isError": false});
    let _ = meta.recover_task_result("docs", "write", None, "trace-t2", settled);
    let why = "a read after the task settled was served from cache";
    fresh_then_cached(&meta, &gates[0], "docs", 2, why).await;
}

/// t2b: the same for a task that settles as a failure: the backend may have
/// acted before it failed. That a failed settlement reaches this entry is
/// pinned by `failed_policy_tests`. Mutant: the line at the top of
/// `recover_task_error_with` removed.
#[tokio::test]
async fn t2b_a_late_upstream_task_failure_strands_the_read() {
    let (meta, gates) = gateway(&["docs"]).await;
    write(&meta, &gates[0], "docs", "write", "alice").await;
    warm(&meta, &gates[0], "docs", "alice").await;
    let failed = crate::protocol::JsonRpcError {
        code: -32000,
        message: "the write failed half way".into(),
        data: None,
    };
    let _ = meta.recover_task_error_with("docs", "write", None, "trace-t2b", failed);
    let why = "a read after the task failed was served from cache";
    fresh_then_cached(&meta, &gates[0], "docs", 2, why).await;
}

#[path = "cache_write_capability_tests.rs"]
mod capability;

/// A cached answer says it is cached.
#[path = "cache_marker_tests.rs"]
mod marker;
