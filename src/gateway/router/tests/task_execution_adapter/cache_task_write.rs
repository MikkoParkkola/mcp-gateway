// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! t1: a write submitted as a task strands the cached reads of its backend
//! when the worker's dispatch settles, not when the client gets the handle.
//!
//! The backend holds the write until released, so a read made while the task
//! runs is concurrent with it and may be a hit; the read after settlement may
//! not.
use super::super::*;
use super::support::*;
use crate::protocol::JsonRpcResponse;

/// Backend [`BACKEND`]: `read` (read-only) and `write` (a write). Counts
/// `read` calls; holds every `write` until `release`.
#[derive(Default)]
struct Held {
    reads: std::sync::atomic::AtomicUsize,
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl Transport for Held {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let id = crate::protocol::RequestId::Number(1);
        if method == "tools/list" {
            let tool = |name: &str, read_only: bool| {
                json!({"name": name, "description": "d", "inputSchema": {"type": "object"},
                       "annotations": {"readOnlyHint": read_only}})
            };
            let tools = json!({"tools": [tool("read", true), tool("write", false)]});
            return Ok(JsonRpcResponse::success(id, tools));
        }
        let name = params
            .as_ref()
            .and_then(|p| p["name"].as_str())
            .unwrap_or_default()
            .to_owned();
        if name == "read" {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        } else {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        let text = json!({"content": [{"type": "text", "text": name}], "isError": false});
        Ok(JsonRpcResponse::success(id, text))
    }

    async fn notify(&self, _method: &str, _params: Option<Value>) -> crate::Result<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

/// `gateway_invoke` of `tool` on [`BACKEND`]; `task` makes it a task.
fn invoke_of(id: i64, tool: &str, task: bool) -> Value {
    let mut params = json!({
        "name": "gateway_invoke",
        "arguments": { "server": BACKEND, "tool": tool, "arguments": {} }
    });
    if task {
        params["task"] = json!({});
    }
    modern(id, "tools/call", params, true)
}

/// Mutant: the guard dropped when the submission is answered (the read made
/// while the task runs then stores under the new count, and the read after
/// settlement hits it).
#[tokio::test]
async fn t1_a_write_run_as_a_task_strands_the_read_when_it_settles() {
    let (state, _store) = super::super::meta_fixture::test_router_app_state_with_meta(
        &two_principal_auth(),
        None,
        |meta| {
            MetaMcp::with_features(
                Arc::clone(meta.registry().for_test()),
                Some(Arc::new(crate::cache::ResponseCache::new())),
                None,
                None,
                Duration::from_secs(300),
            )
        },
    )
    .await;
    let held = Arc::new(Held::default());
    let backend = Arc::new(Backend::new(
        BACKEND,
        BackendConfig::default(),
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    backend.set_transport_for_test(Arc::clone(&held) as Arc<dyn Transport>);
    assert!(
        state.backends.register(Arc::clone(&backend)),
        "fixture registration"
    );
    backend
        .get_tools()
        .await
        .expect("the backend lists its tools");
    let reads = || held.reads.load(std::sync::atomic::Ordering::SeqCst);

    post(&state, "key-a", invoke_of(1, "read", false)).await;
    post(&state, "key-a", invoke_of(2, "read", false)).await;
    std::assert_eq!(reads(), 1, "premise: the second read is a hit");

    let created = post(
        &state,
        "key-a",
        keyed(invoke_of(3, "write", true), "t1-write"),
    )
    .await;
    let id = task_id(&created);
    tokio::time::timeout(Duration::from_secs(30), held.arrived.notified())
        .await
        .expect("the worker sends the write");
    post(&state, "key-a", invoke_of(4, "read", false)).await;
    std::assert_eq!(
        reads(),
        1,
        "premise: while the task's write runs, the read is still a hit"
    );
    held.release.notify_one();
    let settled = poll_until_terminal(&state, "key-a", &id).await;
    std::assert_eq!(status_of(&settled), "completed", "premise: {settled}");

    post(&state, "key-a", invoke_of(5, "read", false)).await;
    std::assert_eq!(
        reads(),
        2,
        "the read after the task's write settled was served from cache"
    );
    post(&state, "key-a", invoke_of(6, "read", false)).await;
    std::assert_eq!(reads(), 2, "the read after that one was not a hit");
}
