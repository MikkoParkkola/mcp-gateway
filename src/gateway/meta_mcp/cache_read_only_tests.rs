// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The response cache answers only for a tool its server declares read-only
//! (#3773). Any other call runs each time, however often it is repeated.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use crate::backend::{Backend, BackendRegistry};
use crate::cache::ResponseCache;
use crate::capability::{CapabilityBackend, CapabilityExecutor};
use crate::config::{BackendConfig, FailsafeConfig};
use crate::gateway::authz::AllowAll;
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::protocol::{JsonRpcResponse, RequestId};
use crate::transport::Transport;

/// Lists three tools and counts the calls that reach it.
struct Server {
    calls: Arc<AtomicUsize>,
    /// What it says about the tool `read`.
    read_only: bool,
}

#[async_trait::async_trait]
impl Transport for Server {
    async fn request(&self, method: &str, _: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let result = if method == "tools/list" {
            let schema = json!({ "type": "object" });
            json!({ "tools": [
                // No hint, and a name that sounds like a read.
                { "name": "get_or_create", "inputSchema": schema },
                { "name": "send", "inputSchema": schema,
                  "annotations": { "readOnlyHint": false } },
                { "name": "read", "inputSchema": schema,
                  "annotations": { "readOnlyHint": self.read_only } },
            ] })
        } else {
            assert_eq!(method, "tools/call");
            self.calls.fetch_add(1, Ordering::SeqCst);
            json!({ "content": [{ "type": "text", "text": "ok" }], "isError": false })
        };
        let id = RequestId::Number(1);
        Ok(JsonRpcResponse::success_serialized(id, result))
    }
    async fn notify(&self, _: &str, _: Option<Value>) -> crate::Result<()> {
        Ok(())
    }
    fn is_connected(&self) -> bool {
        true
    }
    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

/// A gateway with the response cache on, its server, and the call count.
fn gateway() -> (MetaMcp, Arc<Backend>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(Backend::new(
        "alpha",
        BackendConfig::default(),
        &FailsafeConfig::default(),
        // The tool list is never kept, so a test can have it read again.
        Duration::ZERO,
    ));
    let server = Server {
        calls: Arc::clone(&calls),
        read_only: true,
    };
    backend.set_transport_for_test(Arc::new(server));
    let registry = Arc::new(BackendRegistry::new());
    let _ = registry.register(Arc::clone(&backend));
    let cache = Some(Arc::new(ResponseCache::new()));
    let meta = MetaMcp::with_features(registry, cache, None, None, Duration::from_secs(300));
    (meta, backend, calls)
}

fn caller() -> MetaMcpCallerContext<'static> {
    MetaMcpCallerContext {
        authorizer: &AllowAll,
        api_key_name: Some("test-caller"),
        agent_id: None,
        grant_subject: None,
        verified_identity: None,
        is_admin: false,
    }
}

/// How many of two identical calls of `tool` reach the server.
async fn reached_by_two(tool: &str, listed: bool) -> usize {
    let (meta, backend, calls) = gateway();
    if listed {
        let tools = backend.get_tools_shared().await.expect("the list");
        assert_eq!(tools.len(), 3, "premise: the tools are known");
    }
    let args = json!({ "server": "alpha", "tool": tool, "arguments": { "to": "a" } });
    for _ in 0..2 {
        let answer = meta.invoke_tool(&args, None, &caller()).await;
        assert!(answer.is_ok(), "{answer:?}");
    }
    calls.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_repeated_call_without_a_read_only_hint_runs_again() {
    assert_eq!(reached_by_two("get_or_create", true).await, 2);
}

#[tokio::test]
async fn a_repeated_write_runs_again() {
    assert_eq!(reached_by_two("send", true).await, 2);
}

/// Nothing is known about the tool yet, so nothing says that it only reads.
#[tokio::test]
async fn a_repeated_call_of_an_unlisted_tool_runs_again() {
    assert_eq!(reached_by_two("read", false).await, 2);
}

/// Guard, green before the fix too.
#[tokio::test]
async fn a_repeated_read_is_answered_from_the_cache() {
    assert_eq!(reached_by_two("read", true).await, 1);
}

#[tokio::test]
async fn a_chain_runs_each_of_two_identical_writes() {
    let (meta, backend, calls) = gateway();
    backend.get_tools_shared().await.expect("the list");
    let step = json!({ "tool": "alpha:send", "arguments": { "to": "a" } });
    let chain = json!({ "chain": [step.clone(), step] });
    let answer = meta.code_mode_execute(&chain, None, &caller()).await;
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// The answer is stored while the tool is a read, so only the check before
/// serving can stop it once the server lists the tool as a write.
#[tokio::test]
async fn a_stored_answer_is_not_served_once_the_tool_may_write() {
    let (meta, backend, calls) = gateway();
    let args = json!({ "server": "alpha", "tool": "read", "arguments": { "to": "a" } });
    for (read_only, reached) in [(true, 1), (true, 1), (false, 2)] {
        let server = Server {
            calls: Arc::clone(&calls),
            read_only,
        };
        backend.set_transport_for_test(Arc::new(server));
        backend.get_tools_shared().await.expect("the list");
        let answer = meta.invoke_tool(&args, None, &caller()).await;
        assert!(answer.is_ok(), "{answer:?}");
        assert_eq!(calls.load(Ordering::SeqCst), reached, "{read_only}");
    }
}

/// How many of two identical calls of a read-only capability with this `cache`
/// block are sent. A capability refuses a local address, so its client maps a
/// public name to the test server.
async fn sent_by_capability(cache: &str) -> usize {
    let sent = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&sent);
    let app = axum::Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { axum::Json(json!({ "status": "running" })) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let port = address.port();
    let yaml = format!(
        r"
name: job_status
description: Reads the status of a job
{cache}
metadata:
  read_only: true
providers:
  primary:
    service: rest
    config:
      base_url: http://api.example.com:{port}
      path: /status
      method: GET
"
    );
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("job_status.yaml"), yaml).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve("api.example.com", address)
        .build()
        .unwrap();
    let executor = CapabilityExecutor::new().with_test_http_client(client);
    let capabilities = Arc::new(CapabilityBackend::new("caps", Arc::new(executor)));
    let path = dir.path().to_str().unwrap();
    let loaded = capabilities.load_from_directory(path).await.unwrap();
    assert_eq!(loaded, 1, "premise: the capability is loaded");

    let (meta, _, _) = gateway();
    meta.set_capabilities(capabilities);
    let args = json!({ "server": "caps", "tool": "job_status", "arguments": {} });
    for _ in 0..2 {
        let answer = meta.invoke_tool(&args, None, &caller()).await.unwrap();
        assert_ne!(answer["isError"], true, "{answer}");
    }
    sent.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_capability_that_switches_its_cache_off_is_always_asked() {
    let none = sent_by_capability("cache:\n  strategy: none").await;
    assert_eq!(none, 2, "strategy: none");
    let zero = sent_by_capability("cache:\n  strategy: exact\n  ttl: 0").await;
    assert_eq!(zero, 2, "ttl: 0");
}

/// Guard, green before the fix too: without a `cache:` block the gateway's own
/// cache still answers.
#[tokio::test]
async fn a_read_only_capability_without_a_cache_block_is_answered_from_the_cache() {
    assert_eq!(sent_by_capability("").await, 1);
}
