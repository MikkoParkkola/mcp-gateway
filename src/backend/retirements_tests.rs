// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The pool fence after review round 1: retired sessions close from a custody
//! thread and before shutdown returns, nothing is resent once a generation is
//! retired, and an account binding the decoder cannot read is never admitted.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use super::GrantRetirements;
use crate::backend::{Backend, PoolKey};
use crate::config::{BackendConfig, FailsafeConfig, TransportConfig};
use crate::protocol::JsonRpcResponse;
use crate::transport::Transport;
use crate::{Error, Result};

const DIGEST: &str = "d1";
const BOUND: Duration = Duration::from_secs(5);

/// Counts what it was asked to send and whether it was closed. Every request
/// fails retryably; `close` takes `linger` before it finishes, and `on_send`
/// runs inside the first send, as a retirement racing it would. After the
/// hook, each send records what a session recovery would be told.
#[derive(Default)]
struct Upstream {
    sent: AtomicUsize,
    closed: AtomicBool,
    linger: Duration,
    on_send: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    recovery: parking_lot::Mutex<Option<bool>>,
}

#[async_trait]
impl Transport for Upstream {
    async fn request(&self, _method: &str, _params: Option<Value>) -> Result<JsonRpcResponse> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.on_send.lock().take() {
            hook();
        }
        *self.recovery.lock() = Some(crate::transport::recovery_admitted());
        Err(Error::Transport("upstream dropped the call".into()))
    }

    async fn notify(&self, _method: &str, _params: Option<Value>) -> Result<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn close(&self) -> Result<()> {
        tokio::time::sleep(self.linger).await;
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// An account binding for `DIGEST` at authorization generation `generation`.
fn binding(generation: u64) -> String {
    let encoded = format!("acct:v2:{DIGEST}:1:g:1:{generation}:1:d");
    assert_eq!(
        crate::personal_accounts::grant_of_binding(&encoded),
        Some((DIGEST, generation))
    );
    encoded
}

fn per_user(binding: &str) -> PoolKey {
    PoolKey::PerUser {
        binding: binding.to_owned(),
    }
}

/// A per-user HTTP backend answering to `fence`, with `upstream` seeded into
/// the slot for `binding(1)`.
fn fenced_backend(fence: &Arc<GrantRetirements>, upstream: &Arc<Upstream>) -> Arc<Backend> {
    let propagation = crate::identity_propagation::IdentityPropagationConfig {
        strategy: crate::identity_propagation::PropagationStrategyKind::SignedAssertion,
        audience: "https://upstream.internal".into(),
        required: true,
        session_mode: crate::identity_propagation::SessionMode::PerUser,
        token_exchange_endpoint: None,
        token_exchange_scope: None,
    };
    let config = BackendConfig {
        transport: TransportConfig::Http {
            http_url: "http://127.0.0.1:9/mcp".into(),
            streamable_http: false,
            protocol_version: None,
        },
        identity_propagation: Some(propagation),
        ..BackendConfig::default()
    };
    let backend = Arc::new(Backend::new(
        "upstream",
        config,
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    backend.attach_retirements(fence);
    let seeded: Arc<dyn Transport> = Arc::clone(upstream) as Arc<dyn Transport>;
    backend.set_pooled_transport_for_test(&per_user(&binding(1)), seeded);
    backend
}

#[test]
fn undecodable_account_binding_is_not_admitted() {
    // GIVEN: a fence, and a binding with the account prefix but no grant in it
    let fence = GrantRetirements::default();
    let key = per_user("acct:v2:not-a-binding");
    // WHEN: a checkout asks to use it
    let admitted = fence.admit(&key, || ());
    // THEN: refused, not treated as an ordinary per-user key
    assert_eq!(admitted, None);
    assert_eq!(fence.admit(&per_user("caller-7"), || ()), Some(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_from_blocking_thread_closes_the_session() {
    // GIVEN: a live slot under generation 1
    let fence = Arc::new(GrantRetirements::default());
    let upstream = Arc::new(Upstream::default());
    let _backend = fenced_backend(&fence, &upstream);
    // WHEN: custody retires generation 1 from its blocking pool
    let retiring = Arc::clone(&fence);
    tokio::task::spawn_blocking(move || retiring.retire(DIGEST, 2))
        .await
        .expect("retire");
    // THEN: the upstream session is closed
    tokio::time::timeout(BOUND, async {
        while !upstream.closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the retired session was closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_waits_for_a_retired_session_to_close() {
    // GIVEN: a slot whose close takes a while, retired just before shutdown
    let fence = Arc::new(GrantRetirements::default());
    let upstream = Arc::new(Upstream {
        linger: Duration::from_millis(300),
        ..Upstream::default()
    });
    let backend = fenced_backend(&fence, &upstream);
    fence.retire(DIGEST, 2);
    // WHEN: the backend stops
    backend.stop().await.expect("stop");
    // THEN: stop returned only after the retired session closed
    assert!(upstream.closed.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_after_retirement_is_not_sent() {
    // GIVEN: a resendable call whose first send fails while the generation
    // behind it is retired
    let fence = Arc::new(GrantRetirements::default());
    let upstream = Arc::new(Upstream::default());
    let retiring = Arc::clone(&fence);
    *upstream.on_send.lock() = Some(Box::new(move || retiring.retire(DIGEST, 2)));
    let backend = fenced_backend(&fence, &upstream);
    // WHEN: the call goes through the backend's retrying dispatch
    let answer = backend
        .request_with_headers("tools/list", None, &[], Some(&binding(1)))
        .await;
    // THEN: refused after one send; the retry never reached the upstream
    assert!(answer.is_err());
    assert_eq!(upstream.sent.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_closes_the_recovery_gate_once_retired() {
    // GIVEN: a call whose generation is retired while it is on the wire
    let fence = Arc::new(GrantRetirements::default());
    let upstream = Arc::new(Upstream::default());
    let retiring = Arc::clone(&fence);
    *upstream.on_send.lock() = Some(Box::new(move || retiring.retire(DIGEST, 2)));
    let backend = fenced_backend(&fence, &upstream);
    // WHEN: the transport asks whether it may recover the session
    let _ = backend
        .request_with_headers("tools/call", None, &[], Some(&binding(1)))
        .await;
    // THEN: the dispatch's gate answers no
    assert_eq!(*upstream.recovery.lock(), Some(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_lock_waiter_rechecks_admission() {
    // GIVEN: a slot with no transport, its start lock held by another start,
    // and a second start already waiting on that lock
    let fence = Arc::new(GrantRetirements::default());
    let backend = fenced_backend(&fence, &Arc::new(Upstream::default()));
    let key = per_user(&binding(3));
    let entry = backend.pooled_entry(&key).expect("admitted");
    let holder = entry.start_lock.lock().await;
    let mut waiter = std::pin::pin!(backend.ensure_entry_started(&key));
    // The start lock is the first await in a start, so one poll that stays
    // pending has passed the admission check and is parked on that lock.
    assert!(
        futures::poll!(waiter.as_mut()).is_pending(),
        "the waiter must be parked on the held start lock"
    );
    // WHEN: the generation is retired, then the lock is released
    fence.retire(DIGEST, 4);
    drop(holder);
    let started = tokio::time::timeout(BOUND, waiter).await.expect("bounded");
    // THEN: the waiter refuses as retired instead of opening a transport
    let refused = started.map(drop).expect_err("must not start");
    assert!(refused.to_string().contains("retired"), "{refused}");
}
