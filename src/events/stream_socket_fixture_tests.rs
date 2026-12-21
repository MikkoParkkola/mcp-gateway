// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A real listener for the `events/stream` socket rows: the stream's own
//! response body behind the server the gateway runs, on real time.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::routing::post;
use serde_json::json;

use super::stream_test_support::{Fixture, NAME, caller, fixture_with, services};

/// The heartbeat floor the socket rows run under, on real time.
pub(super) const FLOOR_MS: u64 = 100;
/// The write deadline that floor gives: three heartbeat intervals.
pub(super) const WRITE_DEADLINE_MS: u64 = 3 * FLOOR_MS;
/// The wire bytes of an occurrence put with the tag `after`, which only the
/// frame carrying that occurrence holds: a heartbeat or a padding occurrence
/// does not, so a control stream is seen to receive that one occurrence.
pub(super) const AFTER: &str = r#""tag":"after""#;

pub(super) struct Served {
    pub f: Arc<Fixture>,
    pub addr: SocketAddr,
    handle: axum_server::Handle<SocketAddr>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

/// One POST opens a stream for the principal the path names, from now, at
/// the floor heartbeat; a refusal is answered as its code in plain text.
async fn open(
    State(f): State<Arc<Fixture>>,
    axum::extract::Path(who): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let params = json!({ "name": NAME, "heartbeatMs": FLOOR_MS });
    match f.open_as(caller(&who), params).await {
        Ok(opened) => crate::gateway::streaming::events_stream_response(opened),
        Err(refusal) => (
            axum::http::StatusCode::BAD_REQUEST,
            refusal.code.to_string(),
        )
            .into_response(),
    }
}

/// The fixture's hub behind `axum_server`, as `gateway::server::listener`
/// serves the gateway: HTTP/1.1 and HTTP/2 on one plain listener.
pub(super) async fn serve() -> Served {
    // One stream per principal, so a second one opening proves the slot of
    // the first came back.
    let events = crate::config::EventsConfig {
        max_subscriptions_per_principal: 1,
        ..crate::config::EventsConfig::default()
    };
    let f = Arc::new(fixture_with(
        &events,
        services(crate::config::Config::default()),
    ));
    f.hub.heartbeat_floor_for_test(FLOOR_MS);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let app = axum::Router::new()
        .route("/{who}", post(open))
        .with_state(Arc::clone(&f));
    let handle = axum_server::Handle::<SocketAddr>::new();
    let server = axum_server::from_tcp(listener)
        .expect("server")
        .handle(handle.clone());
    tokio::spawn(server.serve(app.into_make_service()));
    Served { f, addr, handle }
}

/// Poll `ready` on real time until it holds, failing after ten seconds.
pub(super) async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what} never held");
        // settle: a real-time poll of state another task changes
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Feed 64 KiB occurrences until the stalled stream's task exits at its write
/// deadline, leaving `live` stream tasks. An occurrence goes in only while no
/// frame reservation is pending: one the reading control stream holds clears
/// as it reads, so feeding resumes, and only the stalled stream's stays
/// pending through its deadline. So the feeder cannot stop on the control
/// stream's backpressure instead of the stalled one's.
pub(super) async fn stall(served: &Served, live: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut n = 0_u32;
    while served.f.hub.stream_tasks() != live {
        assert!(
            std::time::Instant::now() < deadline,
            "the stalled reader never exerted backpressure to its write deadline"
        );
        if served.f.hub.stream_reserves_pending() == 0 {
            let pad = json!({ "pad": "x".repeat(64 * 1024) });
            let event = super::stream_test_support::occurrence(&format!("pad{n}"), pad);
            served.f.put_event(event).await;
            n += 1;
        }
        // settle: lets the stream tasks write what the socket or window allows
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// The stalled stream ended in one forced abort whose reservation stayed
/// pending through the write deadline: the deadline ended it, not an early
/// close or reset.
pub(super) fn assert_one_abort_at_the_deadline(served: &Served) {
    let pending = served.f.hub.stream_aborts_pending();
    let [waited] = pending.as_slice() else {
        panic!("one forced abort, got {pending:?}")
    };
    assert!(
        *waited >= std::time::Duration::from_millis(WRITE_DEADLINE_MS),
        "the reservation stayed pending through the deadline: {waited:?}"
    );
}
