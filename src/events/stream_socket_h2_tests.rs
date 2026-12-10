// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream` over one real HTTP/2 connection: a stream whose reader
//! grants no window gives its slot back at the write deadline and is reset
//! alone; a reading stream on the same connection is unaffected.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use h2::RecvStream;
use h2::client::SendRequest;
use serde_json::json;

use super::stream_socket_fixture::{Served, WRITE_DEADLINE_MS, serve, until};
use super::stream_test_support::occurrence;

/// One HTTP/2 connection with a connection window large enough that a
/// stream holding its own window shut never starves its siblings.
async fn connection(addr: SocketAddr) -> SendRequest<Bytes> {
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (send, connection) = h2::client::Builder::new()
        .initial_connection_window_size(1 << 30)
        .handshake::<_, Bytes>(tcp)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    send
}

/// Open `who`'s stream and read its first frame, releasing that much window.
async fn open(send: &mut SendRequest<Bytes>, who: &str) -> RecvStream {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("http://t/{who}"))
        .body(())
        .expect("request");
    let (response, _) = send.send_request(request, true).expect("send");
    let response = crate::test_pause::within("the response", response).await;
    let mut body = response.expect("response").into_body();
    let first = next(&mut body).await.expect("a frame").expect("data");
    assert!(String::from_utf8_lossy(&first).contains("notifications/events/active"));
    body
}

/// The next data frame, its window released; `None` at a clean end.
async fn next(body: &mut RecvStream) -> Option<Result<Bytes, h2::Error>> {
    let data = crate::test_pause::within("a data frame", body.data()).await?;
    if let Ok(bytes) = &data {
        let _ = body.flow_control().release_capacity(bytes.len());
    }
    Some(data)
}

/// Feed 64 KiB occurrences until the stalled stream's reservation is pending.
async fn stall(served: &Served) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut n = 0_u32;
    while served.f.hub.stream_reserves_pending() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the stalled stream never exerted backpressure"
        );
        let pad = json!({ "pad": "x".repeat(64 * 1024) });
        served
            .f
            .put_event(occurrence(&format!("pad{n}"), pad))
            .await;
        n += 1;
        // settle: lets the stream tasks write what the windows allow
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Two streams on one connection: the first never reads again, the second is
/// drained by a task that counts its frames.
async fn stalled_beside_control(
    served: &Served,
) -> (RecvStream, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let mut send = connection(served.addr).await;
    let stalled = open(&mut send, "stalled").await;
    let mut control = open(&mut send, "control").await;
    let frames = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&frames);
    tokio::spawn(async move {
        while let Some(Ok(_)) = next(&mut control).await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (stalled, frames)
}

// 1.2: a stream granted no window gives its slot back at the write deadline;
// the control stream on the same connection keeps receiving.
#[tokio::test]
async fn stalled_http2_reader_frees_the_slot_at_the_deadline() {
    use std::sync::atomic::Ordering::SeqCst;
    let served = serve().await;
    let (_stalled, frames) = stalled_beside_control(&served).await;
    assert_eq!(served.f.hub.stream_tasks(), 2, "control: both streams run");
    stall(&served).await;
    until("the stalled task exits", || {
        served.f.hub.stream_tasks() == 1
    })
    .await;
    let pending = served.f.hub.stream_aborts_pending();
    let [waited] = pending.as_slice() else {
        panic!("one forced abort, got {pending:?}")
    };
    assert!(
        *waited >= Duration::from_millis(WRITE_DEADLINE_MS),
        "{waited:?}"
    );
    // The slot is back while the stalled stream is still open on the wire.
    let mut again = connection(served.addr).await;
    let _reopened = open(&mut again, "stalled").await;
    // Control: the sibling stream receives what is inserted after the abort.
    let before = frames.load(SeqCst);
    served.f.put("after").await;
    until("the control stream receives", || {
        frames.load(SeqCst) > before
    })
    .await;
}

// 1.3b: the forced abort is RST_STREAM for that stream alone: no clean end,
// and the connection stays up.
#[tokio::test]
async fn forced_abort_http2_is_rst_stream() {
    use std::sync::atomic::Ordering::SeqCst;
    let served = serve().await;
    let (mut stalled, frames) = stalled_beside_control(&served).await;
    stall(&served).await;
    until("the stalled task exits", || {
        served.f.hub.stream_tasks() == 1
    })
    .await;
    // Reading again drains what was buffered, then meets the reset.
    let end = loop {
        match next(&mut stalled).await {
            Some(Ok(_)) => {}
            other => break other,
        }
    };
    let Some(Err(error)) = end else {
        panic!("the stream ended cleanly instead of being reset")
    };
    assert!(error.is_reset(), "RST_STREAM, got {error:?}");
    assert!(!error.is_go_away(), "the connection was not shut");
    let before = frames.load(SeqCst);
    served.f.put("after").await;
    until("the control stream receives", || {
        frames.load(SeqCst) > before
    })
    .await;
}
