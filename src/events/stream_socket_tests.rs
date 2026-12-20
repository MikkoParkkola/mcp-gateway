// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream` over a real HTTP/1.1 connection: a reader that stops
//! reading gives its slot back at the write deadline, and how each kind of
//! close looks on the wire.

use std::net::SocketAddr;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::stream_socket_fixture::{AFTER, Served, WRITE_DEADLINE_MS, serve, until};
use super::stream_test_support::{NAME, occurrence};

/// POST a stream for `who` on a new connection whose receive buffer is
/// `rcvbuf` bytes, and read up to the first frame.
async fn connect(addr: SocketAddr, who: &str, rcvbuf: Option<u32>) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    if let Some(bytes) = rcvbuf {
        socket.set_recv_buffer_size(bytes).expect("rcvbuf");
    }
    let mut stream = socket.connect(addr).await.expect("connect");
    let request = format!("POST /{who} HTTP/1.1\r\nhost: t\r\ncontent-length: 0\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("request");
    read_past(&mut stream, "notifications/events/active").await;
    stream
}

/// Read until the bytes so far contain `needle`; the text read.
async fn read_past(stream: &mut TcpStream, needle: &str) -> String {
    let mut seen = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = crate::test_pause::within("a read", stream.read(&mut chunk)).await;
        let n = read.expect("read");
        assert!(n > 0, "closed before {needle}");
        seen.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&seen);
        // A refusal has no stream to wait for: say so at once.
        assert!(
            !text.starts_with("HTTP/1.1 4"),
            "the stream was refused: {text}"
        );
        if text.contains(needle) {
            return text.into_owned();
        }
    }
}

/// Everything left on the connection, to its end (a reset ends it too).
async fn read_to_end(stream: &mut TcpStream) -> String {
    let mut seen = Vec::new();
    let _ = crate::test_pause::within("the end", stream.read_to_end(&mut seen)).await;
    String::from_utf8_lossy(&seen).into_owned()
}

/// A 64 KiB occurrence, so the kernel's buffers fill in a few writes.
fn big(tag: &str) -> super::fanout::SourceEvent {
    occurrence(tag, json!({ "pad": "x".repeat(64 * 1024) }))
}

/// Feed occurrences until the stalled stream's task exits at its write
/// deadline, leaving `live` stream tasks. A big occurrence goes in only while
/// no frame reservation is pending: a reservation the reading control stream
/// holds clears as it reads, so feeding resumes, and only the stalled
/// stream's stays pending through its deadline. So the feeder cannot stop on
/// the control stream's backpressure instead of the stalled one's.
async fn stall(served: &Served, live: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut n = 0_u32;
    while served.f.hub.stream_tasks() != live {
        assert!(
            std::time::Instant::now() < deadline,
            "the stalled reader never exerted backpressure to its write deadline"
        );
        if served.f.hub.stream_reserves_pending() == 0 {
            served.f.put_event(big(&format!("pad{n}"))).await;
            n += 1;
        }
        // settle: lets the stream task write what it can to the socket
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

// 1.1: a reader that stops reading gives its slot back at the write deadline,
// whatever its connection does; a reading stream is unaffected.
#[tokio::test]
async fn stalled_http1_reader_frees_the_slot_at_the_deadline() {
    let served = serve().await;
    let _stalled = connect(served.addr, "stalled", Some(4096)).await;
    let mut control = connect(served.addr, "control", None).await;
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let kept = std::sync::Arc::clone(&received);
    tokio::spawn(async move {
        let mut chunk = vec![0_u8; 64 * 1024];
        while let Ok(n @ 1..) = control.read(&mut chunk).await {
            kept.lock()
                .expect("the bytes")
                .extend_from_slice(&chunk[..n]);
        }
    });
    assert_eq!(served.f.hub.stream_tasks(), 2, "control: both streams run");
    stall(&served, 1).await;
    let pending = served.f.hub.stream_aborts_pending();
    let [waited] = pending.as_slice() else {
        panic!("one forced abort, got {pending:?}")
    };
    assert!(
        *waited >= Duration::from_millis(WRITE_DEADLINE_MS),
        "the reservation stayed pending through the deadline: {waited:?}"
    );
    // Its slot is back while its connection is still open: the same
    // principal, capped at one stream, opens another.
    let _again = connect(served.addr, "stalled", None).await;
    assert_eq!(served.f.hub.stream_tasks(), 2);
    // Control: the reading stream receives the occurrence put after the
    // abort, that one itself, not just any bytes a heartbeat would carry.
    served.f.put("after").await;
    until(
        "the control stream receives the occurrence after the abort",
        || String::from_utf8_lossy(&received.lock().expect("the bytes")).contains(AFTER),
    )
    .await;
}

// 1.3a: after a forced abort the connection ends without the final chunk.
#[tokio::test]
async fn forced_abort_http1_ends_without_the_final_chunk() {
    let served = serve().await;
    let mut stalled = connect(served.addr, "stalled", Some(4096)).await;
    stall(&served, 0).await;
    let rest = read_to_end(&mut stalled).await;
    assert!(
        !rest.ends_with("0\r\n\r\n"),
        "a forced abort must not end the body cleanly"
    );
    assert!(!rest.contains("resultType"), "no result frame was written");
}

// 1.4: a server-initiated close writes the result frame and ends cleanly.
#[tokio::test]
async fn graceful_close_ends_the_body_cleanly() {
    let served = serve().await;
    let mut reader = connect(served.addr, "alice", None).await;
    served.f.stop.send_replace(true);
    // The connection is kept alive, so the end of the body is its last
    // chunk, not the end of the connection.
    let rest = read_past(&mut reader, "0\r\n\r\n").await;
    assert!(rest.contains(r#""resultType":"complete""#), "{rest}");
    assert!(rest.ends_with("0\r\n\r\n"), "the chunked body is complete");
}

// 1.6: a client that goes away releases everything the stream held.
#[tokio::test]
async fn client_abort_releases_everything() {
    let served = serve().await;
    let free = served.f.hub.stream_slots_free();
    let reader = connect(served.addr, "alice", None).await;
    assert_eq!(served.f.hub.stream_tasks(), 1, "control: the stream runs");
    assert_eq!(served.f.hub.stream_slots_free(), free - 1);
    drop(reader);
    until("the task ends", || served.f.hub.stream_tasks() == 0).await;
    until("the body is dropped", || served.f.hub.stream_bodies() == 0).await;
    assert_eq!(served.f.hub.stream_slots_free(), free);
    // Nothing reads the type's head any more.
    assert_eq!(served.f.hub.tap_readers(NAME), 0);
}
