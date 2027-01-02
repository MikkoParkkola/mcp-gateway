// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The size limit on a capability's answer: counted while it is read, the same
//! for REST, GraphQL and JSON-RPC, wider only for a call that saves a file.

use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use serde_json::json;

use super::client::MAX_ANSWER_BYTES as LIMIT;
use super::*;
use crate::capability::{GraphqlConfig, JsonRpcConfig, ProtocolConfig};
use crate::failsafe::HealthTracker;

/// What the server saw: requests answered, and body bytes it could hand over.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    sent: AtomicUsize,
}

/// Answers every request with `status` (and any header lines after it), then
/// `head`, `len` times the letter `A` (a zero in base64), and `tail`. No length
/// is named: the body ends when the connection does, so only counting can find
/// its size.
fn serve(
    status: &'static str,
    head: impl Into<Vec<u8>>,
    len: usize,
    tail: &'static str,
) -> (u16, Arc<Seen>) {
    let head = head.into();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a local port");
    let port = listener.local_addr().expect("its address").port();
    let seen = Arc::new(Seen::default());
    let counts = Arc::clone(&seen);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 8192];
            let _ = stream.read(&mut request);
            counts.requests.fetch_add(1, Ordering::SeqCst);
            let start = format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n");
            let mut open =
                stream.write_all(start.as_bytes()).is_ok() && stream.write_all(&head).is_ok();
            let chunk = vec![b'A'; 64 * 1024];
            let mut left = len;
            while open && left > 0 {
                let n = left.min(chunk.len());
                open = stream.write_all(&chunk[..n]).is_ok();
                if open {
                    counts.sent.fetch_add(n, Ordering::SeqCst);
                }
                left -= n;
            }
            let _ = stream.write_all(tail.as_bytes());
            // Read on until the client closes: closing with a part of its
            // request unread would reset the connection under the answer.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            while matches!(stream.read(&mut request), Ok(n) if n > 0) {}
        }
    });
    (port, seen)
}

/// One GET that may be retried, sent as the REST route sends it.
async fn get(port: u16, health: &HealthTracker) -> Result<reqwest::Response> {
    let client = crate::test_fixture_host::fixture_client(crate::test_wait::HANG_BOUND);
    let base = crate::test_fixture_host::fixture_url(port);
    let request = client.get(format!("{base}/private-path?key=CANARY"));
    send_with_retry(request, &AtomicU64::new(0), "test", true, health).await
}

/// The limit a refusal for size names; `None` for any other outcome.
fn refused_at<T>(outcome: &Result<T>) -> Option<usize> {
    match outcome {
        Err(Error::ResponseTooLarge { limit }) => Some(*limit),
        _ => None,
    }
}

#[tokio::test]
async fn an_answer_of_exactly_the_limit_arrives_whole() {
    let (port, _) = serve("200 OK", "", LIMIT, "");
    let answer = get(port, &HealthTracker::new("test")).await.unwrap();
    assert_eq!(answer.bytes().await.unwrap().len(), LIMIT);
}

/// The refusal names the limit and no address, the server is asked once, and
/// its health stays good: a few large answers say nothing about that.
#[tokio::test]
async fn one_byte_over_the_limit_is_refused_and_not_asked_again() {
    let (port, seen) = serve("200 OK", "", LIMIT + 1, "");
    let health = HealthTracker::new("test");
    let outcome = get(port, &health).await;
    assert_eq!(refused_at(&outcome), Some(LIMIT), "{outcome:?}");
    let text = outcome.unwrap_err().to_string();
    assert!(text.contains(&LIMIT.to_string()), "{text}");
    for part in ["http", "private-path", "CANARY"] {
        assert!(!text.contains(part), "{text}");
    }
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
    let metrics = health.metrics();
    assert_eq!((metrics.success_count, metrics.failure_count), (1, 0));
}

/// The rest of a far larger answer is never taken in: the server hands over
/// the limit and what the socket buffers hold, not all four times it.
#[tokio::test]
async fn a_far_larger_answer_is_cut_off_at_the_limit() {
    let (port, seen) = serve("200 OK", "", 4 * LIMIT, "");
    let outcome = get(port, &HealthTracker::new("test")).await;
    assert_eq!(refused_at(&outcome), Some(LIMIT), "{outcome:?}");
    let sent = seen.sent.load(Ordering::SeqCst);
    assert!(sent < 2 * LIMIT, "the server handed over {sent} bytes");
}

/// Bytes count as unpacked: an answer of a few bytes on the wire that unpacks
/// past the limit is refused, and one that unpacks to exactly it arrives.
#[tokio::test]
async fn a_small_gzip_answer_that_unpacks_past_the_limit_is_refused() {
    let unpacked = 64 * 1024;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gzip.write_all(&vec![b'A'; unpacked]).unwrap();
    let packed = gzip.finish().unwrap();
    assert!(packed.len() < 1024, "premise: {} bytes sent", packed.len());
    let (port, _) = serve("200 OK\r\nContent-Encoding: gzip", packed, 0, "");
    let client = crate::test_fixture_host::fixture_client(crate::test_wait::HANG_BOUND);
    let url = crate::test_fixture_host::fixture_url(port);
    let (redirects, health) = (AtomicU64::new(0), HealthTracker::new("test"));
    let read = |limit| {
        send_attempts(
            client.get(&url),
            super::client::Hops::ByClient(&redirects),
            "test",
            true,
            &health,
            1,
            limit,
            None,
        )
    };
    let outcome = read(unpacked - 1).await;
    assert_eq!(refused_at(&outcome), Some(unpacked - 1), "{outcome:?}");
    let whole = read(unpacked).await.unwrap().bytes().await.unwrap();
    assert_eq!(whole.len(), unpacked);
}

/// An error page over the limit keeps its status and headers, which callers
/// act on; only its text is dropped.
#[tokio::test]
async fn an_error_page_over_the_limit_keeps_its_status() {
    let status = "429 Too Many Requests\r\nRetry-After: 7";
    let (port, seen) = serve(status, "", LIMIT + 1, "");
    let answer = get(port, &HealthTracker::new("test")).await.unwrap();
    assert_eq!(answer.status(), 429);
    assert_eq!(answer.headers()["retry-after"], "7");
    assert!(answer.bytes().await.unwrap().is_empty());
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
}

fn executor() -> CapabilityExecutor {
    let mut executor = CapabilityExecutor::new();
    executor.client = crate::test_fixture_host::fixture_client(crate::test_wait::HANG_BOUND).into();
    executor
}

/// A REST capability on `port`, with `extra` lines in its provider config.
fn capability(port: u16, extra: &str) -> CapabilityDefinition {
    let base = crate::test_fixture_host::fixture_url(port);
    let head = "name: large_answer_probe\ndescription: Answers with a lot\nproviders:\n  primary:\n    service: rest\n    config:\n";
    let config = format!("      base_url: {base}\n      path: /\n      method: GET\n{extra}");
    crate::capability::parse_capability(&format!("{head}{config}")).unwrap()
}

/// All three kinds of call are limited. The answer is valid JSON, only too
/// much of it.
#[tokio::test]
async fn rest_graphql_and_json_rpc_answers_are_all_limited() {
    let (port, seen) = serve("200 OK", r#"{"data":""#, LIMIT, r#""}"#);
    let endpoint = crate::test_fixture_host::fixture_url(port);
    let (executor, probe) = (executor(), capability(port, ""));
    let provider = probe.primary_provider().unwrap();
    let graphql = ProtocolConfig::Graphql(GraphqlConfig {
        endpoint: endpoint.clone(),
        query: Some("query { probe }".to_owned()),
        ..Default::default()
    });
    let json_rpc = ProtocolConfig::Jsonrpc(JsonRpcConfig {
        endpoint,
        method: "probe".to_owned(),
        ..Default::default()
    });
    let rest = executor.execute(&probe, json!({})).await;
    assert_eq!(refused_at(&rest), Some(LIMIT), "REST");
    let context = CapabilityExecutionContext::default();
    for config in [graphql, json_rpc] {
        let outcome = executor
            .dispatch_protocol(&probe, provider, &config, &json!({}), &context)
            .await;
        assert_eq!(refused_at(&outcome), Some(LIMIT), "{config:?}");
    }
    assert_eq!(seen.requests.load(Ordering::SeqCst), 3);
}

/// A file its `max_bytes` allows is still saved, though its base64 text is over
/// the ordinary limit (a 25 MiB mail attachment is 33 MiB of text).
#[tokio::test]
async fn a_saved_file_of_exactly_its_largest_size_arrives() {
    // Exactly `max_bytes`, 25 MiB: one byte past whole groups of three, so two
    // letters and two `=` end the text.
    let size = 25 * 1024 * 1024;
    let letters = size / 3 * 4 + 2;
    let (port, _) = serve("200 OK", r#"{"data":""#, letters, r#"=="}"#);
    let dir = tempfile::tempdir().unwrap();
    let mut executor = executor();
    executor.process_policy.files.downloads = Some(dir.path().to_path_buf());
    let save = "      save_file:\n        data: data\n        encoding: base64url\n        filename: probe.bin\n        max_bytes: 26214400\n";
    let saved = executor
        .execute(&capability(port, save), json!({}))
        .await
        .unwrap();
    assert_eq!(saved["size"], json!(size), "{saved}");
}

#[test]
fn a_file_adds_its_own_size_to_the_limit_and_no_more_than_the_hard_maximum() {
    let limit = |max_bytes| {
        save_file::answer_limit(Some(&SaveFileSpec {
            data: "data".to_owned(),
            encoding: save_file::SaveEncoding::Base64,
            filename: "f".to_owned(),
            max_bytes,
        }))
    };
    assert_eq!(save_file::answer_limit(None), LIMIT);
    assert_eq!(
        limit(4),
        LIMIT + 8,
        "base64 comes in groups of four letters"
    );
    assert_eq!(limit(u64::MAX), limit(save_file::HARD_MAX_BYTES));
}
