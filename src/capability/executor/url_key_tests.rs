// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability may send its key in the URL's query. No failed call puts that
//! key into the error the caller reads or into the log, raw or encoded.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::CapabilityExecutor;
use crate::capability::parse_capability;
use crate::secrets::SecretResolver;

/// Encoding changes some of its characters; [`MARKS`] survive in both forms.
const KEY: &str = "k3y/with+odd&chars";
const ENCODED: &str = "k3y%2Fwith%2Bodd%26chars";
const MARKS: [&str; 3] = ["k3y", "odd", "chars"];

/// Where the key comes from, as the provider and auth part of a capability.
#[derive(Clone, Copy, Debug)]
enum Source {
    AuthParam,
    Params,
    RestEndpoint,
    GraphqlEndpoint,
    JsonrpcEndpoint,
}

const ALL: [Source; 5] = [
    Source::AuthParam,
    Source::Params,
    Source::RestEndpoint,
    Source::GraphqlEndpoint,
    Source::JsonrpcEndpoint,
];

fn capability_yaml(source: Source, format: &str, port: u16, key_file: &str) -> String {
    let (service, query, extra) = match source {
        Source::AuthParam => ("rest", "", ""),
        Source::Params => ("rest", "", "      params: { key: '{keychain.fixture}' }\n"),
        Source::RestEndpoint => ("rest", ENCODED, ""),
        Source::GraphqlEndpoint => ("graphql", ENCODED, "      body: '{ viewer }'\n"),
        Source::JsonrpcEndpoint => ("jsonrpc", ENCODED, ""),
    };
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?key={query}")
    };
    let auth = match source {
        Source::AuthParam => format!(
            "auth: {{ required: true, type: api_key, param: key, key: 'file:{key_file}:key' }}\n"
        ),
        _ => String::new(),
    };
    format!(
        "name: keyed\ndescription: Sends its key in the URL\n{auth}providers:\n  primary:\n    \
         service: {service}\n    config:\n      endpoint: 'http://api.example.com:{port}/data{query}'\n      \
         method: GET\n      response_format: '{format}'\n{extra}"
    )
}

/// Whether `request` holds its head and the body its head announces.
fn is_whole(request: &str) -> bool {
    let Some((head, body)) = request.split_once("\r\n\r\n") else {
        return false;
    };
    let announced = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, length)| length.trim().parse().expect("a length"));
    body.len() >= announced
}

/// Serve one raw `answer` to every connection, closing it afterwards, and note
/// whether each request carried the key.
async fn serve(answer: &'static [u8]) -> (SocketAddr, Arc<Mutex<Vec<bool>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let address = listener.local_addr().expect("an address");
    let keyed = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&keyed);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            // Read all of the request: closing on unread bytes resets the
            // connection, which would fail the call before its answer.
            let mut request = String::new();
            while !is_whole(&request) {
                let mut part = [0; 4096];
                match stream.read(&mut part).await {
                    Ok(read) if read > 0 => {
                        request.push_str(&String::from_utf8_lossy(&part[..read]));
                    }
                    _ => break,
                }
            }
            seen.lock().expect("seen").push(request.contains(ENCODED));
            let _ = stream.write_all(answer).await;
            let _ = stream.shutdown().await;
        }
    });
    (address, keyed)
}

struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run one call that must fail; its error text and everything logged meanwhile.
async fn failed_call(source: Source, format: &str, address: SocketAddr) -> (String, String) {
    let mut file = tempfile::NamedTempFile::new().expect("a key file");
    write!(file, "{}", json!({ "key": KEY })).expect("writes");
    let path = file.path().to_string_lossy().into_owned();
    let mut executor = CapabilityExecutor::new();
    executor.secret_resolver = Arc::new(SecretResolver::holding("fixture", KEY));
    executor.client = reqwest::Client::builder()
        .no_proxy()
        .resolve("api.example.com", address)
        .build()
        .expect("a client");
    let yaml = capability_yaml(source, format, address.port(), &path);
    let capability = parse_capability(&yaml).expect("parses");

    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || Sink(Arc::clone(&sink)))
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let error = executor
        .execute(&capability, json!({}))
        .await
        .expect_err("the call fails")
        .to_string();
    drop(guard);
    let log = String::from_utf8(log.lock().expect("log").clone()).expect("UTF-8");
    (error, log)
}

fn assert_no_key(text: &str, place: &str) {
    for mark in MARKS {
        assert!(!text.contains(mark), "{place} holds the key: {text}");
    }
}

/// A page where data was expected, as a login wall or a proxy sends it.
#[tokio::test]
async fn a_page_instead_of_data_keeps_the_key_out_of_the_error() {
    for source in ALL {
        let (address, keyed) = serve(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 15\r\n\r\n<html>no</html>",
        )
        .await;
        let (error, log) = failed_call(source, "json", address).await;
        assert_eq!(*keyed.lock().expect("seen"), [true], "premise: {source:?}");
        assert!(error.contains("Failed to parse"), "{source:?}: {error}");
        assert_no_key(&error, &format!("{source:?}: the error"));
        assert_no_key(&log, &format!("{source:?}: the log"));
    }
}

#[tokio::test]
async fn an_answer_that_breaks_off_keeps_the_key_out_of_the_error() {
    for source in ALL {
        for format in ["json", "text", "binary", "xml"] {
            let (address, keyed) =
                serve(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"cut\":").await;
            let (error, log) = failed_call(source, format, address).await;
            assert_eq!(*keyed.lock().expect("seen"), [true], "premise: {source:?}");
            assert!(error.contains("Failed to "), "{source:?} {format}: {error}");
            assert_no_key(&error, &format!("{source:?} {format}: the error"));
            assert_no_key(&log, &format!("{source:?} {format}: the log"));
        }
    }
}

#[tokio::test]
async fn a_refusal_keeps_the_key_out_of_the_error_and_the_log() {
    for source in ALL {
        let (address, keyed) =
            serve(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 4\r\n\r\ndown").await;
        let (error, log) = failed_call(source, "json", address).await;
        assert_eq!(*keyed.lock().expect("seen"), [true], "premise: {source:?}");
        assert!(error.contains("500"), "{source:?}: {error}");
        assert_no_key(&error, &format!("{source:?}: the error"));
        assert_no_key(&log, &format!("{source:?}: the log"));
    }
}

/// Dropping the URL from an answer drops nothing else.
#[tokio::test]
async fn an_answer_keeps_its_status_headers_and_body() {
    let (address, _) =
        serve(b"HTTP/1.1 201 Created\r\nx-kept: yes\r\ncontent-length: 4\r\n\r\nbody").await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("a client");
    let health = crate::failsafe::HealthTracker::new("test");
    let request = client.get(format!("http://{address}/"));
    let answer = super::send_with_retry(request, "test", true, &health)
        .await
        .expect("an answer");
    assert_eq!(answer.status(), reqwest::StatusCode::CREATED);
    assert_eq!(answer.headers()["x-kept"], "yes");
    assert_eq!(answer.text().await.expect("a body"), "body");
}

/// Nothing listens, so every attempt fails and each retry is logged.
#[tokio::test]
async fn a_failed_send_keeps_the_key_out_of_the_error_and_the_log() {
    for source in ALL {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("an address");
        drop(listener);
        let (error, log) = failed_call(source, "json", address).await;
        assert!(error.contains("failed: "), "{source:?}: {error}");
        assert!(log.contains("retrying"), "premise: a retry was logged");
        assert_no_key(&error, &format!("{source:?}: the error"));
        assert_no_key(&log, &format!("{source:?}: the log"));
    }
}
