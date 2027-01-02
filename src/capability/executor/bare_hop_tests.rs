// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A GET or HEAD that is sent to another origin is asked there again with
//! nothing of the tool's attached; everything else stays refused.
//!
//! Local servers only. Every row first asserts that the first server was asked
//! and saw the credential the row is about.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::capability::maps_harness::{Names, executor};
use crate::capability::{CapabilityDefinition, CapabilityExecutor, parse_capability};
use crate::gateway::delivery_facts;

mod followed;
mod hidden;
mod limits;
mod refused;
mod sends;
mod sign_in;

const KEY: &str = "fixture-key";
/// The header lines of a tool that sends only its key.
const KEYED: &str = "x-api-key: fixture-key";

/// One request as it arrived.
#[derive(Clone, Debug)]
struct Got {
    /// The request line as sent: method, target, version.
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn method(&self) -> &str {
        self.line.split(' ').next().unwrap_or_default()
    }

    fn target(&self) -> &str {
        self.line.split(' ').nth(1).unwrap_or_default()
    }

    /// No header that could carry something of the tool or its last address.
    fn is_bare(&self) -> bool {
        ["x-api-key", "cookie", "authorization", "referer", "x-own"]
            .iter()
            .all(|name| self.header(name).is_none())
            && self.body.is_empty()
    }
}

/// What a server does with one request.
#[derive(Clone)]
enum Say {
    /// A status and its `Location`, in which `{port}` is the server's own.
    Moved(u16, String),
    Status(u16),
    Json(&'static str),
    /// A 201 for something new at this `Location`.
    Made(String),
    /// A 200 that promises more than it sends.
    BreaksOff,
    Silent,
    /// A status, perhaps with a `Location`, and a body that never ends.
    Endless(u16, Option<String>),
    After(Duration, Box<Say>),
}

fn moved(to: impl Into<String>) -> Say {
    Say::Moved(302, to.into())
}

type Log = Arc<Mutex<Vec<Got>>>;

/// A server that keeps every request it gets.
struct Site {
    port: u16,
    got: Log,
}

impl Site {
    /// `answer` gets the request and its number, from 1.
    async fn start(answer: impl Fn(&Got, usize) -> Say + Send + Sync + 'static) -> Self {
        // port-check: the listener serves on in the spawned task.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let got = Log::default();
        let (log, answer) = (Arc::clone(&got), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
                tokio::spawn(async move {
                    let _ = serve(stream, port, &log, &*answer).await;
                });
            }
        });
        Self { port, got }
    }

    /// The same over TLS, as `names`; for statuses, redirects and JSON only.
    async fn start_tls(
        names: &[&str],
        answer: impl Fn(&Got, usize) -> Say + Send + Sync + 'static,
    ) -> (Self, String) {
        let got = Log::default();
        let (log, answer) = (Arc::clone(&got), Arc::new(answer));
        let app =
            axum::Router::new().fallback(move |request: axum::http::Request<axum::body::Body>| {
                let (parts, _) = request.into_parts();
                let headers = (parts.headers.iter())
                    .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or("?").to_owned()))
                    .collect();
                let one = Got {
                    line: format!("{} {} HTTP", parts.method, parts.uri),
                    headers,
                    body: Vec::new(),
                };
                let number = {
                    let mut log = log.lock();
                    log.push(one.clone());
                    log.len()
                };
                let (status, location, body) = match answer(&one, number) {
                    Say::Moved(status, to) => (status, Some(to), ""),
                    Say::Status(status) => (status, None, "{}"),
                    Say::Json(body) => (200, None, body),
                    _ => unreachable!("plain servers only"),
                };
                let mut response = axum::http::Response::builder()
                    .status(status)
                    .header("content-type", "application/json");
                if let Some(to) = location {
                    response = response.header("location", to);
                }
                let response = response.body(axum::body::Body::from(body)).expect("answer");
                async move { response }
            });
        let (port, ca) = crate::test_tls::https_server_for(app, names).await;
        (Self { port, got }, ca)
    }

    /// Answers every request with `{}`.
    async fn landing() -> Self {
        Self::start(|_, _| Say::Json("{}")).await
    }

    /// Redirects every request to `to`.
    async fn to(to: impl Into<String>) -> Self {
        let to = to.into();
        Self::start(move |_, _| moved(to.clone())).await
    }

    /// `path` on this server under `host`.
    fn url(&self, host: &str, path: &str) -> String {
        format!("http://{host}:{}{path}", self.port)
    }

    fn origin(&self, host: &str) -> String {
        self.url(host, "")
    }

    fn got(&self) -> Vec<Got> {
        self.got.lock().clone()
    }

    fn count(&self) -> usize {
        self.got.lock().len()
    }

    /// The premise of a row: one request came, and it carried the key.
    #[track_caller]
    fn asked_once_with_the_key(&self, row: &str) {
        let got = self.got();
        assert_eq!(got.len(), 1, "premise, {row}: {got:?}");
        assert_eq!(got[0].header("x-api-key"), Some(KEY), "premise, {row}");
    }
}

/// Reads one request, keeps it and answers it; the connection then closes.
async fn serve(
    mut stream: tokio::net::TcpStream,
    port: u16,
    log: &Log,
    answer: &(impl Fn(&Got, usize) -> Say + Sync),
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let end = loop {
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if stream.read_buf(&mut raw).await? == 0 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut got = Got {
        line: lines.next().unwrap_or_default().to_owned(),
        headers: lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_owned(), value.trim().to_owned()))
            .collect(),
        body: raw.split_off(end + 4),
    };
    let length = got.header("content-length").and_then(|v| v.parse().ok());
    while got.body.len() < length.unwrap_or(0) {
        if stream.read_buf(&mut got.body).await? == 0 {
            break;
        }
    }
    let number = {
        let mut log = log.lock();
        log.push(got.clone());
        log.len()
    };
    let mut say = answer(&got, number);
    while let Say::After(wait, then) = say {
        // The server's own slowness.
        // timing: fixture
        tokio::time::sleep(wait).await;
        say = *then;
    }
    let place = |to: &str| format!("Location: {}\r\n", to.replace("{port}", &port.to_string()));
    let (status, extra, body) = match say {
        Say::Moved(status, to) => (status, place(&to), ""),
        Say::Status(status) => (status, String::new(), "{}"),
        Say::Json(body) => (200, String::new(), body),
        Say::Made(to) => (201, place(&to), "{\"made\":true}"),
        Say::BreaksOff => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                        Content-Length: 100\r\nConnection: close\r\n\r\n{\"half\":";
            return stream.write_all(head.as_bytes()).await;
        }
        Say::Silent => std::future::pending().await,
        Say::Endless(status, to) => {
            let place = to.as_deref().map(place).unwrap_or_default();
            let head = format!(
                "HTTP/1.1 {status} X\r\n{place}Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            std::future::pending().await
        }
        Say::After(..) => unreachable!("unwrapped above"),
    };
    let length = body.len();
    let body = if got.method() == "HEAD" { "" } else { body };
    let answer = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\
         {extra}Connection: close\r\n\r\n{body}"
    );
    stream.write_all(answer.as_bytes()).await
}

/// A REST tool. `headers` and `config` are lines of the tool file, `limit` its
/// time limit in seconds. It says nothing about `read_only`.
#[derive(Clone)]
struct Tool {
    method: &'static str,
    endpoint: String,
    headers: String,
    config: String,
    rest: String,
    limit: u64,
}

impl Tool {
    fn get(endpoint: impl Into<String>) -> Self {
        Self {
            method: "GET",
            endpoint: endpoint.into(),
            headers: KEYED.to_owned(),
            config: String::new(),
            rest: String::new(),
            limit: 30,
        }
    }

    fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    /// The header lines, in the place of the key's.
    fn headers(mut self, lines: &[&str]) -> Self {
        self.headers = lines.join("\n        ");
        self
    }

    /// Further lines of the provider's `config`.
    fn config(mut self, lines: &[&str]) -> Self {
        self.config = lines.join("\n      ");
        self
    }

    /// Further blocks of the tool file, such as `auth`.
    fn rest(mut self, blocks: &str) -> Self {
        blocks.clone_into(&mut self.rest);
        self
    }

    fn limit(mut self, seconds: u64) -> Self {
        self.limit = seconds;
        self
    }

    fn parsed(&self) -> CapabilityDefinition {
        let Self {
            method,
            endpoint,
            headers,
            config,
            rest,
            limit,
        } = self;
        let yaml = format!(
            "fulcrum: \"1.0\"\nname: moved\ndescription: d\nschema:\n  input:\n    \
             type: object\nproviders:\n  primary:\n    service: rest\n    timeout: {limit}\n    \
             config:\n      endpoint: \"{endpoint}\"\n      method: {method}\n      \
             headers:\n        {headers}\n      {config}\n{rest}\n"
        );
        parse_capability(&yaml).unwrap_or_else(|e| panic!("{e}: {yaml}"))
    }

    async fn call(&self, executor: &CapabilityExecutor) -> crate::Result<Value> {
        let tool = self.parsed();
        bounded(Box::pin(executor.execute(&tool, json!({})))).await
    }
}

/// `work`, which a test never waits for without an end.
async fn bounded<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(crate::test_wait::HANG_BOUND, Box::pin(work))
        .await
        .expect("bounded")
}

/// An executor over the test names.
fn plain() -> CapabilityExecutor {
    executor(Names::default())
}

/// An executor over the test names that trusts the servers of `cas`.
fn trusting(cas: &[&str]) -> CapabilityExecutor {
    let ca = cas.join("\n");
    CapabilityExecutor::with_test_route(move || {
        use crate::outgoing_tls::{OutgoingTls, client_builder};
        use crate::security::ssrf::{DestinationPolicy, PinningResolver};
        client_builder(OutgoingTls::system_plus_pem(&ca))
            .expect("TLS")
            .no_proxy()
            .dns_resolver(
                PinningResolver::new(Names::default()).with_policy(DestinationPolicy::Configured),
            )
    })
}

/// `call`'s outcome and the `response_effect` its delivery records.
async fn recorded<T>(call: impl Future<Output = T>) -> (T, Option<Value>) {
    let (outcome, facts) = delivery_facts::scope(async {
        let outcome = call.await;
        (outcome, delivery_facts::snapshot())
    })
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    (outcome, fields.get("response_effect").cloned())
}

/// The recorded effect says that the gateway refused.
fn says_refused(effect: Option<&Value>) -> bool {
    effect == Some(&Value::from("refused"))
}

/// The successes and failures counted so far.
fn counters(executor: &CapabilityExecutor) -> (u64, u64) {
    let health = executor.health_metrics();
    (health.success_count, health.failure_count)
}

/// The refusal of a hop to `origin`.
fn refusal(origin: &str) -> String {
    format!(
        "refusing a redirect to another origin, {origin}: it would receive what this tool \
         sends. If the service has moved, put its final address in the tool file"
    )
}

/// The refusal when the other server turned the bare request away.
fn refusal_with(origin: &str, status: u16) -> String {
    let refusal = refusal(origin);
    format!("{refusal}. Asked without this tool's headers, it answered {status}")
}

/// The refusal that names no address, as the address holds a sent value.
const HIDDEN: &str = "refusing a redirect to another origin: its address holds a value this tool \
                      sends, so it is not shown. If the service has moved, put its final address \
                      in the tool file";

fn answered(origin: &str, status: u16) -> String {
    format!("{origin}, where this service redirects, answered {status}")
}

fn silent(origin: &str) -> String {
    format!(
        "Transport error: Request failed: {origin}, where this service redirects, did not answer: "
    )
}

/// `error` is the gateway's own kind and contains `says`.
#[track_caller]
fn is_protocol(error: &crate::Error, says: &str, row: &str) {
    assert!(
        matches!(error, crate::Error::Protocol(_)),
        "{row}: {error:?}"
    );
    assert!(error.to_string().contains(says), "{row}: {error}");
}

/// Neither form of `error` shows one of `words`.
#[track_caller]
fn shows_none_of(error: &crate::Error, words: &[&str], row: &str) {
    for text in [error.to_string(), format!("{error:?}")] {
        for word in words {
            let found = text.to_lowercase().contains(&word.to_lowercase());
            assert!(!found, "{row}: {word} in {text}");
        }
    }
}

/// Counts the lookups of names that all lead to `10.0.0.1`.
#[derive(Clone, Default)]
struct Inner(Arc<AtomicUsize>);

impl crate::security::ssrf::HostResolver for Inner {
    fn lookup(
        &self,
        _host: &str,
    ) -> std::pin::Pin<Box<dyn Future<Output = crate::Result<Vec<std::net::IpAddr>>> + Send + '_>>
    {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(vec![std::net::IpAddr::from([10, 0, 0, 1])]) })
    }
}
