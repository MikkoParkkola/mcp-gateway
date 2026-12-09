// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The W3C trace pair on the wire: derived per attempt from the caller's own
//! `_meta`, identical in the headers and the body, never configured.

use super::session_expiry_resend::{read_request, respond};
use super::*;
use crate::protocol::JsonRpcRequest;
use crate::protocol::era::PeerEra;
use crate::transport::upstream_tap::{CredentialSource, CredentialedSend, ListenerCredential};
use serde_json::{Value, json};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT: &str = "00f067aa0ba902b7";
const FRESH: &str = "fresh-session-for-trace";

fn inbound_parent() -> String {
    format!("00-{TRACE}-{PARENT}-01")
}

/// One captured POST: its lowercased header block and its body.
struct Seen {
    headers: String,
    body: Value,
}

impl Seen {
    fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}:");
        self.headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix(&prefix)
                    .map(|_| line)
            })
            .map(|line| line[prefix.len()..].trim().to_owned())
    }

    fn meta(&self, key: &str) -> Option<Value> {
        self.body.pointer(&format!("/params/_meta/{key}")).cloned()
    }

    fn method(&self) -> &str {
        self.body["method"].as_str().unwrap_or_default()
    }
}

/// The capture backend's thread, stopped and joined when the test ends.
struct Backend {
    addr: std::net::SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the blocked accept; the loop sees the flag and returns.
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A backend that reports every POST before answering it. With `expire`, a
/// call without the fresh session is answered 404 (expired) first.
fn capturing_server(expire: bool) -> (String, std::sync::mpsc::Receiver<Seen>, Backend) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address");
    let url = format!("http://{addr}/mcp");
    let (report, seen) = std::sync::mpsc::channel();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            if stopped.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let (first, headers, body) = read_request(&stream);
            if !first.starts_with("POST") {
                respond(&stream, "405 Method Not Allowed", "", "");
                continue;
            }
            let method = body["method"].as_str().unwrap_or_default().to_owned();
            let id = body["id"].clone();
            let fresh = headers.contains(FRESH);
            let _ = report.send(Seen { headers, body });
            if method == "initialize" {
                let result = json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                    "serverInfo": {"name": "mock", "version": "0"}}});
                let session = format!("mcp-session-id: {FRESH}\r\n");
                respond(&stream, "200 OK", &session, &result.to_string());
            } else if id.is_null() {
                respond(&stream, "202 Accepted", "", "");
            } else if expire && !fresh {
                respond(&stream, "404 Not Found", "", "");
            } else {
                let result = json!({"jsonrpc": "2.0", "id": id, "result": {"content": []}});
                respond(&stream, "200 OK", "", &result.to_string());
            }
        }
    });
    let backend = Backend {
        addr,
        stop,
        thread: Some(thread),
    };
    (url, seen, backend)
}

fn transport_at(url: &str, configured: &[(&str, &str)]) -> Arc<HttpTransport> {
    let headers = configured
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let transport = make_transport_with_headers(url, headers);
    *transport.message_url.write() = Some(url.to_owned());
    transport
}

fn call_params(meta: Value) -> Value {
    let mut params = json!({ "name": "t", "arguments": {} });
    params["_meta"] = meta;
    params
}

fn traced_meta() -> Value {
    json!({
        "traceparent": inbound_parent(),
        "tracestate": "congo=t61rcWkgMzE",
        "baggage": "userId=alice",
        "progressToken": "tok-1",
    })
}

/// Send one `tools/call` in `era`, as the transport's request path shapes it.
async fn send_call(
    transport: &HttpTransport,
    params: Value,
    extra: &[(String, String)],
    era: Option<PeerEra>,
) -> crate::Result<JsonRpcResponse> {
    let params = if era == Some(PeerEra::Modern) {
        super::super::modern_meta::with_modern_meta("tools/call", Some(params))?
    } else {
        Some(params)
    };
    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: RequestId::Number(1),
        method: "tools/call".to_owned(),
        params,
    };
    transport
        .send_request_with_headers(&request, extra, None, era)
        .await
}

fn calls(seen: &std::sync::mpsc::Receiver<Seen>) -> Vec<Seen> {
    seen.try_iter()
        .filter(|s| s.method() == "tools/call")
        .collect()
}

/// The onward parent: same trace id, a fresh nonzero span id, sampled kept.
fn assert_onward(seen: &Seen) -> String {
    let header = seen.header("traceparent").expect("a traceparent header");
    let parts: Vec<&str> = header.split('-').collect();
    assert_eq!(parts.len(), 4, "{header}");
    assert_eq!(
        (parts[0], parts[1], parts[3]),
        ("00", TRACE, "01"),
        "{header}"
    );
    assert_ne!(parts[2], PARENT, "the parent span id was relayed: {header}");
    assert_ne!(parts[2], "0000000000000000", "{header}");
    assert_eq!(
        seen.meta("traceparent"),
        Some(json!(header)),
        "header and _meta disagree"
    );
    parts[2].to_owned()
}

/// T1 and T3, per era: the onward pair in both carriers, baggage gone from
/// both, and the `_meta` this route already forwards kept.
#[tokio::test]
async fn a_valid_parent_reaches_the_backend_with_a_new_span_in_both_carriers() {
    for era in [None, Some(PeerEra::Modern)] {
        let (url, seen, _backend) = capturing_server(false);
        let transport = transport_at(&url, &[]);
        send_call(&transport, call_params(traced_meta()), &[], era)
            .await
            .expect("answered");
        let calls = calls(&seen);
        let call = calls.first().expect("the call reached the backend");
        assert_onward(call);
        assert_eq!(
            call.header("tracestate").as_deref(),
            Some("congo=t61rcWkgMzE")
        );
        assert_eq!(call.meta("tracestate"), Some(json!("congo=t61rcWkgMzE")));
        assert_eq!(call.header("baggage"), None, "{era:?}");
        assert_eq!(call.meta("baggage"), None, "{era:?}");
        assert_eq!(call.meta("progressToken"), Some(json!("tok-1")), "{era:?}");
        if era == Some(PeerEra::Modern) {
            let meta = &call.body["params"]["_meta"];
            for key in [
                crate::protocol::meta::KEY_PROTOCOL_VERSION,
                crate::protocol::meta::KEY_CLIENT_CAPABILITIES,
            ] {
                assert!(meta.get(key).is_some(), "sibling {key} lost: {meta}");
            }
        }
    }
}

/// T2: nothing arrived, nothing is sent; nothing is minted.
#[tokio::test]
async fn no_inbound_context_sends_no_trace() {
    for era in [None, Some(PeerEra::Modern)] {
        let (url, seen, _backend) = capturing_server(false);
        let transport = transport_at(&url, &[]);
        let params = json!({ "name": "t", "arguments": {} });
        send_call(&transport, params, &[], era)
            .await
            .expect("answered");
        let call = calls(&seen).pop().expect("sent");
        for key in ["traceparent", "tracestate", "baggage"] {
            assert_eq!(call.header(key), None, "{key} {era:?}");
            assert_eq!(call.meta(key), None, "{key} {era:?}");
        }
    }
}

/// T3: a malformed parent, its state and baggage are all stripped; the
/// sibling `_meta` survives.
#[tokio::test]
async fn a_malformed_parent_is_stripped_with_its_state_and_baggage() {
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &[]);
    let meta = json!({
        "traceparent": format!("00-{TRACE}-{PARENT}"),
        "tracestate": "congo=t61rcWkgMzE",
        "baggage": "userId=alice",
        "progressToken": 9,
    });
    send_call(&transport, call_params(meta), &[], None)
        .await
        .expect("answered");
    let call = calls(&seen).pop().expect("sent");
    for key in ["traceparent", "tracestate", "baggage"] {
        assert_eq!(call.header(key), None, "{key}");
        assert_eq!(call.meta(key), None, "{key}");
    }
    assert_eq!(call.meta("progressToken"), Some(json!(9)));
}

/// T9 on the wire: a duplicate-key tracestate is dropped, the parent kept.
#[tokio::test]
async fn an_invalid_tracestate_is_dropped_from_both_carriers() {
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &[]);
    let meta = json!({ "traceparent": inbound_parent(), "tracestate": "a=1,a=2" });
    send_call(&transport, call_params(meta), &[], None)
        .await
        .expect("answered");
    let call = calls(&seen).pop().expect("sent");
    assert_onward(&call);
    assert_eq!(call.header("tracestate"), None);
    assert_eq!(call.meta("tracestate"), None);
}

/// T4: the session-expiry resend is a new attempt: a new span id from the
/// caller's ORIGINAL parent, header and `_meta` identical within each.
#[tokio::test]
async fn each_resend_attempt_gets_its_own_span_from_the_original_parent() {
    let (url, seen, _backend) = capturing_server(true);
    let transport = transport_at(&url, &[]);
    set_default_session(&transport, "stale-session");
    // Permitted: a call the backend annotated as safe to re-issue.
    transport
        .request_with_headers(
            "tools/call",
            Some(call_params(traced_meta())),
            &[],
            None,
            crate::transport::ResendPermission::Permitted,
        )
        .await
        .expect("the resend answered");
    let calls = calls(&seen);
    assert_eq!(calls.len(), 2, "premise: one expired send, one resend");
    let first = assert_onward(&calls[0]);
    let second = assert_onward(&calls[1]);
    assert_ne!(first, second, "an attempt reused another's span id");
}

/// T5a/b: a configured trace header never survives: not on an untraced
/// call, and never over the derived pair.
#[tokio::test]
async fn a_configured_trace_header_is_never_sent() {
    let forged = format!("00-{}-{PARENT}-01", "a".repeat(32));
    let configured = [
        ("traceparent", forged.as_str()),
        ("tracestate", "forged=1"),
        ("baggage", "forged=1"),
    ];
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &configured);
    let untraced = json!({ "name": "t", "arguments": {} });
    send_call(&transport, untraced, &[], None)
        .await
        .expect("answered");
    send_call(&transport, call_params(traced_meta()), &[], None)
        .await
        .expect("answered");
    let calls = calls(&seen);
    for key in ["traceparent", "tracestate", "baggage"] {
        assert_eq!(calls[0].header(key), None, "untraced call sent {key}");
    }
    assert_onward(&calls[1]);
    assert_eq!(
        calls[1].header("tracestate").as_deref(),
        Some("congo=t61rcWkgMzE")
    );
    assert_eq!(calls[1].header("baggage"), None);
}

/// T5c: a per-call extra header is overridden the same way.
#[tokio::test]
async fn a_per_call_trace_header_never_overrides_the_derived_one() {
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &[]);
    let extra = vec![
        (
            "traceparent".to_owned(),
            format!("00-{}-{PARENT}-01", "b".repeat(32)),
        ),
        ("baggage".to_owned(), "forged=1".to_owned()),
    ];
    let untraced = json!({ "name": "t", "arguments": {} });
    send_call(&transport, untraced, &extra, None)
        .await
        .expect("answered");
    send_call(&transport, call_params(traced_meta()), &extra, None)
        .await
        .expect("answered");
    let calls = calls(&seen);
    assert_eq!(calls[0].header("traceparent"), None);
    assert_eq!(calls[0].header("baggage"), None);
    assert_onward(&calls[1]);
    assert_eq!(calls[1].header("baggage"), None);
}

/// Lends a credential that carries a trace pair and baggage of its own.
struct TracingLender;

impl CredentialSource for TracingLender {
    fn with_credential<'a>(
        &'a self,
        send: CredentialedSend<'a>,
    ) -> futures::future::BoxFuture<'a, crate::Result<reqwest::Response>> {
        let lent = vec![
            (
                "traceparent".to_owned(),
                format!("00-{}-{PARENT}-01", "c".repeat(32)),
            ),
            ("tracestate".to_owned(), "lender=1".to_owned()),
            ("baggage".to_owned(), "lender=1".to_owned()),
        ];
        Box::pin(async move { send(lent.into()).await })
    }

    fn identity_key(&self) -> Option<&str> {
        Some("idp:trace")
    }
}

/// T5d: the listener's POST as the backend receives it, after the lender's
/// headers are merged, carries no trace header; nor does a gateway listener's
/// header build with a configured one. Its body is gateway-built with no
/// caller `_meta` to leak, so only the headers are asserted.
#[tokio::test]
async fn a_listener_post_with_a_lent_or_configured_traceparent_sends_none() {
    let configured = [(
        "traceparent",
        "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-00f067aa0ba902b7-01",
    )];
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &configured);
    transport.set_detected(Some(true));
    let source: Arc<dyn CredentialSource> = Arc::new(TracingLender);
    let credential = ListenerCredential {
        identity_key: Some("idp:trace".to_owned()),
        source: Some(source),
    };
    transport
        .per_user_session("trace-lent-listener", credential)
        .await
        .expect("an own session");
    let posts: Vec<Seen> = seen.try_iter().collect();
    assert!(!posts.is_empty(), "premise: the probe was sent");
    for post in &posts {
        for key in ["traceparent", "tracestate", "baggage"] {
            assert_eq!(post.header(key), None, "{} sent {key}", post.method());
        }
    }
    for mode in [
        HeaderMode::Request { method: "listen" },
        HeaderMode::Notify,
        HeaderMode::Sse,
    ] {
        let map = transport
            .build_mcp_headers(mode, None, &[])
            .await
            .expect("headers");
        assert!(!map.contains_key("traceparent"), "gateway");
    }
}

/// The legacy cancel POST for a dropped attempt carries no trace header and
/// none of the caller's trace `_meta`: it is not part of the cancelled span.
#[tokio::test]
async fn a_cancel_post_carries_no_trace_context() {
    let (url, seen, _backend) = capturing_server(false);
    let transport = transport_at(&url, &[]);
    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: RequestId::Number(7),
        method: "tools/call".to_owned(),
        params: Some(call_params(traced_meta())),
    };
    let (attempt, onward) = super::super::trace_forward::attempt(&request);
    let mut headers = reqwest::header::HeaderMap::new();
    super::super::trace_forward::install(&mut headers, onward.as_ref());
    assert!(headers.contains_key("traceparent"), "premise: installed");
    // `install` never sets baggage, so put it on the map by hand: the cancel's
    // own clear must remove it too.
    headers.insert(
        "baggage",
        reqwest::header::HeaderValue::from_static("userId=alice"),
    );
    let sent = attempt.as_ref().unwrap_or(&request);
    drop(super::super::cancel_guard::CancelOnDrop::arm(
        &transport.client,
        &url,
        &headers,
        sent,
        None,
    ));
    let wait = std::time::Duration::from_secs(5);
    let cancel = tokio::task::spawn_blocking(move || seen.recv_timeout(wait))
        .await
        .expect("joined")
        .expect("the cancel POST reached the backend");
    assert_eq!(cancel.method(), "notifications/cancelled");
    for key in ["traceparent", "tracestate", "baggage"] {
        assert_eq!(cancel.header(key), None, "cancel sent {key}");
        assert_eq!(cancel.meta(key), None, "cancel sent _meta {key}");
    }
}

/// T6: a notification carrying caller params gets the same treatment.
#[tokio::test]
async fn a_notification_carries_the_onward_pair_and_no_baggage() {
    for era in [None, Some(PeerEra::Modern)] {
        let (url, seen, _backend) = capturing_server(false);
        let transport = transport_at(&url, &[]);
        let params = json!({ "_meta": traced_meta() });
        transport
            .send_notification("notifications/progress", Some(params), &[], None, era)
            .await
            .expect("accepted");
        let sent: Vec<Seen> = seen.try_iter().collect();
        let note = sent.last().expect("the notification reached the backend");
        assert_onward(note);
        let state = "congo=t61rcWkgMzE";
        assert_eq!(note.header("tracestate").as_deref(), Some(state));
        assert_eq!(note.meta("tracestate"), Some(json!(state)), "{era:?}");
        assert_eq!(note.header("baggage"), None, "{era:?}");
        assert_eq!(note.meta("baggage"), None, "{era:?}");
    }
}

/// The header `install` writes is the trimmed `tracestate` that `_meta` carries.
#[test]
fn install_writes_the_trimmed_tracestate_header() {
    for (state, sent) in [("a=1, ", "a=1,"), ("\t,a=1, \t", ",a=1,")] {
        let (_, onward) = crate::protocol::trace::onward_for_attempt(Some(&json!({
            "_meta": { "traceparent": inbound_parent(), "tracestate": state }
        })));
        let mut headers = reqwest::header::HeaderMap::new();
        super::super::trace_forward::install(&mut headers, onward.as_ref());
        assert_eq!(
            headers.get("tracestate").and_then(|v| v.to_str().ok()),
            Some(sent),
            "{state:?}"
        );
        assert_eq!(onward.and_then(|o| o.tracestate).as_deref(), Some(sent));
    }
}

/// T11: every POST in the transport tree is classified by the fn that builds
/// it. The two that carry caller params derive the pair; the rest send only
/// gateway-built bodies with trace headers cleared, and the cancel POST's wire
/// test above asserts no caller trace `_meta` reaches the backend.
#[test]
fn every_http_post_is_classified() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport");
    let mut expected = [
        // Derive the pair from the caller's own `_meta`, per attempt.
        ("http/requests.rs", "post_and_read"), // via send_request_with_headers
        ("http/requests.rs", "send_notification"),
        // Gateway-built bodies, trace headers cleared.
        ("http/cancel_guard.rs", "drop"),
        ("http/listen.rs", "open_listen_as"),
        ("http/sse_listen.rs", "notify"),
        ("http/sse_listen.rs", "request_unscrubbed"),
        ("http/streamable_listen.rs", "call"),
        ("http/streamable_listen.rs", "notify"),
    ];
    expected.sort_unstable();
    let mut found = Vec::new();
    let mut dirs = vec![root.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("a transport dir") {
            let path = entry.expect("an entry").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" {
                    dirs.push(path);
                }
                continue;
            }
            let rust = path.extension().is_some_and(|ext| ext == "rs");
            if !rust || name.ends_with("tests.rs") {
                continue;
            }
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let source = std::fs::read_to_string(&path).expect("readable");
            let mut enclosing = String::new();
            for line in source.lines() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                if let Some(at) = format!(" {code}").find(" fn ") {
                    let after_marker = &code[at + 3..];
                    let end = after_marker.find(['(', '<']).unwrap_or(after_marker.len());
                    enclosing = after_marker[..end].trim().to_owned();
                }
                // Every construction counts, two on one line included: the
                // (file, fn) multiset is compared against the table.
                let posts: usize = [".post(", "Method::POST", "::post("]
                    .iter()
                    .map(|needle| code.matches(needle).count())
                    .sum();
                for _ in 0..posts {
                    found.push((rel.replace('\\', "/"), enclosing.clone()));
                }
            }
        }
    }
    found.sort_unstable();
    let expected: Vec<(String, String)> = expected
        .iter()
        .map(|(f, n)| ((*f).to_owned(), (*n).to_owned()))
        .collect();
    assert_eq!(
        found, expected,
        "classify the new POST by its fn, then update this list"
    );
}
