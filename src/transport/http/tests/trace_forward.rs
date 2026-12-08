// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The W3C trace pair on the wire: derived per attempt from the caller's own
//! `_meta`, identical in the headers and the body, never configured.

use super::session_expiry_resend::{read_request, respond};
use super::*;
use crate::protocol::JsonRpcRequest;
use crate::protocol::era::PeerEra;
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

/// A backend that reports every POST before answering it. With `expire`, a
/// call without the fresh session is answered 404 (expired) first.
fn capturing_server(expire: bool) -> (String, std::sync::mpsc::Receiver<Seen>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    let (report, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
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
    (url, seen)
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
        let (url, seen) = capturing_server(false);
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
        let (url, seen) = capturing_server(false);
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
    let (url, seen) = capturing_server(false);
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
    let (url, seen) = capturing_server(false);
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
    let (url, seen) = capturing_server(true);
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
    let (url, seen) = capturing_server(false);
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
    let (url, seen) = capturing_server(false);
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

/// T5d: the header builder every listener post starts from carries no
/// configured trace header (the listener's own merges clear it again).
#[tokio::test]
async fn a_listener_post_with_a_configured_traceparent_sends_none() {
    let transport = transport_at(
        "http://localhost/mcp",
        &[(
            "traceparent",
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-00f067aa0ba902b7-01",
        )],
    );
    for mode in [
        HeaderMode::Request { method: "listen" },
        HeaderMode::Notify,
        HeaderMode::Sse,
    ] {
        let map = transport
            .build_lent_headers(mode, None)
            .await
            .expect("headers");
        assert!(!map.contains_key("traceparent"), "lent");
        let map = transport
            .build_mcp_headers(mode, None, &[])
            .await
            .expect("headers");
        assert!(!map.contains_key("traceparent"), "gateway");
    }
}

/// T6: a notification carrying caller params gets the same treatment.
#[tokio::test]
async fn a_notification_carries_the_onward_pair_and_no_baggage() {
    for era in [None, Some(PeerEra::Modern)] {
        let (url, seen) = capturing_server(false);
        let transport = transport_at(&url, &[]);
        let params = json!({ "_meta": traced_meta() });
        transport
            .send_notification("notifications/progress", Some(params), &[], None, era)
            .await
            .expect("accepted");
        let sent: Vec<Seen> = seen.try_iter().collect();
        let note = sent.last().expect("the notification reached the backend");
        assert_onward(note);
        assert_eq!(note.header("baggage"), None, "{era:?}");
        assert_eq!(note.meta("baggage"), None, "{era:?}");
    }
}

/// T11: every POST in this transport is classified. The two that carry
/// caller params derive the pair; the rest send only gateway-built bodies.
/// Counted by request construction, not by body encoding.
#[test]
fn every_http_post_is_classified() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport/http");
    let expected = [
        ("requests.rs", 2), // S1 send_request_with_headers, S2 send_notification
        ("cancel_guard.rs", 1),
        ("sse_listen.rs", 2),
        ("streamable_listen.rs", 2),
        ("listen.rs", 1),
    ];
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("the transport dir") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let rust = path.extension().is_some_and(|ext| ext == "rs");
        if !rust || name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("readable");
        let posts = [".post(", "Method::POST", "::post("]
            .iter()
            .map(|needle| source.matches(needle).count())
            .sum::<usize>();
        if posts > 0 {
            found.push((name, posts));
        }
    }
    found.sort();
    let mut expected: Vec<(String, usize)> = expected
        .iter()
        .map(|(n, c)| ((*n).to_owned(), *c))
        .collect();
    expected.sort();
    assert_eq!(
        found, expected,
        "classify the new POST, then update this list"
    );
}
