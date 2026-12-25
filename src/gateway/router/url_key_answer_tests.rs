// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability may send its key in the URL's query. When its provider's
//! answer cannot be read, the answer on `/mcp`, the audit log and the
//! gateway's log say so without that key, raw or encoded.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Response, Uri};
use futures::StreamExt as _;
use serde_json::json;

use super::{CAPS, call};
use crate::capability::{CapabilityBackend, CapabilityExecutor, parse_capability};
use crate::gateway::meta_mcp::grant_audit_fixture::{entries, logger};
use crate::gateway::router::direct_guards_fixture::{Answer, fixture_logged};
use crate::security::audit::AuditFailurePolicy;
use crate::test_log_capture::capture_at;

/// Encoding changes some of its characters; [`MARKS`] survive in both forms.
const KEY: &str = "k3y/with+odd&chars";
const ENCODED: &str = "k3y%2Fwith%2Bodd%26chars";
const MARKS: [&str; 3] = ["k3y", "odd&", "26chars"];

/// How the capability `keyed` puts its key into the URL.
#[derive(Clone, Copy, Debug)]
enum Source {
    AuthParam,
    RestEndpoint,
    GraphqlEndpoint,
    JsonrpcEndpoint,
}

const ALL: [Source; 4] = [
    Source::AuthParam,
    Source::RestEndpoint,
    Source::GraphqlEndpoint,
    Source::JsonrpcEndpoint,
];

/// What the provider sends with a 200.
#[derive(Clone, Copy, Debug)]
enum Unreadable {
    /// A page where data was expected, as a login wall or a proxy sends it.
    Page,
    /// The start of an answer, then a broken connection.
    Cut,
}

impl Unreadable {
    fn response(self) -> Response<Body> {
        Response::new(match self {
            Self::Page => Body::from("<html>no</html>"),
            // The break waits a turn: at once, it would drop the unsent start
            // too, and the call would fail as a send.
            Self::Cut => Body::from_stream(futures::stream::iter([Ok("{\"cut\":")]).chain(
                futures::stream::once(async {
                    tokio::task::yield_now().await;
                    Err(std::io::Error::other("cut"))
                }),
            )),
        })
    }

    /// The words that show the read failed, not something before it.
    fn reason(self) -> &'static str {
        match self {
            Self::Page => "Failed to parse",
            Self::Cut => "failed to read the response body",
        }
    }
}

fn capability_yaml(source: Source, port: u16, key_file: &str) -> String {
    let base = crate::test_fixture_host::fixture_https_url(port);
    let (auth, service, query, extra) = match source {
        Source::AuthParam => (
            format!(
                "auth: {{ required: true, type: api_key, param: key, key: 'file:{key_file}:key' }}\n"
            ),
            "rest",
            String::new(),
            "",
        ),
        Source::RestEndpoint => (String::new(), "rest", format!("?key={ENCODED}"), ""),
        Source::GraphqlEndpoint => (
            String::new(),
            "graphql",
            format!("?key={ENCODED}"),
            "      body: '{ viewer }'\n",
        ),
        Source::JsonrpcEndpoint => (String::new(), "jsonrpc", format!("?key={ENCODED}"), ""),
    };
    format!(
        "name: keyed\ndescription: Sends its key in the URL\nmetadata:\n  read_only: true\n\
         {auth}providers:\n  primary:\n    service: {service}\n    config:\n      \
         endpoint: '{base}/data{query}'\n      method: GET\n{extra}"
    )
}

/// Where one failed call may show the key.
struct Shown {
    answer: String,
    audit: String,
    /// The gateway's log at DEBUG while the call ran.
    log: String,
}

/// Call `keyed` through `/mcp`; its provider sends `unreadable`.
fn failed_call(source: Source, unreadable: Unreadable) -> Shown {
    let log_dir = crate::test_dir_keep::kept_tempdir();
    let key_file = log_dir.path().join("key.json");
    std::fs::write(&key_file, json!({ "key": KEY }).to_string()).expect("writes");
    // A key file that others can read is refused before any request is sent.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let owner_only = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&key_file, owner_only).expect("owner only");
    }
    let key_path = key_file.to_string_lossy().into_owned();
    let queries: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&queries);
    let provider = axum::Router::new().fallback(move |uri: Uri| {
        let query = uri.query().unwrap_or_default().to_owned();
        seen.lock().expect("queries").push(query);
        async move { unreadable.response() }
    });

    // Built by hand: the log capture is per thread and takes a plain closure.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let fx = runtime.block_on(async {
        let port = crate::test_fixture_host::serve_https(provider).await;
        let client = crate::test_fixture_host::fixture_client(crate::test_wait::HANG_BOUND);
        let caps = Arc::new(CapabilityBackend::new(
            CAPS,
            Arc::new(CapabilityExecutor::new().with_test_http_client(client)),
        ));
        let yaml = capability_yaml(source, port, &key_path);
        caps.register_capability(parse_capability(&yaml).expect("parses"))
            .expect("registers");
        let audit = logger(&log_dir, AuditFailurePolicy::FailClosed);
        fixture_logged(Answer::Ok, Arc::clone(&audit), |mut meta| {
            meta.enable_transparency_log(audit);
            meta.set_capabilities(caps);
            meta
        })
        .await
    });
    let arguments = json!({"server": CAPS, "tool": "keyed", "arguments": {}});
    let (answer, log) = capture_at(tracing::Level::DEBUG, || {
        runtime.block_on(call(&fx, "/mcp", "gateway_invoke", arguments))
    });
    let shown = Shown {
        answer: answer.to_string(),
        audit: serde_json::to_string(&entries(&log_dir)).expect("serialises"),
        log,
    };

    let queries = queries.lock().expect("queries").clone();
    let (answer, audit, log) = (&shown.answer, &shown.audit, &shown.log);
    assert_eq!(
        queries,
        [format!("key={ENCODED}")],
        "premise: the key went; {source:?} {unreadable:?}: {answer}\n{log}"
    );
    assert!(answer.contains(unreadable.reason()), "premise: {answer}");
    assert!(audit.contains("keyed"), "premise: {audit}");
    shown
}

fn assert_no_key(text: &str, place: &str) {
    for mark in MARKS {
        assert!(!text.contains(mark), "{place} holds the key: {text}");
    }
}

/// Every URL key and every unreadable answer: the caller learns that the read
/// failed, and neither its answer nor the audit log holds the key.
#[test]
fn an_unreadable_answer_keeps_the_url_key_out_of_the_callers_answer() {
    for source in ALL {
        for unreadable in [Unreadable::Page, Unreadable::Cut] {
            let shown = failed_call(source, unreadable);
            assert_no_key(&shown.answer, &format!("{source:?} {unreadable:?}: answer"));
            assert_no_key(&shown.audit, &format!("{source:?} {unreadable:?}: audit"));
        }
    }
}

/// The same for the gateway's own log, down to DEBUG.
#[test]
fn a_call_keeps_the_url_key_out_of_the_debug_log() {
    for source in ALL {
        for unreadable in [Unreadable::Page, Unreadable::Cut] {
            let log = failed_call(source, unreadable).log;
            if matches!(source, Source::AuthParam | Source::RestEndpoint) {
                assert!(log.contains("Executing REST request"), "premise: {log}");
            }
            assert_no_key(&log, &format!("{source:?} {unreadable:?}: the log"));
        }
    }
}
