// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability may send its key in the URL's query. When its provider's
//! answer cannot be read, the answer on `/mcp` and the audit log say so
//! without that key, raw or encoded.

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Response, Uri};
use serde_json::json;

use super::{CAPS, call};
use crate::capability::{CapabilityBackend, CapabilityExecutor, parse_capability};
use crate::gateway::meta_mcp::grant_audit_fixture::{entries, logger};
use crate::gateway::router::direct_guards_fixture::{Answer, fixture_logged};
use crate::security::audit::AuditFailurePolicy;

/// Encoding changes some of its characters; [`MARKS`] survive in both forms.
const KEY: &str = "k3y/with+odd&chars";
const ENCODED: &str = "k3y%2Fwith%2Bodd%26chars";
const MARKS: [&str; 3] = ["k3y", "odd&", "26chars"];

/// How the capability `keyed` puts its key into the URL.
#[derive(Clone, Copy, Debug)]
enum Source {
    AuthParam,
    GraphqlEndpoint,
    JsonrpcEndpoint,
}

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
            Self::Cut => Body::from_stream(futures::stream::iter([
                Ok("{\"cut\":"),
                Err(std::io::Error::other("cut")),
            ])),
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

/// Every URL key and every unreadable answer: the caller learns that the read
/// failed, and neither its answer nor the audit log holds the key.
#[tokio::test]
async fn an_unreadable_answer_keeps_the_url_key_out_of_the_callers_answer() {
    let mut key_file = tempfile::NamedTempFile::new().expect("a key file");
    write!(key_file, "{}", json!({ "key": KEY })).expect("writes");
    let key_path = key_file.path().to_string_lossy().into_owned();

    for source in [
        Source::AuthParam,
        Source::GraphqlEndpoint,
        Source::JsonrpcEndpoint,
    ] {
        for answer in [Unreadable::Page, Unreadable::Cut] {
            let case = format!("{source:?} {answer:?}");
            let queries: Arc<Mutex<Vec<String>>> = Arc::default();
            let seen = Arc::clone(&queries);
            let provider = axum::Router::new().fallback(move |uri: Uri| {
                let query = uri.query().unwrap_or_default().to_owned();
                seen.lock().expect("queries").push(query);
                async move { answer.response() }
            });
            let port = crate::test_fixture_host::serve_https(provider).await;

            let client = crate::test_fixture_host::fixture_client(crate::test_wait::HANG_BOUND);
            let caps = Arc::new(CapabilityBackend::new(
                CAPS,
                Arc::new(CapabilityExecutor::new().with_test_http_client(client)),
            ));
            let yaml = capability_yaml(source, port, &key_path);
            caps.register_capability(parse_capability(&yaml).expect("parses"))
                .expect("registers");
            let log_dir = crate::test_dir_keep::kept_tempdir();
            let log = logger(&log_dir, AuditFailurePolicy::FailClosed);
            let fx = fixture_logged(Answer::Ok, Arc::clone(&log), |mut meta| {
                meta.enable_transparency_log(log);
                meta.set_capabilities(caps);
                meta
            })
            .await;

            let body = call(
                &fx,
                "/mcp",
                "gateway_invoke",
                json!({"server": CAPS, "tool": "keyed", "arguments": {}}),
            )
            .await
            .to_string();
            let queries = queries.lock().expect("queries").clone();
            assert_eq!(queries, [format!("key={ENCODED}")], "premise: {case}");
            assert!(body.contains(answer.reason()), "premise: {case}: {body}");
            let records = serde_json::to_string(&entries(&log_dir)).expect("serialises");
            assert!(records.contains("keyed"), "premise: {case}: {records}");
            for mark in MARKS {
                assert!(!body.contains(mark), "{case}: the answer: {body}");
                assert!(!records.contains(mark), "{case}: the log: {records}");
            }
        }
    }
}
