// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Calls that Amazon wants signed, seen from the server they reach.
//!
//! [`Got::fits`] computes the signature again from what arrived. It is written
//! from Amazon's rules and uses nothing of the code under test.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse as _;
use axum::{Json, Router, body::Bytes, http::HeaderMap, http::StatusCode, http::Uri};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDateTime, TimeZone as _, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde_json::{Value, json};
use sha2::Sha256;

use super::{Keys, sign};
use crate::capability::executor::CapabilityExecutor;
use crate::capability::{
    AuthTemplate, CapabilityExecutionContext, OpenApiConverter, maps_harness, parse_capability,
};
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};
use crate::hashing::sha256_hex;

/// The pair of Amazon's printed examples.
const ID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const TOKEN: &str = "a/session+token==";
const STAMP: &str = "%Y%m%dT%H%M%SZ";
/// The session token of Amazon's test set.
const SUITE_TOKEN: &str = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length");
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The signature over `canonical`, Amazon's text form of a request.
fn signature(canonical: &str, stamp: &str, scope: &str) -> String {
    let day = &stamp[..8];
    let hash = sha256_hex(canonical.as_bytes());
    let text = format!("AWS4-HMAC-SHA256\n{stamp}\n{day}/{scope}/aws4_request\n{hash}");
    let mut key = mac(format!("AWS4{SECRET}").as_bytes(), day);
    for part in scope.split('/').chain(["aws4_request"]) {
        key = mac(&key, part);
    }
    hex::encode(mac(&key, &text))
}

/// Percent-encodes all but letters, digits, `-._~` and what `keep` names.
fn encoded(text: &str, keep: &str) -> String {
    let one = |byte: u8| {
        let c = char::from(byte);
        if c.is_ascii_alphanumeric() || "-._~".contains(c) || keep.contains(c) {
            c.to_string()
        } else {
            format!("%{byte:02X}")
        }
    };
    text.bytes().map(one).collect()
}

/// One request as it arrived.
#[derive(Clone, Debug)]
struct Got {
    method: String,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The names that must be signed, and Amazon's text form of the request.
    fn canonical(&self) -> (String, String) {
        assert!(!self.query.contains('+'), "a blank or a plus? {self:?}");
        let mut pairs: Vec<_> = url::form_urlencoded::parse(self.query.as_bytes())
            .map(|(name, value)| (encoded(&name, ""), encoded(&value, "")))
            .collect();
        pairs.sort();
        let pairs: Vec<_> = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect();
        let mut headers = BTreeMap::<&str, Vec<String>>::new();
        for (name, value) in &self.headers {
            let name = name.as_str();
            if name.starts_with("x-amz-") || matches!(name, "host" | "content-type") {
                let words = value.to_str().expect("text").split_whitespace();
                let value = words.collect::<Vec<_>>().join(" ");
                headers.entry(name).or_default().push(value);
            }
        }
        let signed = headers.keys().copied().collect::<Vec<_>>().join(";");
        let lines: Vec<_> = headers
            .iter()
            .map(|(name, values)| format!("{name}:{}\n", values.join(",")))
            .collect();
        let lines = lines.concat();
        let text = format!(
            "{}\n{}\n{}\n{lines}\n{signed}\n{}",
            self.method,
            encoded(&self.path, "/"),
            pairs.join("&"),
            sha256_hex(&self.body)
        );
        (signed, text)
    }

    /// Whether the signature is the one Amazon computes for this request.
    fn fits(&self, scope: &str) -> bool {
        let Some(stamp) = self.header("x-amz-date") else {
            return false;
        };
        let (signed, text) = self.canonical();
        let wanted = format!(
            "AWS4-HMAC-SHA256 Credential={ID}/{}/{scope}/aws4_request, SignedHeaders={signed}, \
             Signature={}",
            &stamp[..8],
            signature(&text, stamp, scope)
        );
        self.header("authorization") == Some(wanted.as_str())
    }

    fn time(&self) -> DateTime<Utc> {
        let stamp = self.header("x-amz-date").expect("a time");
        let time = NaiveDateTime::parse_from_str(stamp, STAMP).expect("Amazon's form");
        time.and_utc()
    }
}

/// A GET signed at the time of Amazon's examples, as a server would get it. A
/// session token among `headers` is one of the keys.
fn signed(url: &str, headers: &[(&'static str, &str)], scope: &str) -> Got {
    let mut request = reqwest::Client::new().get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.build().expect("a request");
    let keys = Keys {
        id: ID.to_string(),
        secret: SECRET.to_string(),
        token: headers
            .iter()
            .find(|(name, _)| *name == "x-amz-security-token")
            .map(|(_, token)| (*token).to_string()),
    };
    let at = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
    sign(&mut request, &keys, scope, at).expect("it is signed");
    // The client adds this one when it sends.
    let mut headers = request.headers().clone();
    let host = request.url().host_str().expect("a host");
    headers.insert("host", host.parse().unwrap());
    Got {
        method: request.method().to_string(),
        path: request.url().path().to_string(),
        query: request.url().query().unwrap_or("").to_string(),
        headers,
        body: Vec::new(),
    }
}

/// The users example is from an older guide of Amazon, whose page no longer
/// prints it. The others are from Amazon's published test set
/// (`aws-signing-test-suite/v4` in awslabs/aws-c-auth) `get-vanilla`,
/// `get-vanilla-query-order-key-case` and `get-vanilla-with-session-token`.
#[test]
fn amazons_printed_examples_are_reproduced() {
    let form = "application/x-www-form-urlencoded; charset=utf-8";
    for (url, headers, scope, wanted) in [
        (
            "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            &[("content-type", form)][..],
            "us-east-1/iam",
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
        ),
        (
            "https://example.amazonaws.com/",
            &[],
            "us-east-1/service",
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        ),
        (
            "https://example.amazonaws.com/?Param2=value2&Param1=value1",
            &[],
            "us-east-1/service",
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
        ),
        (
            "https://example.amazonaws.com/",
            &[("x-amz-security-token", SUITE_TOKEN)],
            "us-east-1/service",
            "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8",
        ),
    ] {
        let got = signed(url, headers, scope);
        let sent = got.header("authorization").expect("a signature");
        assert!(sent.ends_with(&format!("Signature={wanted}")), "{sent}");
        // The check of the other tests agrees with Amazon too.
        assert!(got.fits(scope), "{got:?}");
    }
}

/// The path as sent is encoded once more. The query is sorted to be signed, and
/// sent in its own order, both with a blank as `%20` and `=` without a value.
#[test]
fn a_path_is_encoded_once_more_and_a_query_is_signed_sorted() {
    let query = "a=1%201&a=1%2F2&a-b=~&b=2&c=&d=%2B&e=%C3%A9";
    let got = signed(
        "https://kms.us-east-1.amazonaws.com/a%20b/%2F/é:x?b=2&a=1%2F2&a=1+1&a-b=~&c&d=%2B&e=é",
        &[],
        "us-east-1/kms",
    );
    let text = format!(
        "GET\n/a%2520b/%252F/%25C3%25A9%3Ax\n{query}\nhost:kms.us-east-1.amazonaws.com\n\
         x-amz-date:20150830T123600Z\n\nhost;x-amz-date\n{}",
        sha256_hex(b"")
    );
    let wanted = signature(&text, "20150830T123600Z", "us-east-1/kms");
    let sent = got.header("authorization").expect("a signature");
    assert!(sent.ends_with(&format!("Signature={wanted}")), "{sent}");
    let own_order = "b=2&a=1%2F2&a=1%201&a-b=~&c=&d=%2B&e=%C3%A9";
    assert_eq!(got.query, own_order);
}

#[test]
fn header_values_lose_their_outer_and_double_blanks() {
    let got = signed(
        "https://kms.us-east-1.amazonaws.com/",
        &[
            ("x-amz-tag", "one"),
            ("x-amz-note", "  a   b  "),
            ("x-amz-tag", "two"),
            ("x-other", "not signed"),
        ],
        "us-east-1/kms",
    );
    let text = format!(
        "GET\n/\n\nhost:kms.us-east-1.amazonaws.com\nx-amz-date:20150830T123600Z\n\
         x-amz-note:a b\nx-amz-tag:one,two\n\nhost;x-amz-date;x-amz-note;x-amz-tag\n{}",
        sha256_hex(b"")
    );
    let wanted = signature(&text, "20150830T123600Z", "us-east-1/kms");
    let sent = got.header("authorization").expect("a signature");
    assert!(sent.ends_with(&format!("Signature={wanted}")), "{sent}");
}

/// The one tool of an Amazon document for `service` with this operation.
fn import(
    service: &str,
    path: &str,
    method: &str,
    operation: Value,
    given: Option<&str>,
) -> String {
    let mut operation = operation;
    operation["operationId"] = json!("a");
    let document = json!({
        "openapi": "3.0.0",
        "info": { "title": "T", "version": "1", "x-serviceName": service },
        "servers": [{
            "url": format!("https://{service}.{{region}}.amazonaws.com"),
            "variables": { "region": { "default": "us-east-1" } },
        }],
        "components": { "securitySchemes": { "hmac": {
            "type": "apiKey", "in": "header", "name": "Authorization",
            "x-amazon-apigateway-authtype": "awsSigv4",
        } } },
        "security": [{ "hmac": [] }],
        "paths": { path: { method: operation } },
    });
    let mut converter = OpenApiConverter::new();
    if let Some(name) = given {
        converter = converter.with_default_auth(AuthTemplate {
            auth_type: "bearer".to_string(),
            key: format!("env:{name}"),
            description: "mine".to_string(),
        });
    }
    let tools = converter.convert_string(&document.to_string());
    let tools = tools.expect("the document converts");
    tools.into_iter().next().expect("a tool").yaml
}

/// A list call without inputs.
fn plain() -> String {
    import("kms", "/keys", "get", json!({}), None)
}

/// The start of the names under which `yaml` looks for its keys.
fn name(yaml: &str) -> String {
    let key = parse_capability(yaml).expect("it parses").auth.key;
    key.strip_prefix("env:").expect("a variable").to_string()
}

/// The lines of an environment file with the pair `yaml` asks for.
fn pair(yaml: &str) -> String {
    let name = name(yaml);
    format!("{name}_ACCESS_KEY_ID={ID}\n{name}_SECRET_ACCESS_KEY={SECRET}\n")
}

/// How the server of a test answers.
#[derive(Clone, Copy, PartialEq)]
enum Answers {
    Well,
    /// The first request gets no answer in time.
    LateOnce,
    Refused,
    /// 307 to `second.test` on this port, over the client the gateway builds.
    Moved(u16),
}

/// What came of a call, every request the server got, and the line of
/// `cap list` for the tool.
struct Outcome {
    answer: Result<Value, String>,
    seen: Vec<Got>,
    listed: String,
}

/// Calls the tool in `yaml` with `env` as its environment file and a local
/// server in the place of Amazon's.
async fn call(yaml: &str, env: &str, arguments: Value, answers: Answers) -> Outcome {
    let seen = Arc::new(Mutex::new(Vec::<Got>::new()));
    let record = Arc::clone(&seen);
    let app = Router::new().fallback(
        move |method: axum::http::Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            // As Amazon does when a signature does not fit.
            let repeated = format!("{headers:?}");
            let first = {
                let mut seen = record.lock().unwrap();
                seen.push(Got {
                    method: method.to_string(),
                    path: uri.path().to_string(),
                    query: uri.query().unwrap_or("").to_string(),
                    headers,
                    body: body.to_vec(),
                });
                seen.len() == 1
            };
            async move {
                if first && answers == Answers::LateOnce {
                    std::future::pending::<()>().await;
                }
                let refused = answers == Answers::Refused;
                let status = if refused {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                };
                let mut said = json!({ "ok": true });
                if refused {
                    said["repeated"] = json!(repeated);
                }
                let mut response = (status, Json(said)).into_response();
                if let Answers::Moved(port) = answers {
                    let to = format!("http://second.test:{port}/landed");
                    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
                    response
                        .headers_mut()
                        .insert("location", to.parse().unwrap());
                }
                response
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let here = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let imported = yaml;
    let mut yaml = imported.replace("https://kms.us-east-1.amazonaws.com", &here);
    yaml = yaml.replace("https://iot.us-east-1.amazonaws.com", &here);
    assert_ne!(imported, yaml, "premise: a local call");
    if answers == Answers::LateOnce {
        yaml = yaml.replace("timeout: 30", "timeout: 1");
    }
    let tool = parse_capability(&yaml).expect("it parses");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&file, env).unwrap();
    let overlay = Arc::new(EnvOverlay::from_paths(&[file]));
    let env = LiveEnv::new(overlay, ResolvedEnvFiles::default());
    let mut executor = CapabilityExecutor::new().with_env(Arc::new(env));
    executor.client = if matches!(answers, Answers::Moved(_)) {
        maps_harness::executor(maps_harness::Names::default()).client
    } else {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(10));
        client.build().unwrap().into()
    };
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let answer = executor
        .execute_with_context(&tool, arguments, context)
        .await;
    let seen = seen.lock().unwrap().clone();
    Outcome {
        answer: answer.map_err(|e| e.to_string()),
        seen,
        listed: executor.list_line(&tool),
    }
}

fn input(name: &str, place: &str) -> Value {
    json!({ "name": name, "in": place, "required": place == "path", "schema": { "type": "string" } })
}

/// The header that names the action of many Amazon calls.
fn target() -> Value {
    let schema = json!({ "type": "string", "enum": ["Kms.List"] });
    json!({ "name": "X-Amz-Target", "in": "header", "required": true, "schema": schema })
}

fn takes_json(parameters: &Value) -> Value {
    let schema = json!({ "type": "object", "properties": { "Name": { "type": "string" } } });
    let content = json!({ "application/json": { "schema": schema } });
    json!({ "parameters": parameters, "requestBody": { "content": content } })
}

#[tokio::test]
async fn an_imported_amazon_tool_sends_a_signature_that_fits() {
    let odd = "a b/c+d:é%";
    // They go out in any order, and the empty one not at all. Six are hardly
    // ever in order by chance, which would hide a query signed unsorted.
    let fields = ["g", "f", "e", "d", "c", "b", "a"].map(|name| input(name, "query"));
    let mut wrong = Vec::new();
    for (row, path, method, operation, arguments) in [
        (
            "a query",
            "/keys",
            "get",
            json!({ "parameters": fields }),
            json!({ "g": odd, "f": "6", "e": "5", "d": "4", "c": "3", "b": "2", "a": "" }),
        ),
        (
            "an odd path value",
            "/keys/{id}",
            "get",
            json!({ "parameters": [input("id", "path")] }),
            json!({ "id": odd }),
        ),
        (
            "a body",
            "/keys",
            "post",
            takes_json(&json!([])),
            json!({ "Name": odd }),
        ),
        (
            "a target",
            "/#X-Amz-Target=Kms.List",
            "post",
            takes_json(&json!([target()])),
            json!({ "Name": "n" }),
        ),
        (
            "a put",
            "/keys/{id}",
            "put",
            takes_json(&json!([input("id", "path")])),
            json!({ "id": "1", "Name": "n" }),
        ),
        (
            "a delete",
            "/keys/{id}",
            "delete",
            json!({ "parameters": [input("id", "path")] }),
            json!({ "id": "1" }),
        ),
    ] {
        let yaml = import("kms", path, method, operation, None);
        let Outcome { answer, seen, .. } =
            call(&yaml, &pair(&yaml), arguments, Answers::Well).await;
        let good = match &seen[..] {
            [got] => {
                got.fits("us-east-1/kms")
                    && got.method.eq_ignore_ascii_case(method)
                    && got.body.is_empty() == !matches!(method, "post" | "put")
                    && (crate::clock::utc_now().unwrap() - got.time())
                        .num_seconds()
                        .abs()
                        < 60
            }
            _ => false,
        };
        if !good || answer.is_err() {
            wrong.push(format!("{row}: {answer:?} {seen:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A repeated call is a new one for Amazon, which refuses an old time.
#[tokio::test]
async fn each_attempt_is_signed_with_its_own_time() {
    let yaml = plain();
    let Outcome { answer, seen, .. } =
        call(&yaml, &pair(&yaml), json!({}), Answers::LateOnce).await;
    let [first, second] = &seen[..] else {
        panic!("two attempts: {answer:?} {seen:?}");
    };
    assert!(answer.is_ok(), "{answer:?}");
    assert!(
        first.fits("us-east-1/kms") && second.fits("us-east-1/kms"),
        "{seen:?}"
    );
    assert!(first.time() < second.time(), "{seen:?}");
}

/// A signature needs the time, so without one nothing leaves.
#[tokio::test]
async fn an_unreadable_clock_sends_nothing() {
    let yaml = plain();
    let _clock = crate::clock::test_clock::before_epoch();
    let Outcome { answer, seen, .. } = call(&yaml, &pair(&yaml), json!({}), Answers::Well).await;
    let error = answer.expect_err("it is refused");
    assert!(
        error.contains("clock could not be read") && !error.contains(SECRET),
        "{error}"
    );
    assert!(seen.is_empty(), "{seen:?}");
}

/// Not to the server, not in the answer of a refused call and not in a log
/// line, as it is or encoded.
#[test]
fn the_secret_key_is_never_sent() {
    let yaml = import("kms", "/keys", "post", takes_json(&json!([])), None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let env = format!("{}{}_SESSION_TOKEN={TOKEN}\n", pair(&yaml), name(&yaml));
    let (got, log) = crate::test_log_capture::capture_at(tracing::Level::TRACE, || {
        runtime.block_on(call(&yaml, &env, json!({ "Name": "n" }), Answers::Refused))
    });
    let error = got.answer.expect_err("the server refuses");
    assert!(error.contains("x-amz-date"), "premise: {error}");
    assert!(!error.contains(TOKEN), "{error}");
    let [request] = &got.seen[..] else {
        panic!("one request: {error} {:?}", got.seen);
    };
    assert!(
        request.fits("us-east-1/kms") && !log.is_empty(),
        "premise: {request:?}"
    );
    let body = String::from_utf8_lossy(&request.body);
    let sent = format!("{request:?} {body}");
    for secret in [
        SECRET.to_string(),
        encoded(SECRET, ""),
        STANDARD.encode(SECRET),
    ] {
        for (place, text) in [("request", &sent), ("error", &error), ("log", &log)] {
            assert!(!text.contains(&secret), "in the {place}");
        }
    }
    // The token is sent, but told to nobody else.
    assert!(!error.contains(TOKEN) && !log.contains(TOKEN), "{error}");
}

#[tokio::test]
async fn a_session_token_is_sent_and_signed_only_when_set() {
    let yaml = plain();
    let line = |value: &str| format!("{}_SESSION_TOKEN={value}\n", name(&yaml));
    for (row, more, wanted) in [
        ("set", line(TOKEN), Some(TOKEN)),
        ("not set", String::new(), None),
        ("empty", line(""), None),
    ] {
        let env = pair(&yaml) + &more;
        let Outcome { answer, seen, .. } = call(&yaml, &env, json!({}), Answers::Well).await;
        let [got] = &seen[..] else {
            panic!("{row}: {answer:?} {seen:?}");
        };
        assert_eq!(got.header("x-amz-security-token"), wanted, "{row}");
        assert!(got.fits("us-east-1/kms"), "{row}: {got:?}");
    }
}

/// The HTTP client takes `authorization` off a redirect to another host, but
/// not the session token: only the origin rule keeps it from going there.
#[test]
fn a_session_token_follows_no_redirect_to_another_origin() {
    let yaml = plain();
    let env = format!("{}{}_SESSION_TOKEN={TOKEN}\n", pair(&yaml), name(&yaml));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ((other, got), log) = crate::test_log_capture::capture_at(tracing::Level::TRACE, || {
        runtime.block_on(async {
            let other = maps_harness::Stub::start(maps_harness::Reply::json("{}")).await;
            let got = call(&yaml, &env, json!({}), Answers::Moved(other.port)).await;
            (other, got)
        })
    });
    let [first] = &got.seen[..] else {
        panic!("one request: {:?} {:?}", got.answer, got.seen);
    };
    assert_eq!(first.header("x-amz-security-token"), Some(TOKEN), "premise");
    assert!(first.fits("us-east-1/kms"), "premise: {first:?}");
    assert!(other.seen().is_empty(), "sent on: {:?}", other.seen());
    let error = got.answer.expect_err("the redirect is refused");
    let refusal = "refusing a redirect to another origin, http://second.test:";
    assert!(error.contains(refusal), "{error}");
    for secret in [TOKEN, SECRET] {
        assert!(!error.contains(secret) && !log.contains(secret), "{error}");
    }
}

/// One the caller fills and the fixed one of the document.
#[tokio::test]
async fn every_x_amz_header_is_signed() {
    let parameters = json!([
        target(),
        input("x-amz-client-token", "header"),
        input("X-Own", "header")
    ]);
    let yaml = import("kms", "/", "post", takes_json(&parameters), None);
    let arguments = json!({ "x-amz-client-token": "mine", "X-Own": "o", "Name": "n" });
    let Outcome { answer, seen, .. } = call(&yaml, &pair(&yaml), arguments, Answers::Well).await;
    let [got] = &seen[..] else {
        panic!("{answer:?} {seen:?}");
    };
    let names = "SignedHeaders=content-type;host;x-amz-client-token;x-amz-date;x-amz-target,";
    let sent = got.header("authorization").expect("a signature");
    assert!(sent.contains(names) && got.fits("us-east-1/kms"), "{got:?}");
    assert_eq!(got.header("x-own"), Some("o"));
}

/// An upload is complete before it is sent, so its signature is over every
/// byte that arrives.
#[tokio::test]
async fn an_upload_is_signed_over_the_bytes_that_arrive() {
    let file = json!({ "type": "string", "format": "binary" });
    let schema = json!({ "type": "object", "properties": { "file": file } });
    let content = json!({ "multipart/form-data": { "schema": schema } });
    let operation = json!({ "requestBody": { "content": content } });
    let yaml = import("kms", "/keys", "post", operation, None);
    let arguments = json!({ "file": STANDARD.encode("content") });
    let Outcome { answer, seen, .. } = call(&yaml, &pair(&yaml), arguments, Answers::Well).await;
    let [got] = &seen[..] else {
        panic!("{answer:?} {seen:?}");
    };
    let kind = got.header("content-type").expect("a type");
    assert!(kind.starts_with("multipart/form-data; boundary="), "{kind}");
    let body = String::from_utf8_lossy(&got.body);
    assert!(body.contains("\r\n\r\ncontent\r\n"), "{body}");
    assert!(got.fits("us-east-1/kms"), "{got:?}");
    // The check above does look at the body.
    let mut changed = got.clone();
    changed.body[0] ^= 1;
    assert!(!changed.fits("us-east-1/kms"), "{changed:?}");
}

/// The answer and `cap list` name the variable to set.
#[tokio::test]
async fn a_missing_amazon_key_is_named_and_nothing_is_sent() {
    let yaml = plain();
    let name = name(&yaml);
    let (id, secret) = (
        format!("{name}_ACCESS_KEY_ID"),
        format!("{name}_SECRET_ACCESS_KEY"),
    );
    for (row, env, missing) in [
        ("none", String::new(), &id),
        ("only the id", format!("{id}={ID}\n"), &secret),
        ("only the secret", format!("{secret}={SECRET}\n"), &id),
        (
            "an empty secret",
            format!("{id}={ID}\n{secret}=\n"),
            &secret,
        ),
        // One key under the bare name is no pair.
        ("the name itself", format!("{name}={SECRET}\n"), &id),
    ] {
        let Outcome {
            answer,
            seen,
            listed,
        } = call(&yaml, &env, json!({}), Answers::Well).await;
        let error = answer.expect_err(row);
        assert!(error.contains(missing.as_str()), "{row}: {error}");
        assert!(!error.contains(SECRET), "{row}: {error}");
        assert!(
            listed.ends_with(&format!("off: needs {missing}")),
            "{row}: {listed}"
        );
        assert!(seen.is_empty(), "{row}: {seen:?}");
    }
    let ready = call(&yaml, &pair(&yaml), json!({}), Answers::Well).await;
    assert!(!ready.listed.contains("off:"), "{}", ready.listed);
}

/// The file says which key is used. A key that lies about for other programs
/// is not.
#[tokio::test]
async fn no_key_is_taken_from_a_name_the_file_does_not_give() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("credentials");
    let text = format!("[default]\naws_access_key_id={ID}\naws_secret_access_key={SECRET}\n");
    std::fs::write(&shared, text).unwrap();
    let env = format!(
        "AWS_ACCESS_KEY_ID={ID}\nAWS_SECRET_ACCESS_KEY={SECRET}\nAWS_SHARED_CREDENTIALS_FILE={}\n",
        shared.display()
    );
    let yaml = plain();
    let Outcome { answer, seen, .. } = call(&yaml, &env, json!({}), Answers::Well).await;
    let error = answer.expect_err("no key of its own");
    assert!(
        error.contains(&format!("{}_ACCESS_KEY_ID", name(&yaml))),
        "{error}"
    );
    assert!(seen.is_empty(), "{seen:?}");
}

/// The three names every Amazon user knows, each call for its own service.
#[tokio::test]
async fn one_given_name_serves_several_amazon_documents() {
    let env = format!("AWS_ACCESS_KEY_ID={ID}\nAWS_SECRET_ACCESS_KEY={SECRET}\n");
    for service in ["kms", "iot"] {
        let yaml = import(service, "/keys", "get", json!({}), Some("AWS"));
        let Outcome { answer, seen, .. } = call(&yaml, &env, json!({}), Answers::Well).await;
        let [got] = &seen[..] else {
            panic!("{service}: {answer:?} {seen:?}");
        };
        assert!(got.fits(&format!("us-east-1/{service}")), "{got:?}");
    }
}

/// A session token is sent as it is. A file with another host, changed by hand,
/// must not give it away. This machine is where the other tests send theirs.
#[tokio::test]
async fn a_changed_address_gets_no_signature() {
    let yaml = plain();
    let host = "kms.us-east-1.amazonaws.com";
    let changed = yaml.replace(host, "kms.us-east-1.amazonaws.com.evil.invalid");
    let tool = parse_capability(&changed).expect("it parses");
    assert_ne!(yaml, changed, "premise");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&file, pair(&yaml)).unwrap();
    let overlay = Arc::new(EnvOverlay::from_paths(&[file]));
    let env = LiveEnv::new(overlay, ResolvedEnvFiles::default());
    let executor = CapabilityExecutor::new().with_env(Arc::new(env));
    let context = CapabilityExecutionContext::default();
    let answer = executor
        .execute_with_context(&tool, json!({}), context)
        .await;
    let error = answer.expect_err("another host").to_string();
    assert!(error.contains("only Amazon's own servers"), "{error}");
}

/// Any other way to send a key asks for it here and would send it as it is.
#[tokio::test]
async fn the_key_of_a_signature_is_given_to_nobody() {
    let auth = parse_capability(&plain()).expect("it parses").auth;
    let context = CapabilityExecutionContext::default();
    let answer = CapabilityExecutor::new()
        .fetch_credential(&auth, &context)
        .await;
    let error = answer.expect_err("no plain key").to_string();
    assert!(error.contains("only a `rest` tool"), "{error}");
}
