// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the demo's check refuses, and that the ordinary call beside it goes
//! through. Every call runs the normal executor against a local https server.

use super::check::{Stage, Subject, check};
use super::small_pack::{TOOL, call, changed, load, manifest, running, tool};
use crate::capability::maps_harness::{Reply, Stub};

/// One fault each: what the good tool says, and what the bad one says.
const FAULTS: &[(&str, &str, &str)] = &[
    ("input as scheme", "https://", "{id}://"),
    ("input in the host", "https://", "https://{id}."),
    ("input as method", "method: GET", "method: \"{id}\""),
    (
        "input in a header",
        "User: mcp-gateway-demo",
        "User: \"{id}\"",
    ),
    (
        "input in a fixed query part",
        "format: json",
        "format: \"{id}\"",
    ),
    ("unapproved operation", "/items/{id}", "/admin/{id}"),
    ("user info in the address", "https://", "https://user:word@"),
    ("no encryption", "https://", "http://"),
    ("other port", "\n      path:", ":8443\n      path:"),
    ("writing method", "method: GET", "method: POST"),
    (
        "not marked read-only",
        "read_only: true",
        "read_only: false",
    ),
    (
        "no rate limit",
        "    rate_limit:\n      interval_ms: 60000\n",
        "",
    ),
    ("unknown field", "metadata:", "surprise: 1\nmetadata:"),
    (
        "a credential reference",
        "metadata:",
        "auth:\n  required: true\n  type: bearer\n  key: env:DEMO_WORD\nmetadata:",
    ),
    (
        "a saved file",
        "      method: GET",
        "      save_file:\n        data: image\n        encoding: base64\n        filename: item.png\n      method: GET",
    ),
    (
        "a second provider",
        "providers:",
        "providers:\n  other:\n    service: rest\n    config:\n      base_url: https://b.test\n      path: /x",
    ),
    (
        "a fallback",
        "providers:",
        "providers:\n  fallback:\n    - service: rest\n      config:\n        base_url: https://b.test\n        path: /x",
    ),
];

#[test]
fn each_bad_tool_is_refused_at_build_and_at_load() {
    let host = "faults.demo.test";
    let reviewed = manifest(host);
    let mut wrong = Vec::new();
    for (fault, from, to) in FAULTS {
        let bad = changed(host, from, to);
        // The parser takes it, so a refusal is the check's own.
        if let Err(error) = crate::capability::parse_capability(&bad) {
            wrong.push(format!("{fault}: premise, {error}"));
        }
        let build = check(&reviewed, Stage::Build, TOOL, &Subject::File(&bad)).err();
        if build.is_none_or(|r| r.stage != Stage::Build || r.tool != TOOL) {
            wrong.push(format!("{fault}: build"));
        }
        if load(host, &bad)
            .err()
            .is_none_or(|r| r.stage != Stage::Load || r.tool != TOOL)
        {
            wrong.push(format!("{fault}: load"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new(), "let through, or not named");

    let good = tool(host);
    assert_eq!(
        check(&reviewed, Stage::Build, TOOL, &Subject::File(&good)),
        Ok(())
    );
    assert_eq!(load(host, &good), Ok(1));
}

/// Control, passes without a rule in the check: the reviewed call leaves as
/// its entry says and is answered.
#[tokio::test]
async fn the_reviewed_call_leaves_as_its_entry_says() {
    let host = "reviewed.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::json(r#"{"ok":1}"#), &[host]).await;
    let (backend, demo) = running(manifest(host), &[&tool(host)], &[(host, stub.port)], &ca);
    call(&backend, TOOL, "a").await.expect("answered");
    assert_eq!(*demo.refused.lock(), Vec::<Stage>::new());
    let handed = demo.handed.lock().clone();
    assert_eq!(handed.len(), 1);
    assert_eq!(handed[0].method, "GET");
    let url = url::Url::parse(&handed[0].url).expect("an address");
    let mut query: Vec<_> = url.query_pairs().into_owned().collect();
    query.sort();
    assert_eq!(
        url.origin().ascii_serialization(),
        format!("https://{host}")
    );
    assert_eq!(url.path(), "/items/a");
    assert_eq!(
        query,
        [("format", "json"), ("q", "x")].map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    assert_eq!(stub.seen()[0].path, "/items/a");
}

/// A finished request must match its reviewed entry.
#[test]
fn a_finished_request_must_match_its_reviewed_entry() {
    let host = "direct.demo.test";
    let reviewed = manifest(host);
    let verdict = |method: reqwest::Method, address: &str| {
        let url = url::Url::parse(address).expect("an address");
        let mut request = reqwest::Request::new(method, url);
        request.headers_mut().insert(
            "digitraffic-user",
            reqwest::header::HeaderValue::from_static("mcp-gateway-demo"),
        );
        check(
            &reviewed,
            Stage::BeforeSend,
            TOOL,
            &Subject::Request(&request),
        )
        .is_ok()
    };
    let let_through: Vec<String> = [
        "http://HOST/items/a?q=x&format=json",
        "https://HOST:8443/items/a?q=x&format=json",
        "https://user@HOST/items/a?q=x&format=json",
        "https://HOST.other.test/items/a?q=x&format=json",
        "https://HOST/orders/a?q=x&format=json",
        "https://HOST/items/a?q=x",
        "https://HOST/items/a?q=x&format=xml",
        "https://HOST/items/a?q=x&format=json&extra=1",
    ]
    .iter()
    .map(|address| address.replace("HOST", host))
    .filter(|address| verdict(reqwest::Method::GET, address))
    .collect();
    assert_eq!(let_through, Vec::<String>::new());
    let good = format!("https://{host}/items/a?q=x&format=json");
    assert!(!verdict(reqwest::Method::POST, &good), "another method");
    assert!(verdict(reqwest::Method::GET, &good));
}

/// A loaded tool that no longer matches its reviewed entry, one fault each.
/// A refusal spends no permit: the good call after them all, on the same
/// host, is admitted by the 60 s limit.
#[tokio::test]
async fn a_request_that_left_its_entry_is_refused_before_it_is_sent() {
    let host = "changed.demo.test";
    let other = "elsewhere.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::json("{}"), &[host, other]).await;
    let servers = [(host, stub.port), (other, stub.port)];
    let origin = format!("https://{host}");
    let faults: &[(&str, &str, &str)] = &[
        ("origin", &origin, "https://elsewhere.demo.test"),
        ("method", "method: GET", "method: HEAD"),
        ("route", "/items/{id}", "/admin/{id}"),
        ("query name", "q: \"{q}\"", "x: \"{q}\""),
        ("fixed query value", "format: json", "format: xml"),
        (
            "header value",
            "User: mcp-gateway-demo",
            "User: someone-else",
        ),
        (
            "extra header",
            "User: mcp-gateway-demo",
            "User: mcp-gateway-demo\n        X-Extra: one",
        ),
    ];
    let mut wrong = Vec::new();
    for (fault, from, to) in faults {
        let (backend, demo) = running(manifest(host), &[&changed(host, from, to)], &servers, &ca);
        let refused = call(&backend, TOOL, "a").await.is_err();
        if !refused || *demo.refused.lock() != [Stage::BeforeSend] {
            wrong.push(*fault);
        }
    }
    assert_eq!(wrong, Vec::<&str>::new(), "not refused before the send");
    assert_eq!(stub.count(), 0, "the service saw a request");

    let (backend, _) = running(manifest(host), &[&tool(host)], &servers, &ca);
    call(&backend, TOOL, "a")
        .await
        .expect("the reviewed call goes through");
    assert_eq!(stub.count(), 1);
}

/// Control, passes without a rule in the check. What reaches the service: the
/// reviewed headers, and those the HTTP client adds itself. Nothing else, so
/// no sign-in and no cookie.
#[tokio::test]
async fn only_the_reviewed_headers_arrive() {
    let host = "headers.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::json("{}"), &[host]).await;
    let agent = "mcp-gateway (https://github.com/MikkoParkkola/mcp-gateway)";
    let text = changed(
        host,
        "User: mcp-gateway-demo",
        &format!("User: mcp-gateway-demo\n        User-Agent: {agent}"),
    );
    let mut reviewed = manifest(host);
    let entry = reviewed.entries.get_mut(TOOL).expect("the entry");
    entry
        .headers
        .push(("user-agent".to_owned(), agent.to_owned()));
    let (backend, demo) = running(reviewed, &[&text], &[(host, stub.port)], &ca);
    call(&backend, TOOL, "a")
        .await
        .expect("the call goes through");

    let names = |headers: &reqwest::header::HeaderMap| {
        let mut names: Vec<String> = headers.keys().map(ToString::to_string).collect();
        names.sort();
        names
    };
    assert_eq!(
        names(&demo.handed.lock()[0].headers),
        ["digitraffic-user", "user-agent"]
    );
    let arrived = &stub.seen()[0].headers;
    assert_eq!(
        names(arrived),
        [
            "accept",
            "accept-encoding",
            "digitraffic-user",
            "host",
            "user-agent"
        ]
    );
    assert_eq!(arrived["user-agent"], agent);
    assert_eq!(arrived["digitraffic-user"], "mcp-gateway-demo");
}

/// Without a rate limit the call would leave on the client that follows
/// redirects, so "not paced" is a refusal.
#[tokio::test]
async fn an_unpaced_host_is_refused() {
    let host = "unpaced.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::json("{}"), &[host]).await;
    let text = changed(host, "    rate_limit:\n      interval_ms: 60000\n", "");
    let (backend, demo) = running(manifest(host), &[&text], &[(host, stub.port)], &ca);
    let outcome = call(&backend, TOOL, "a").await;
    assert_eq!(stub.count(), 0, "the service saw a request");
    assert!(outcome.is_err());
    assert_eq!(*demo.refused.lock(), [Stage::BeforeSend]);

    let (backend, _) = running(manifest(host), &[&tool(host)], &[(host, stub.port)], &ca);
    call(&backend, TOOL, "a")
        .await
        .expect("the paced call goes through");
}
