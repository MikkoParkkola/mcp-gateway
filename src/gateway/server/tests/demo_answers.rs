// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The size and the shape of the demo's answers, on the line as written: an
//! answer is judged, recorded and framed after the dispatch, so what the
//! dispatch returns is not yet what the client gets.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::demo_driver::{Era, Item, Kind, Session, messages, start, start_marked, step};
use crate::capability::maps_harness::{Reply, Stub};
use crate::demo::small_pack::{TOOL, tool};

/// The most one answer may weigh.
const LIMIT: usize = 64 * 1024;
const CREDIT: &str = "Source: Example Catalogue, CC BY 4.0";
const CUT: &str = "Answer cut: ";
const REFUSED: &str = "Answer refused: ";

/// A service's answer that begins with a word and goes on for `len` bytes.
fn body(len: usize) -> String {
    json!({ "aaa": "heron-first", "items": "b".repeat(len) }).to_string()
}

async fn serve(kind: Kind, era: Era, host: &str, body: &str) -> (Session, Stub) {
    let (stub, ca) = Stub::start_tls(Reply::json(body), &[host]).await;
    let items: [Item<'_>; 1] = [(TOOL, host, tool(host))];
    let session = start(kind, era, &items, &[(host, stub.port)], &ca).await;
    (session, stub)
}

fn execute(arguments: &Value) -> Value {
    json!({ "name": "gateway_execute", "arguments": arguments })
}

fn text(answer: &Value) -> String {
    let parts = answer["result"]["content"].as_array();
    let texts = parts.into_iter().flatten();
    texts.filter_map(|part| part["text"].as_str()).collect()
}

/// What is wrong with `line` as an answer that had to be cut.
fn cut_fault(what: &str, line: &str, credits: &[&str]) -> Option<String> {
    let answer: Value = serde_json::from_str(line).expect("a line is JSON");
    let text = text(&answer);
    let fault = if line.len() > LIMIT {
        format!("{} bytes", line.len())
    } else if !text.contains(CUT) {
        let start: String = line.chars().take(300).collect();
        format!("no notice, but: {start}")
    } else if credits.iter().any(|credit| !text.contains(credit)) {
        "a credit is missing".to_owned()
    } else if answer["result"].get("structuredContent").is_some() {
        "a structured part".to_owned()
    } else if answer["result"]["isError"] == true {
        "it became an error".to_owned()
    } else {
        return None;
    };
    Some(format!("{what}: {fault}"))
}

/// The line of one answer whose service text has `len` plain bytes after
/// characters that take more room on the line than in the text.
async fn edge(host: &str, len: usize) -> String {
    let filler = format!("\"\\\u{e9}\u{1d11e}{}", "b".repeat(len));
    let body = json!({ "aaa": filler }).to_string();
    let (mut session, _stub) = serve(Kind::Demo, Era::Handshake, host, &body).await;
    let arguments = execute(&step(TOOL, "a"));
    session.ask_line("tools/call", arguments).await
}

/// Row 32.
#[tokio::test]
async fn a_long_answer_is_cut_on_the_wire() {
    let mut wrong = Vec::new();

    // Alone, and again from the gateway's cache. Both caches key on the
    // protocol version. A handshake's is kept under the one stdio session id
    // of the whole program, where another test's handshake replaces it, so
    // these sessions name theirs in every request.
    let long = body(200 * 1024);
    let (mut session, stub) = serve(Kind::Demo, Era::Modern, "long.demo.test", &long).await;
    for what in ["alone", "from the gateway's cache"] {
        let line = session
            .ask_line("tools/call", execute(&step(TOOL, "a")))
            .await;
        wrong.extend(cut_fault(what, &line, &[CREDIT]));
        assert_eq!(stub.count(), 1, "premise, {what}: one request");
    }

    // A chain step is never served by the gateway's cache.
    let host = "kept.demo.test";
    let (stub, ca) = Stub::start_tls(Reply::json(&long), &[host]).await;
    let cache = "cache:\n  strategy: exact\n  ttl: 600\nmetadata:";
    let items: [Item<'_>; 1] = [(TOOL, host, tool(host).replacen("metadata:", cache, 1))];
    let servers = [(host, stub.port)];
    let mut session = start(Kind::Demo, Era::Modern, &items, &servers, &ca).await;
    let chain = execute(&json!({ "chain": [step(TOOL, "a")] }));
    for what in ["a chain step", "from the executor's cache"] {
        let line = session.ask_line("tools/call", chain.clone()).await;
        wrong.extend(cut_fault(what, &line, &[CREDIT]));
        assert_eq!(stub.count(), 1, "premise, {what}: one request");
    }

    // Three steps, each short, long as a whole; each brings its own credit.
    let hosts = ["part-a.demo.test", "part-b.demo.test", "part-c.demo.test"];
    let names = ["demo_a", "demo_b", "demo_c"];
    let credits = ["Source: One", "Source: Two", "Source: Three"];
    let (stub, ca) = Stub::start_tls(Reply::json(&body(25 * 1024)), &hosts).await;
    let items: Vec<Item<'_>> = (0..3)
        .map(|at| {
            let own = tool(hosts[at])
                .replacen("name: demo_item", &format!("name: {}", names[at]), 1)
                .replacen(CREDIT, credits[at], 1);
            (names[at], hosts[at], own)
        })
        .collect();
    let servers = hosts.map(|host| (host, stub.port));
    let mut session = start(Kind::Demo, Era::Handshake, &items, &servers, &ca).await;
    let chain = json!({ "chain": names.map(|name| step(name, "a")) });
    let line = session.ask_line("tools/call", execute(&chain)).await;
    wrong.extend(cut_fault("a whole chain", &line, &credits));

    // One long answer beside a short one in a batch.
    let (mut session, _stub) = serve(Kind::Demo, Era::Handshake, "mixed.demo.test", &long).await;
    let first = session.request("tools/call", execute(&step(TOOL, "a")));
    let second = session.request("ping", json!({}));
    session.send(&json!([first, second])).await;
    let answers = messages(&session.line().await);
    assert_eq!(answers.len(), 2, "premise: both are answered");
    wrong.extend(cut_fault("in a batch", &answers[0].to_string(), &[CREDIT]));
    assert_eq!(wrong, Vec::<String>::new());
}

/// Row 32, an error: it repeats the protocol version it does not know. The
/// ordinary gateway shows that such an answer is too long.
#[tokio::test]
async fn a_long_error_is_cut_on_the_wire() {
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "v".repeat(100 * 1024),
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "row", "version": "0" },
    });
    let mut wrong = Vec::new();
    for (kind, host) in [
        (Kind::Ordinary, "error-any.demo.test"),
        (Kind::Demo, "error-own.demo.test"),
    ] {
        let (mut session, stub) = serve(kind, Era::Handshake, host, "{}").await;
        for arguments in [step(TOOL, "a"), json!({ "chain": [step(TOOL, "a")] })] {
            let mut call = execute(&arguments);
            call["_meta"] = meta.clone();
            let alone = session.ask("tools/call", call.clone()).await;
            let first = session.request("tools/call", call);
            let second = session.request("ping", json!({}));
            session.send(&json!([first, second])).await;
            let batch = messages(&session.line().await);
            assert_eq!(batch.len(), 2, "premise: both are answered");
            for (way, answer) in [("alone", &alone), ("in a batch", &batch[0])] {
                let size = answer.to_string().len();
                let error = &answer["error"];
                let cut = error["message"].to_string().contains(CUT);
                let demo = kind == Kind::Demo;
                let code = crate::protocol::era::UNSUPPORTED_PROTOCOL_VERSION;
                if error["code"] != code || (size <= LIMIT) != demo || cut != demo {
                    let code = &error["code"];
                    wrong.push(format!(
                        "{kind:?}, {arguments}, {way}: {code}, {size} bytes"
                    ));
                }
            }
        }
        assert_eq!(stub.count(), 0, "a refused call reached the service");
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// Row 32, the search: it holds no service's data, so it owes no credit.
#[tokio::test]
async fn a_long_search_result_is_cut_on_the_wire() {
    let names: Vec<String> = (0..25).map(|at| format!("demo_bird_{at}")).collect();
    let hosts: Vec<String> = (0..25).map(|at| format!("bird-{at}.demo.test")).collect();
    let words = format!("      id:\n        description: {}\n", "w".repeat(8 * 1024));
    let items: Vec<Item<'_>> = (names.iter().zip(&hosts))
        .map(|(name, host)| {
            let own = tool(host)
                .replacen("name: demo_item", &format!("name: {name}"), 1)
                .replacen("      id:\n", &words, 1);
            (name.as_str(), host.as_str(), own)
        })
        .collect();
    // Searching sends nothing; the server only lends its certificate.
    let (_stub, ca) = Stub::start_tls(Reply::json("{}"), &["search.demo.test"]).await;
    let mut session = start(Kind::Demo, Era::Handshake, &items, &[], &ca).await;
    let query = json!({ "query": "example catalogue", "limit": 25, "detail": "l2" });
    let call = json!({ "name": "gateway_search", "arguments": query });
    let line = session.ask_line("tools/call", call).await;
    assert_eq!(cut_fault("a search", &line, &[]), None);
}

/// Row 32, the edge: the longest answer that fits is left alone, and one
/// character more is cut.
#[tokio::test]
async fn the_limit_counts_bytes_on_the_line() {
    let (short, longer) = (
        edge("edge-a.demo.test", 1000).await.len(),
        edge("edge-b.demo.test", 1001).await.len(),
    );
    let most = 1000 + (LIMIT - short) / (longer - short);
    let line = edge("edge-c.demo.test", most).await;
    assert!(line.len() <= LIMIT && !line.contains(CUT), "{}", line.len());
    let line = edge("edge-d.demo.test", most + 1).await;
    assert_eq!(cut_fault("one more", &line, &[CREDIT]), None);
}

/// The names of `result`'s fields, and of its `_meta`'s, that no cut changes.
fn fields(answer: &Value) -> BTreeSet<String> {
    const CHANGED: [&str; 3] = ["content", "structuredContent", "isError"];
    let names = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default()
    };
    let result = &answer["result"];
    let own = names(result).into_iter();
    own.filter(|name| !CHANGED.contains(&name.as_str()))
        .chain(names(&result["_meta"]))
        .collect()
}

/// Row 33.
#[tokio::test]
async fn a_cut_answer_keeps_its_protocol_fields() {
    let long = body(200 * 1024);
    let mut wrong = Vec::new();
    for (era, plain, hosts) in [
        (
            Era::Handshake,
            "plain-old.demo.test",
            ["cut-old.demo.test", "whole-old.demo.test"],
        ),
        (
            Era::Modern,
            "plain-new.demo.test",
            ["cut-new.demo.test", "whole-new.demo.test"],
        ),
    ] {
        let call = execute(&step(TOOL, "a"));
        let (mut session, _stub) = serve(Kind::Ordinary, era, plain, &long).await;
        let uncut = session.ask("tools/call", call.clone()).await;
        assert!(uncut.to_string().len() > LIMIT, "premise: a long answer");
        assert_eq!(
            uncut["result"].get("resultType").is_some(),
            era == Era::Modern
        );
        for (host, notice) in hosts.into_iter().zip([CUT, REFUSED]) {
            let (stub, ca) = Stub::start_tls(Reply::json(&long), &[host]).await;
            let items: [Item<'_>; 1] = [(TOOL, host, tool(host))];
            let servers = [(host, stub.port)];
            let mut session = if notice == CUT {
                start(Kind::Demo, era, &items, &servers, &ca).await
            } else {
                start_marked(era, &items, &servers, &ca).await
            };
            let answer = session.ask("tools/call", call.clone()).await;
            let result = &answer["result"];
            if !text(&answer).contains(notice) {
                wrong.push(format!("{host}: no notice"));
            }
            if fields(&answer) != fields(&uncut)
                || result["resultType"] != uncut["result"]["resultType"]
            {
                wrong.push(format!("{host}: other fields {:?}", fields(&answer)));
            }
            if result.get("structuredContent").is_some() {
                wrong.push(format!("{host}: a structured part"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// Row 34.
#[tokio::test]
async fn the_first_part_is_the_service_s_data() {
    let long = body(200 * 1024);
    let single = step(TOOL, "a");
    let chain = json!({ "chain": [single] });
    for (host, arguments) in [
        ("first-single.demo.test", &single),
        ("first-chain.demo.test", &chain),
    ] {
        let (mut session, _stub) = serve(Kind::Demo, Era::Handshake, host, &long).await;
        let answer = session.ask("tools/call", execute(arguments)).await;
        assert!(
            answer["result"].get("structuredContent").is_none(),
            "{host}"
        );
        let text = text(&answer);
        let first = text.split_once("First part:\n").map(|(_, first)| first);
        let start: String = first.unwrap_or_default().chars().take(40).collect();
        assert!(start.contains("heron-first"), "{host}: begins {start:?}");
    }
}

/// Row 35.
#[tokio::test]
async fn an_unalterable_answer_is_refused_on_the_wire() {
    let single = step(TOOL, "a");
    let chain = json!({ "chain": [single] });
    for (host, arguments, len) in [
        ("marked-short.demo.test", &single, 10),
        ("marked-long.demo.test", &single, 200 * 1024),
        ("marked-chain.demo.test", &chain, 200 * 1024),
    ] {
        let (stub, ca) = Stub::start_tls(Reply::json(&body(len)), &[host]).await;
        let items: [Item<'_>; 1] = [(TOOL, host, tool(host))];
        let mut session = start_marked(Era::Handshake, &items, &[(host, stub.port)], &ca).await;
        let answer = session.ask("tools/call", execute(arguments)).await;
        let text = text(&answer);
        let (delivered, refused) = (text.contains("heron-first"), text.contains(REFUSED));
        let short = len == 10;
        assert_eq!((delivered, refused), (short, !short), "{host}");
    }
}

/// Row 36, control. The limit is one answer's, not a line's.
#[tokio::test]
async fn answers_within_the_limit_are_not_touched() {
    let hosts = ["fits-a.demo.test", "fits-b.demo.test"];
    let names = ["demo_a", "demo_b"];
    let mut seen = Vec::new();
    for (kind, prefix) in [(Kind::Demo, "own"), (Kind::Ordinary, "any")] {
        let hosts = hosts.map(|host| format!("{prefix}-{host}"));
        let known: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let (stub, ca) = Stub::start_tls(Reply::json(&body(27 * 1024)), &known).await;
        let items: Vec<Item<'_>> = (names.iter().zip(&known))
            .map(|(name, host)| {
                let own = tool(host).replacen("name: demo_item", &format!("name: {name}"), 1);
                (*name, *host, own)
            })
            .collect();
        let servers: Vec<(&str, u16)> = known.iter().map(|host| (*host, stub.port)).collect();
        let mut session = start(kind, Era::Handshake, &items, &servers, &ca).await;
        let batch = names.map(|name| session.request("tools/call", execute(&step(name, "a"))));
        session.send(&json!(batch)).await;
        let line = session.line().await;
        assert!(line.len() > LIMIT, "premise: {} bytes", line.len());
        let answers = messages(&line);
        assert!(answers.iter().all(|one| one.to_string().len() <= LIMIT));
        assert_eq!(stub.count(), 2);
        assert!(answers.iter().all(|one| text(one).contains("heron-first")));
        seen.push(answers.iter().map(untraced).collect::<Vec<_>>());
    }
    assert_eq!(
        seen[0], seen[1],
        "the demo's answers and an ordinary gateway's"
    );
}

/// The whole of `answer`, its text read as JSON, without the trace id: that
/// one is new in every answer, so it has to be there and is not compared.
fn untraced(answer: &Value) -> Value {
    let mut inner: Value = serde_json::from_str(&text(answer)).expect("the text is JSON");
    let trace = inner
        .as_object_mut()
        .expect("an object")
        .remove("_trace_id");
    let traced = trace.is_some_and(|id| id.as_str().is_some_and(|id| !id.is_empty()));
    assert!(traced, "no trace id: {answer}");
    let mut whole = answer.clone();
    whole["result"]["content"][0]["text"] = inner;
    whole
}
