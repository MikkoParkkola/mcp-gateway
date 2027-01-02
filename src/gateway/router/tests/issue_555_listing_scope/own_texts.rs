// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the gateway itself tells an AI (its start text, guides and prompts)
//! names only tools that the same session is shown, with inputs they take.

use std::collections::{BTreeMap, BTreeSet};

use super::guide::init;
use super::{Auth, Fixture, fixture_with, post};
use serde_json::{Value, json};

const BY_ADDRESS: &str = "/mcp?codemode=search_and_execute";

/// The three ways to a mode: the plain gateway, its setting, the address.
pub(super) const MODES: [(bool, &str); 3] = [(false, "/mcp"), (true, "/mcp"), (false, BY_ADDRESS)];

/// What an operator may have left of the meta-tools; nothing named is all.
const LEFT: [&[&str]; 5] = [
    &[],
    &["gateway_search_tools", "gateway_search"],
    &["gateway_invoke", "gateway_execute"],
    &["gateway_list_tools", "gateway_execute"],
    &["gateway_list_servers", "gateway_search"],
];

async fn gateway(two_tools: bool, left: &[&str]) -> Fixture {
    let left: Vec<String> = left.iter().map(ToString::to_string).collect();
    fixture_with(Auth::Off, |meta| {
        meta.with_code_mode(two_tools)
            .with_exposed_meta_tools(&left)
    })
    .await
}

async fn result(of: &Fixture, uri: &str, method: &str, params: Value) -> Value {
    let (_, mut answer) = post(&of.router, uri, None, method, params).await;
    assert!(answer["result"].is_object(), "premise: {method}: {answer}");
    answer["result"].take()
}

/// The session's tools, each with the inputs it takes.
async fn shown(of: &Fixture, uri: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut all = BTreeMap::new();
    let list = result(of, uri, "tools/list", json!({})).await;
    for tool in list["tools"].as_array().into_iter().flatten() {
        let inputs = tool["inputSchema"]["properties"].as_object();
        let inputs = inputs.into_iter().flat_map(|inputs| inputs.keys().cloned());
        let name = tool["name"].as_str().unwrap_or_default();
        all.insert(name.to_owned(), inputs.collect());
    }
    assert!(!all.is_empty(), "premise: {uri} shows a tool");
    all
}

/// Every text the gateway writes itself, as its answer holds it.
pub(super) async fn told(of: &Fixture, uri: &str) -> Vec<(&'static str, String)> {
    let guide = |name| json!({ "uri": format!("gateway://guides/{name}") });
    let prompt = |name| json!({ "name": format!("gateway/gateway-{name}"), "arguments": {} });
    let mut all = Vec::new();
    for (place, method, params, at) in [
        ("start", "initialize", init(), "/instructions"),
        (
            "quickstart",
            "resources/read",
            guide("quickstart"),
            "/contents/0/text",
        ),
        (
            "routing",
            "resources/read",
            guide("routing"),
            "/contents/0/text",
        ),
        (
            "discover",
            "prompts/get",
            prompt("discover"),
            "/messages/0/content/text",
        ),
        (
            "compose",
            "prompts/get",
            prompt("compose"),
            "/messages/0/content/text",
        ),
        ("guides' list", "resources/list", json!({}), "/resources"),
        ("prompts' list", "prompts/list", json!({}), "/prompts"),
    ] {
        let answer = result(of, uri, method, params).await;
        let text = match answer.pointer(at) {
            Some(Value::String(text)) => text.clone(),
            // A whole list, so each description in it is read.
            Some(Value::Array(list)) if !list.is_empty() => Value::from(list.clone()).to_string(),
            _ => panic!("premise: {place}: {answer}"),
        };
        all.push((place, text));
    }
    all
}

/// Each meta-tool in `text`, with the inputs of the call shown there.
fn named(text: &str) -> Vec<(&str, Vec<&str>)> {
    let outside = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
    let mut all = Vec::new();
    for (at, _) in text.match_indices("gateway_") {
        let (name, after) =
            text[at..].split_at(text[at..].find(outside).unwrap_or(text.len() - at));
        let call = after
            .strip_prefix('(')
            .and_then(|call| call.split_once(')'));
        let inputs = call.into_iter().flat_map(|(inputs, _)| inputs.split(','));
        let inputs = inputs.filter_map(|input| Some(input.split_once('=')?.0.trim()));
        all.push((name, inputs.collect()));
    }
    all
}

#[tokio::test]
async fn own_texts_name_only_the_tools_of_the_session() {
    let mut wrong = BTreeSet::new();
    for (two_tools, uri) in MODES {
        for left in LEFT {
            let of = gateway(two_tools, left).await;
            let shown = shown(&of, uri).await;
            for (place, text) in told(&of, uri).await {
                // Each of the two tools is explained, also without the other.
                for own in ["gateway_search", "gateway_execute"] {
                    let explained = named(&text).iter().any(|(name, _)| *name == own);
                    if place == "quickstart" && shown.contains_key(own) && !explained {
                        wrong.insert(format!("{uri} {left:?}: {own} is not explained"));
                    }
                }
                // Only this search answers with the hints on chains.
                let hints = shown.contains_key("gateway_search_tools");
                if place == "compose" && text.contains("chain") != hints {
                    wrong.insert(format!("{uri} {left:?}: chains, and hints: {hints}"));
                }
                for (name, inputs) in named(&text) {
                    let taken = shown.get(name);
                    let bad = |input: &&str| !taken.is_some_and(|taken| taken.contains(*input));
                    if taken.is_none() || inputs.iter().any(bad) {
                        let case = (two_tools, uri, left, place, name, inputs);
                        wrong.insert(format!("{case:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "not the session's tools: {wrong:#?}");
}

#[tokio::test]
async fn the_start_text_shows_how_to_search_and_call_in_each_mode() {
    for (two_tools, uri) in MODES {
        let parts = if two_tools || uri == BY_ADDRESS {
            ["gateway_search(", "gateway_execute(", "caps:cap_open"]
        } else {
            ["gateway_search_tools(", "gateway_invoke(", "caps/cap_open"]
        };
        let of = gateway(two_tools, &[]).await;
        let told = told(&of, uri).await;
        for part in parts {
            let text = &told[0].1;
            assert!(text.contains(part), "{uri}: no {part} in {text}");
        }
        // The quickstart guide shows the same two steps.
        for part in &parts[..2] {
            let text = &told[1].1;
            assert!(text.contains(part), "{uri}: no {part} in {text}");
        }
    }
}
