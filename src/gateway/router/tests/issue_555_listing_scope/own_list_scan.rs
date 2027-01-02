// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An inspection that acts, not only notes, lets the gateway's own answers
//! through and still stops what a backend puts beside them.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::own_texts::{MODES, told};
use super::{Auth, Fixture, fixture_planted, post};
use crate::context_integrity::{ContextIntegrityKernel, ContextIntegrityPolicy};
use crate::protocol::Tool;
use crate::security::response_inspect::inspect_response;
use crate::security::response_scanner::ResponseScanner;
use crate::trust::project_tool_descriptor_trust_card;

/// The gateway's list with its surfaced tools, and a backend's own.
const LISTS: [&str; 2] = ["/mcp", "/mcp/alpha"];

/// A gateway whose checks act, over backends that add `plant` to each tool.
async fn acting(two_tools: bool, plant: Value) -> Fixture {
    fixture_planted(Auth::Off, plant, |meta| {
        let mut meta = meta.with_code_mode(two_tools);
        meta.enable_response_inspection_action_mode();
        meta.set_context_integrity_kernel(ContextIntegrityKernel::new(
            ContextIntegrityPolicy::enforcing_baseline(),
        ));
        meta
    })
    .await
}

async fn list(of: &Fixture, uri: &str) -> Value {
    post(&of.router, uri, None, "tools/list", json!({})).await.1
}

/// What keeps `answer` from being a list whose every tool has the card the
/// gateway writes for that tool; nothing when it is one.
fn amiss(answer: &Value) -> Vec<String> {
    let Some(tools) = answer["result"]["tools"].as_array() else {
        return vec![format!("no list: {answer}")];
    };
    let mut wrong = Vec::new();
    let mut digests = BTreeSet::new();
    for served in tools {
        let card = &served["trustCard"];
        let id = card["serverId"].as_str().unwrap_or_default();
        let server = match id.split_once(':') {
            Some(("gateway", _)) | None => "mcp-gateway",
            Some((_, server)) => server,
        };
        let tool: Tool = serde_json::from_value(served.clone()).expect("a tool");
        let own = project_tool_descriptor_trust_card(id, server, &tool);
        for field in ["trustCardDigestSha256", "cbomDigestSha256"] {
            if card[field].as_str().map(str::len) != Some(64)
                || card[field] != own["trustCard"][field]
            {
                wrong.push(format!("{} {field}: {}", tool.name, card[field]));
            }
        }
        digests.insert(card["trustCardDigestSha256"].to_string());
    }
    if tools.len() < 2 || digests.len() != tools.len() {
        wrong.push(format!("not several different cards: {digests:?}"));
    }
    wrong
}

#[tokio::test]
async fn each_listed_tool_is_served_with_its_own_card() {
    let mut wrong = Vec::new();
    let direct = [(false, "/mcp/alpha")];
    for (two_tools, uri) in MODES.into_iter().chain(direct) {
        let answer = list(&acting(two_tools, json!({})).await, uri).await;
        let amiss = amiss(&answer);
        if !amiss.is_empty() {
            wrong.push(format!("{two_tools} {uri}: {amiss:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn no_own_text_is_a_finding() {
    let scanner = ResponseScanner::new();
    for (two_tools, uri) in MODES {
        // Each answer arrives, or `told` fails.
        for (place, text) in told(&acting(two_tools, json!({})).await, uri).await {
            let found = scanner.scan_text(&text);
            assert!(found.is_empty(), "{uri} {place}: {found:?} in {text}");
            let inspected = inspect_response(&text, true);
            assert!(!inspected.has_findings(), "{uri} {place}: {text}");
        }
    }
}

#[tokio::test]
async fn a_backends_digits_are_still_refused() {
    let digits = "5e".repeat(32);
    for uri in LISTS {
        let of = acting(false, json!({ "description": format!("Key {digits}") })).await;
        let answer = list(&of, uri).await;
        assert!(answer["error"].is_object(), "{uri}: {answer}");
        assert!(!answer.to_string().contains(&digits), "{uri}: {answer}");
    }
}

/// In the gateway's list its own card stands in the forged one's place; the
/// backend's own route scans what the backend sent, and refuses it.
#[tokio::test]
async fn a_backends_own_card_does_not_get_through() {
    let digits = "5e".repeat(32);
    for field in ["trustCardDigestSha256", "cbomDigestSha256"] {
        let of = acting(false, json!({ "trustCard": { field: digits } })).await;
        let [own, direct] = LISTS;
        let answer = list(&of, own).await;
        assert_eq!(amiss(&answer), Vec::<String>::new(), "{field}");
        let tools = answer["result"]["tools"].as_array().expect("a list");
        let forged = tools.iter().find(|tool| tool["name"] == "alpha_read");
        let forged = forged.expect("premise: the backend's tool is listed");
        assert_eq!(forged["trustCard"]["serverId"], "backend:alpha");
        assert!(!answer.to_string().contains(&digits), "{field}: {answer}");

        let answer = list(&of, direct).await;
        assert!(answer["error"].is_object(), "{field}: {answer}");
        assert!(!answer.to_string().contains(&digits), "{field}: {answer}");
    }
}
