// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An inspection that acts, not only notes, lets the gateway's own answers
//! through and still stops what a backend puts beside them.

use serde_json::{Value, json};

use super::own_texts::{MODES, told};
use super::{Auth, Fixture, fixture_planted, post};
use crate::context_integrity::{ContextIntegrityKernel, ContextIntegrityPolicy};
use crate::security::response_inspect::inspect_response;
use crate::security::response_scanner::ResponseScanner;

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

#[tokio::test]
async fn the_own_tool_list_is_served_with_its_cards() {
    let mut wrong = Vec::new();
    let direct = [(false, "/mcp/alpha")];
    for (two_tools, uri) in MODES.into_iter().chain(direct) {
        let answer = list(&acting(two_tools, json!({})).await, uri).await;
        let tools = answer["result"]["tools"].as_array();
        let whole = tools.is_some_and(|tools| {
            let digest = |tool: &Value, field: &str| {
                let digest = tool["trustCard"][field].as_str();
                digest.is_some_and(|digest| digest.len() == 64)
            };
            !tools.is_empty()
                && tools.iter().all(|tool| {
                    digest(tool, "trustCardDigestSha256") && digest(tool, "cbomDigestSha256")
                })
        });
        if !whole {
            wrong.push(format!("{two_tools} {uri}: {answer}"));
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

#[tokio::test]
async fn a_backends_own_card_does_not_get_through() {
    let digits = "5e".repeat(32);
    for field in ["trustCardDigestSha256", "cbomDigestSha256"] {
        for uri in LISTS {
            let of = acting(false, json!({ "trustCard": { field: digits } })).await;
            let answer = list(&of, uri).await;
            assert!(!answer.to_string().contains(&digits), "{uri}: {answer}");
        }
    }
}
