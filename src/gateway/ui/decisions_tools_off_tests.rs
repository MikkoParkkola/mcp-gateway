// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A changed item says its tool is off only while the catalogue serves nothing
//! from that file. A record by itself refuses no call: a call is dispatched
//! from the catalogue, and nothing on that path reads the records.

use super::lock::{Bench, CHANGED, of_kind};
use super::*;
use crate::capability::CapabilityExecutionContext;

/// What the loopback stub answers every request with.
const STUB_ANSWER: &str = "answered by the loopback stub";

/// A server on 127.0.0.1 that answers every request with [`STUB_ANSWER`]:
/// no name to look up and nothing leaves the machine. Its port.
async fn stub() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let port = listener.local_addr().expect("its address").port();
    tokio::spawn(async move {
        let app = axum::Router::new()
            .fallback(|| async { axum::Json(serde_json::json!({ "answer": STUB_ANSWER })) });
        axum::serve(listener, app).await.expect("the stub serves");
    });
    port
}

/// A capability named `served` whose calls go to the stub on `port`.
fn stubbed(description: &str, port: u16) -> String {
    format!(
        "name: served\ndescription: {description}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: http://127.0.0.1:{port}\n      path: /k\n"
    )
}

/// The changed item once the list holds one, and the only one.
async fn changed_item(bench: &Bench) -> Value {
    let body = bench.listed(CHANGED).await;
    let items = of_kind(&body, CHANGED);
    assert_eq!(items.len(), 1, "{body}");
    items[0].clone()
}

/// What a real call of `served` got back.
#[derive(Debug, PartialEq, Eq)]
enum Call {
    /// The stub's answer: the catalogue dispatched it.
    Answered,
    /// The catalogue's refusal: no capability of that name is served.
    NotFound,
}

async fn call(bench: &Bench) -> Call {
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let reply = bench
        .backend
        .call_tool_with_context("served", serde_json::json!({}), context)
        .await;
    match reply {
        Ok(result) => {
            let text = serde_json::to_string(&result.content).expect("content");
            assert!(
                !result.is_error && text.contains(STUB_ANSWER),
                "dispatched, but not the stub's answer: {text}"
            );
            Call::Answered
        }
        Err(e) => {
            let why = e.to_string();
            assert_eq!(
                why, "Configuration error: Capability not found: served",
                "refused some other way"
            );
            Call::NotFound
        }
    }
}

/// A scan under a lock in force records an edit and unloads nothing: the
/// approved definition still answers calls, so the item does not say it is
/// off.
#[tokio::test]
async fn a_changed_item_whose_tool_is_still_served_does_not_say_it_is_off() {
    let port = stub().await;
    let extra = [("s.yaml", stubbed("the approved one", port))];
    let bench = Bench::start(&extra, &[("s.yaml", "served")]).await;
    std::fs::write(bench.file("s.yaml"), stubbed("edited", port)).expect("edit");
    bench.backend.detect_rug_pulls().await;
    assert_eq!(call(&bench).await, Call::Answered, "a call still answers");
    let item = changed_item(&bench).await;
    assert_eq!(item["tools_off"], 0, "{item}");
    assert_eq!(item.get("off_since"), Some(&Value::Null), "{item}");
}

/// The reload holds the edit back and makes the first record of it (no scan
/// ran before): nothing is served from the file, a call is refused, and the
/// item says its tool is off since the change was seen.
#[tokio::test]
async fn a_changed_item_whose_tool_is_held_back_says_it_is_off() {
    let port = stub().await;
    let extra = [("s.yaml", stubbed("the approved one", port))];
    let bench = Bench::start(&extra, &[("s.yaml", "served")]).await;
    assert_eq!(call(&bench).await, Call::Answered, "served before the edit");
    assert!(
        bench.backend.rug_pull_records().is_empty(),
        "no record before the edit"
    );
    std::fs::write(bench.file("s.yaml"), stubbed("edited", port)).expect("edit");
    bench.backend.reload().await.expect("reloads");
    assert_eq!(call(&bench).await, Call::NotFound, "a call is refused");
    let item = changed_item(&bench).await;
    assert_eq!(item["tools_off"], 1, "{item}");
    assert_eq!(item["off_since"], item["observed_at"], "{item}");
}

/// Another approved file serves the same tool name while the changed file is
/// held back: the name still answers, but nothing is served from the changed
/// file, so its item says off.
#[tokio::test]
async fn a_changed_item_says_off_while_another_file_serves_the_same_name() {
    let port = stub().await;
    let extra = [
        ("s.yaml", stubbed("the approved one", port)),
        ("t.yaml", stubbed("the twin", port)),
    ];
    let bench = Bench::start(&extra, &[("s.yaml", "served"), ("t.yaml", "served")]).await;
    std::fs::write(bench.file("s.yaml"), stubbed("edited", port)).expect("edit");
    bench.backend.reload().await.expect("reloads");
    // The name answers from t.yaml, the file not edited.
    let twin = bench.backend.get("served").map(|cap| cap.description);
    assert_eq!(twin.as_deref(), Some("the twin"));
    assert_eq!(call(&bench).await, Call::Answered);
    let item = changed_item(&bench).await;
    assert_eq!(item["tools_off"], 1, "{item}");
    assert_eq!(item["off_since"], item["observed_at"], "{item}");
}
