// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Long answers: cut with their credit kept, or refused whole. The path
//! through chains and caches is proved where the demo's command is.

use serde_json::{Value, json};

use super::answer::{MAX_MESSAGE_BYTES, Shorten, fit};

const CREDITS: &[&str] = &["Source: Example Catalogue, CC BY 4.0", "Source: Other"];

/// A finished answer that says `text`.
fn message(text: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": { "copy": text },
            "isError": false,
        },
    })
}

fn weight(message: &Value) -> usize {
    message.to_string().len()
}

fn text_of(message: &Value) -> &str {
    message["result"]["content"][0]["text"]
        .as_str()
        .expect("an answer with text")
}

/// A message of exactly `len` bytes; its text is there twice.
fn message_of(len: usize) -> Value {
    let rest = len - weight(&message(""));
    let mut whole = message(&"a".repeat(rest / 2));
    if rest % 2 == 1 {
        whole["jsonrpc"] = json!("2.0 ");
    }
    assert_eq!(weight(&whole), len, "premise");
    whole
}

/// Control, passes before the cut exists: what fits is not touched.
#[test]
fn an_answer_that_fits_is_unchanged() {
    for shorten in [Shorten::Allowed, Shorten::Forbidden] {
        for whole in [message("short"), message_of(64 * 1024)] {
            assert_eq!(fit(whole.clone(), CREDITS, shorten), whole);
        }
    }
}

#[test]
fn a_long_answer_is_cut_and_keeps_its_credit() {
    assert_eq!(MAX_MESSAGE_BYTES, 64 * 1024);
    let mut wrong = Vec::new();
    // One byte over; characters of four bytes at each offset the cut can meet;
    // and characters that take more room in JSON than in the text.
    let mut longs = vec![("one byte over", message_of(64 * 1024 + 1))];
    for lead in ["", "a", "aa", "aaa"] {
        let text = format!("{lead}{}", "\u{1F600}".repeat(50_000));
        longs.push(("four bytes each", message(&text)));
    }
    longs.push(("quotes", message(&"\"".repeat(200_000))));
    longs.push(("control characters", message(&"\u{1}".repeat(200_000))));
    for (case, long) in longs {
        let cut = fit(long.clone(), CREDITS, Shorten::Allowed);
        let text = text_of(&cut);
        let start: String = text_of(&long).chars().take(100).collect();
        let kept = weight(&cut) <= MAX_MESSAGE_BYTES
            && cut["id"] == long["id"]
            && text.starts_with("Answer cut: ")
            && text.contains(&start)
            && CREDITS.iter().all(|credit| text.contains(credit));
        if !kept {
            wrong.push(case);
        }
    }
    assert_eq!(wrong, Vec::<&str>::new());
}

/// Only the fields beside the text made it too long: no text is lost.
#[test]
fn a_short_text_is_kept_whole() {
    let mut long = message("storm warning");
    long["result"]["structuredContent"] = json!({ "rows": "a".repeat(MAX_MESSAGE_BYTES) });
    let cut = fit(long, CREDITS, Shorten::Allowed);
    assert!(weight(&cut) <= MAX_MESSAGE_BYTES);
    let text = text_of(&cut);
    assert!(text.ends_with("First part:\nstorm warning"), "{text}");
}

/// A credit is never shortened, so credits over the limit refuse the answer.
#[test]
fn credits_that_do_not_fit_refuse_the_answer() {
    let credit = "c".repeat(MAX_MESSAGE_BYTES);
    let long = message(&"storm warning ".repeat(10_000));
    let refused = fit(long, &[&credit], Shorten::Allowed);
    assert!(weight(&refused) <= MAX_MESSAGE_BYTES);
    assert_eq!(refused["result"]["isError"], true);
    let text = refused.to_string();
    assert!(!text.contains("storm") && !text.contains("ccc"), "{text}");
}

/// Row 32, an error: the gateway repeats a protocol version it does not know in
/// full, for every method. The client still gets an error with its code.
#[test]
fn a_long_error_stays_one_failed_answer() {
    let id = crate::protocol::RequestId::Number(7);
    let version = "m".repeat(100 * 1024);
    let repeated =
        crate::protocol::modern_refusal::unsupported_version_error(Some(id), &version, true)
            .to_value_lossy();
    let wide = "\u{1F600}".repeat(50_000);
    let error = json!({ "code": -32602, "message": wide, "data": { "copy": wide } });
    let wide = json!({ "jsonrpc": "2.0", "id": 7, "error": error });
    for long in [repeated, wide] {
        assert!(weight(&long) > MAX_MESSAGE_BYTES, "premise: it is long");
        for shorten in [Shorten::Allowed, Shorten::Forbidden] {
            let short = fit(long.clone(), CREDITS, shorten);
            assert!(weight(&short) <= MAX_MESSAGE_BYTES, "{}", weight(&short));
            assert_eq!(short["id"], 7);
            assert_eq!(short["error"]["code"], long["error"]["code"]);
            assert!(short["error"]["message"].is_string());
            assert!(short.get("result").is_none() && short["error"].get("data").is_none());
        }
        let start: String = (long["error"]["message"].as_str().expect("a text").chars())
            .take(10)
            .collect();
        let cut = fit(long, CREDITS, Shorten::Allowed)["error"]["message"].to_string();
        assert!(cut.contains(&start), "the text's start is kept");
    }
}

#[test]
fn an_unalterable_answer_is_refused_not_cut() {
    let long = message(&"storm warning ".repeat(10_000));
    let refused = fit(long, CREDITS, Shorten::Forbidden);
    assert!(weight(&refused) <= MAX_MESSAGE_BYTES);
    assert_eq!(refused["id"], 7);
    assert_eq!(refused["result"]["isError"], true);
    assert!(!refused.to_string().contains("storm"), "{refused}");
}
