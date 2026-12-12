// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! One HTTP attempt's onward trace pair: strip, rewrite, strict parse.

use super::{Onward, onward_with, valid_tracestate};
use serde_json::{Value, json};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT: &str = "00f067aa0ba902b7";
const SPAN: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const SPAN_HEX: &str = "1122334455667788";

fn traceparent(flags: &str) -> String {
    format!("00-{TRACE}-{PARENT}-{flags}")
}

fn params(meta: Value) -> Value {
    let mut params = json!({ "name": "t", "arguments": {} });
    params["_meta"] = meta;
    params
}

fn run(meta: Value) -> (Option<Value>, Option<Onward>) {
    onward_with(Some(&params(meta)), || SPAN)
}

#[test]
fn a_valid_parent_gets_the_same_trace_id_and_a_new_span_id() {
    let (sent, pair) = run(json!({ "traceparent": traceparent("01") }));
    let pair = pair.expect("a valid parent is carried onward");
    assert_eq!(pair.traceparent, format!("00-{TRACE}-{SPAN_HEX}-01"));
    let sent = sent.expect("the params are rewritten");
    assert_eq!(sent["_meta"]["traceparent"], json!(pair.traceparent));
}

#[test]
fn strip_removes_all_three_keys_and_keeps_siblings() {
    let (sent, pair) = run(json!({
        "traceparent": "00-zz-bad-01",
        "tracestate": "vendor=opaque",
        "baggage": "userId=alice",
        "progressToken": 7,
    }));
    assert_eq!(pair, None, "a malformed parent is never carried");
    let sent = sent.expect("trace keys were present, so the params change");
    let meta = &sent["_meta"];
    for key in ["traceparent", "tracestate", "baggage"] {
        assert!(meta.get(key).is_none(), "{key} survived: {meta}");
    }
    assert_eq!(meta["progressToken"], json!(7));
}

#[test]
fn a_valid_parent_keeps_sibling_meta_keys() {
    let (sent, _) = run(json!({
        "traceparent": traceparent("01"),
        "baggage": "k=v",
        "progressToken": "tok",
        "protocolVersion": "2026-07-28",
        "clientCapabilities": {},
    }));
    let meta = sent.expect("rewritten")["_meta"].clone();
    assert_eq!(meta["progressToken"], json!("tok"));
    assert_eq!(meta["protocolVersion"], json!("2026-07-28"));
    assert_eq!(meta["clientCapabilities"], json!({}));
    assert!(meta.get("baggage").is_none(), "{meta}");
}

#[test]
fn strip_never_mutates_its_input() {
    let input = params(json!({ "traceparent": traceparent("01"), "baggage": "k=v" }));
    let before = input.clone();
    let _ = onward_with(Some(&input), || SPAN);
    assert_eq!(input, before);
}

#[test]
fn only_baggage_removes_meta_when_nothing_else_is_left() {
    let (sent, pair) = run(json!({ "baggage": "k=v" }));
    assert_eq!(pair, None);
    let sent = sent.expect("baggage was stripped");
    assert!(sent.get("_meta").is_none(), "{sent}");
    assert_eq!(sent["name"], json!("t"));
}

#[test]
fn no_trace_keys_leaves_the_params_alone() {
    assert_eq!(run(json!({ "progressToken": 1 })), (None, None));
    assert_eq!(onward_with(None, || SPAN), (None, None));
}

#[test]
fn an_all_zero_span_id_is_redrawn() {
    let mut draws = vec![SPAN, [0u8; 8]];
    let p = params(json!({ "traceparent": traceparent("01") }));
    let (_, pair) = onward_with(Some(&p), || draws.pop().expect("a second draw"));
    assert_eq!(
        pair.expect("carried").traceparent,
        format!("00-{TRACE}-{SPAN_HEX}-01")
    );
}

#[test]
fn version_00_with_an_extra_field_is_malformed() {
    let (_, pair) = run(json!({ "traceparent": format!("{}-extra", traceparent("01")) }));
    assert_eq!(pair, None);
}

#[test]
fn a_higher_version_is_read_by_prefix_and_emitted_as_00() {
    let five = format!("01-{TRACE}-{PARENT}-01-extra");
    let (_, pair) = run(json!({ "traceparent": five }));
    assert_eq!(
        pair.expect("a higher version parses").traceparent,
        format!("00-{TRACE}-{SPAN_HEX}-01")
    );
}

#[test]
fn reserved_flag_bits_are_cleared_and_sampled_kept() {
    for (inbound, onward) in [("ff", "01"), ("fe", "00"), ("01", "01"), ("00", "00")] {
        let (_, pair) = run(json!({ "traceparent": traceparent(inbound) }));
        assert_eq!(
            pair.expect("carried").traceparent,
            format!("00-{TRACE}-{SPAN_HEX}-{onward}"),
            "flags {inbound}"
        );
    }
}

#[test]
fn a_valid_tracestate_travels_with_its_parent() {
    let (sent, pair) = run(json!({
        "traceparent": traceparent("01"),
        "tracestate": "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7",
    }));
    let pair = pair.expect("carried");
    let state = "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7";
    assert_eq!(pair.tracestate.as_deref(), Some(state));
    assert_eq!(
        sent.expect("rewritten")["_meta"]["tracestate"],
        json!(state)
    );
}

#[test]
fn an_invalid_tracestate_is_dropped_and_the_parent_kept() {
    for state in ["a=1,a=2", "a=b=c", "Upper=1", "=1", "a=", "a=1 "] {
        let (sent, pair) = run(json!({ "traceparent": traceparent("01"), "tracestate": state }));
        let pair = pair.expect("the parent survives");
        assert_eq!(pair.tracestate, None, "{state:?} was relayed");
        assert!(
            sent.expect("rewritten")["_meta"]
                .get("tracestate")
                .is_none(),
            "{state:?} in _meta"
        );
    }
}

#[test]
fn ows_only_end_members_are_trimmed_once_for_header_and_meta() {
    // An HTTP header value loses its leading and trailing OWS on the wire, so
    // `_meta` must carry the same trimmed string the header does.
    for (state, sent) in [
        ("a=1, ", "a=1,"),
        ("a=1,\t", "a=1,"),
        (" ,a=1", ",a=1"),
        ("\t,a=1, \t", ",a=1,"),
    ] {
        let (meta, pair) = run(json!({ "traceparent": traceparent("01"), "tracestate": state }));
        let pair = pair.expect("the parent survives");
        assert_eq!(pair.tracestate.as_deref(), Some(sent), "{state:?}");
        assert_eq!(
            meta.expect("rewritten")["_meta"]["tracestate"],
            json!(sent),
            "{state:?}"
        );
    }
}

#[test]
fn tracestate_grammar_accepts_ows_tenants_and_empty_members() {
    for state in [
        "a=1",
        "a=1,\tb=2",
        "a=1 , b=2",
        "a=1,,b=2",
        "tenant@sys=v",
        "k_-*/9=x y",
    ] {
        assert!(valid_tracestate(state), "{state:?} refused");
    }
}

#[test]
fn tracestate_over_32_members_or_512_bytes_is_refused() {
    let members: Vec<String> = (0..33).map(|i| format!("k{i}=v")).collect();
    assert!(!valid_tracestate(&members.join(",")));
    assert!(valid_tracestate(&members[..32].join(",")));
    // Two members of the grammar's longest value (256): 512 bytes exactly.
    let at_limit = format!("a={},b={}", "x".repeat(254), "x".repeat(253));
    assert_eq!(at_limit.len(), 512);
    assert!(valid_tracestate(&at_limit), "512 bytes is kept");
    let over = format!("a={},b={}", "x".repeat(254), "x".repeat(254));
    assert!(!valid_tracestate(&over), "513 bytes is dropped whole");
    assert!(!valid_tracestate(&format!("a={}", "x".repeat(257))));
}

#[test]
fn empty_members_count_toward_the_32_member_limit() {
    // 30 real members and 3 empty ones: 33 list-members, short, unique keys.
    let real: Vec<String> = (0..30).map(|i| format!("k{i}=v")).collect();
    let over = format!("{},,,", real.join(","));
    assert!(!valid_tracestate(&over), "33 members with empties relayed");
    let at_limit = format!("{},,", real.join(","));
    assert!(valid_tracestate(&at_limit), "32 with empties refused");
}

#[test]
fn a_version_00_parent_not_exactly_55_bytes_is_malformed() {
    for raw in [
        format!("{}-", traceparent("01")),
        format!("{}-{}", traceparent("01"), "a".repeat(10_000)),
    ] {
        let (_, pair) = run(json!({ "traceparent": raw }));
        assert_eq!(pair, None, "{} bytes accepted", raw.len());
    }
}
