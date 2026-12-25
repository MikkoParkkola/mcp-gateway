// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::*;

#[test]
fn only_a_tool_marked_read_only_with_no_arguments_is_safe() {
    let list = json!({"tools": [
        {"name": "a", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "b", "annotations": {"readOnlyHint": true}, "inputSchema": {"required": ["x"]}},
        {"name": "c", "inputSchema": {}},
        {"name": "d", "annotations": {"readOnlyHint": true, "destructiveHint": true}},
    ]});
    let safe: Vec<String> = offers(&list)
        .into_iter()
        .filter(|o| o.safe)
        .map(|o| o.name)
        .collect();
    assert_eq!(safe, ["a"]);
}

#[test]
fn an_answer_inside_an_answer_is_the_same_answer() {
    let old = json!({"content": [{"type": "text", "text": "42"}]});
    let inner = old.to_string();
    let new = json!({"content": [{"type": "text", "text": inner}]});
    assert!(alike(&old, &new));
    assert!(!alike(
        &old,
        &json!({"content": [{"type": "text", "text": "43"}]})
    ));
}

#[test]
fn a_gateway_that_offers_nothing_is_not_alike() {
    let mut a = Answers::default();
    assert!(a.alike(), "neither offers this person anything");
    a.only_there = vec!["files-read".to_owned()];
    assert!(!a.alike());
    a.offered_by_both = 1;
    assert!(a.alike(), "stricter is named, and is no failure");
    a.only_here = vec!["files:write".to_owned()];
    assert!(!a.alike());
}
