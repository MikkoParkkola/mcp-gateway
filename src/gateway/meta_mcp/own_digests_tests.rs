// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use serde_json::json;

use super::*;

fn list(digests: [&str; 2]) -> Value {
    let [card, cbom] = digests;
    let card = json!({ "trustCardDigestSha256": card, "cbomDigestSha256": cbom, "toolName": "t" });
    json!({ "tools": [{ "name": "a" }, { "name": "t", "trustCard": card }] })
}

#[test]
fn digests_are_taken_and_put_back_in_place() {
    let (one, two) = ("5e".repeat(32), "0a".repeat(32));
    let whole = list([&one, &two]);
    let mut result = whole.clone();
    let own = OwnDigests::take(Some(&mut result));
    assert_eq!(result, list(["", ""]), "only the digests are kept back");
    own.put_back(Some(&mut result));
    assert_eq!(result, whole);
}

#[test]
fn a_value_of_another_form_stays_for_the_scan() {
    for other in [
        "5E".repeat(32),
        "5e".repeat(31),
        format!("{} ", "5e".repeat(32)),
    ] {
        let whole = list([&other, "pending"]);
        let mut result = whole.clone();
        assert!(OwnDigests::take(Some(&mut result)).taken.is_empty());
        assert_eq!(result, whole);
    }
    // Nor is the same field taken anywhere but in a listed tool's card.
    let mut result = json!({ "trustCard": { "cbomDigestSha256": "5e".repeat(32) } });
    assert!(OwnDigests::take(Some(&mut result)).taken.is_empty());
}

#[test]
fn another_list_or_none_gets_nothing_back() {
    let digest = "5e".repeat(32);
    let taken = || {
        let mut result = list([&digest, &digest]);
        result["tools"][0] = result["tools"][1].clone();
        let own = OwnDigests::take(Some(&mut result));
        assert_eq!(own.taken.len(), 4, "premise: both cards held digests");
        (own, result)
    };
    // One tool fewer, and still a card at the first remembered place.
    let (own, mut shorter) = taken();
    shorter["tools"].as_array_mut().expect("a list").pop();
    let left = shorter.clone();
    own.put_back(Some(&mut shorter));
    assert_eq!(shorter, left);
    // A refused list has no result, or one without tools.
    taken().0.put_back(None);
    let mut refused = json!({});
    taken().0.put_back(Some(&mut refused));
    assert_eq!(refused, json!({}));
}
