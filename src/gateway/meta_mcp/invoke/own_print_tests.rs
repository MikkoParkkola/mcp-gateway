// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A block is read decoded only when it is, byte for byte, what the gateway
//! would print, and a reading is never used for a text it was not made from.

use serde_json::{Value, json};

use super::{PrintRead, own_print};

fn printed(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap()
}

#[test]
fn only_an_exact_printing_is_read() {
    for value in [
        json!({"rows": [1, 2.5, null, true], "note": "a \"quoted\"\nline, é"}),
        json!([]),
        json!("text"),
        json!(7),
    ] {
        let text = printed(&value);
        assert_eq!(own_print(&text), Some(value), "{text}");
        for other in [format!("{text}\n"), format!(" {text}"), format!("{text},")] {
            assert_eq!(own_print(&other), None, "{other}");
        }
    }
    // Valid JSON that prints otherwise: spacing, member order, an escape, a number.
    for other in [
        r#"{"a":1}"#,
        "{\n  \"b\": 1,\n  \"a\": 2\n}",
        r#""\u0061""#,
        "1e2",
    ] {
        assert_eq!(own_print(other), None, "{other}");
    }
    assert_eq!(own_print("plain words"), None);
}

#[test]
fn a_reading_answers_only_for_its_own_text() {
    let (one, two) = (printed(&json!({"a": 1})), printed(&json!({"a": 2})));
    let read = || Some(PrintRead::of(&one));
    assert_eq!(PrintRead::value_of(read(), &one), Some(json!({"a": 1})));
    assert_eq!(PrintRead::value_of(read(), &two), Some(json!({"a": 2})));
    assert_eq!(PrintRead::value_of(read(), "{}x"), None);
    assert!(PrintRead::of("{\"a\":1}").is_rewritten());
    assert!(!PrintRead::of(&one).is_rewritten());
}
