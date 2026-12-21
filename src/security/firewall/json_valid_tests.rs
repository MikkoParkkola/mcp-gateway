// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! STREAM.2 (MIK-8774): [`check`] accepts exactly what
//! `serde_json::from_str::<Value>` accepts, row by row, and flags the
//! raw-value token instead of following it.

use super::*;
use serde_json::Value;

fn esc(hex: &str) -> String {
    format!("{}u{hex}", '\\')
}

fn agrees(text: &str) {
    let value = serde_json::from_str::<Value>(text);
    let walkable = walkable(text);
    assert_eq!(walkable.is_some(), value.is_ok(), "{text}: {value:?}");
    if let (Some(walkable), Ok(value)) = (walkable, value) {
        let gate = value.is_object() || value.is_array() || value.is_string();
        assert_eq!(walkable, gate, "{text}");
    }
}

#[test]
fn v1_agrees_with_value() {
    let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    let rows = [
        format!(r#"["{}"]"#, esc("d800")),
        format!(r#"["{}"]"#, esc("dc00")),
        format!(r#"["{}{}"]"#, esc("dc00"), esc("d800")),
        format!(r#"["{}{}"]"#, esc("d83d"), esc("de00")),
        format!(r#"["{}x"]"#, esc("d83d")),
        "[1e400]".to_owned(),
        "[-1e400]".to_owned(),
        "[1e-400]".to_owned(),
        "[18446744073709551615]".to_owned(),
        "[18446744073709551616]".to_owned(),
        "[-9223372036854775808]".to_owned(),
        "[-9223372036854775809]".to_owned(),
        "[01]".to_owned(),
        "[1.]".to_owned(),
        "[tru]".to_owned(),
        "[1,]".to_owned(),
        "[1] x".to_owned(),
        "[1] ".to_owned(),
        "\"tab\tin\"".to_owned(),
        r#"["esc\"aped\n"]"#.to_owned(),
        r#"{"a":1,"a":2}"#.to_owned(),
        r#"{"a" 1}"#.to_owned(),
        "{1:2}".to_owned(),
        String::new(),
        "  ".to_owned(),
        "3".to_owned(),
        "null".to_owned(),
        r#""s""#.to_owned(),
        nested(127),
        nested(128),
        nested(129),
    ];
    for row in rows {
        agrees(&row);
    }
}

/// The raw-value token is read as `Value` reads it: the member's string is
/// a nested document that stands for the object, and nothing may follow it.
#[test]
fn v2_the_raw_value_token_agrees_with_value() {
    let token = "$serde_json::private::RawValue";
    let disagree = [
        format!(r#"{{"{token}":"[1]"}}"#),
        format!(r#"{{"{token}":"3"}}"#),
        format!(r#"{{"{token}":"\"s\""}}"#),
        format!(r#"{{"{token}":null}}"#),
        format!(r#"{{"{token}":"[1"}}"#),
        format!(r#"{{"{token}":"[1]","b":1}}"#),
        format!(r#"[[{{"{token}":"{{}}"}}]]"#),
        format!(r#"{{"{token}":"{{\"{token}\":\"[2]\"}}"}}"#),
        format!(
            r#"{{"$serde_json::private::Raw{}alue":"[1]"}}"#,
            esc("0056")
        ),
        format!(r#"{{"a":1,"{token}":"[1]"}}"#),
        // The nested document may not be padded with whitespace.
        format!(r#"{{"{token}":" [1]"}}"#),
        format!(r#"{{"{token}":"[1] "}}"#),
        format!(r#"{{"{token}":"\n[1]"}}"#),
        format!(r#"{{"{token}":"[1]\t"}}"#),
        format!(r#"{{"{token}":"\r3"}}"#),
        // The nested document may not lead any object with the token, at any
        // depth and in any spelling; as a later key it is a plain key.
        format!(r#"{{"{token}":"[{{\"{token}\":\"1\"}}]"}}"#),
        format!(r#"{{"{token}":"{{\"\\u0024serde_json::private::RawValue\":\"1\"}}"}}"#),
        format!(r#"{{"{token}":"{{\"a\":1,\"{token}\":\"2\"}}"}}"#),
    ]
    .into_iter()
    .filter(|text| std::panic::catch_unwind(|| agrees(text)).is_err())
    .collect::<Vec<_>>();
    assert!(disagree.is_empty(), "rows that disagree: {disagree:#?}");
}

/// RUSTSEC-2026-0650's payload: each raw-value layer restarted the depth
/// count, so enough layers overflowed the stack. Both reads now refuse the
/// second layer, so 400 layers end in an error, not a crash.
#[test]
fn v3_stacked_raw_value_layers_are_refused_without_overflow() {
    let payload = |layers: usize| {
        let mut nested = "1".to_owned();
        for _ in 0..layers {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', &esc("005c"))
                .replace('"', &esc("0022"));
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        nested
    };
    agrees(&payload(1));
    for layers in [2, 400] {
        let text = payload(layers);
        agrees(&text);
        assert_eq!(walkable(&text), None, "{layers} layers");
    }
}
