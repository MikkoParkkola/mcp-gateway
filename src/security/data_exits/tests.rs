// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the pure crate cannot test: the files around the rule.

use serde_json::{Value, json};

use super::core::{Call, Marks, Source};
use super::{DataExits, DataExitsConfig, who};

fn config(more: &Value) -> DataExitsConfig {
    let mut all = json!({"mode": "enforce", "labels": [
        {"tools": "w:inbox", "returns": ["outside", "private"]},
        {"tools": "w:send", "returns": [], "to": {"to": "email"}},
    ]});
    for (key, value) in more.as_object().cloned().unwrap_or_default() {
        all[key] = value;
    }
    serde_json::from_value(all).unwrap()
}

fn call<'a>(tool: &'a str, arguments: &'a Value) -> Call<'a> {
    Call {
        source: Source::Server,
        server: "w",
        tool,
        arguments,
        outside_already: false,
    }
}

#[test]
fn marks_survive_a_restart_and_name_nobody() {
    let folder = tempfile::tempdir().unwrap();
    let ann = who(&["key:ann".to_owned()], None);
    let (none, mail) = (json!({}), json!({"to": "x@else.test"}));
    let exits = DataExits::start(&config(&Value::Null), folder.path()).unwrap();
    exits.admit(&ann, &call("inbox", &none)).unwrap();
    drop(exits);
    let kept = std::fs::read_to_string(folder.path().join("data-exits.json")).unwrap();
    assert!(!kept.contains("ann") && !kept.contains("inbox"), "{kept}");
    let exits = DataExits::start(&config(&Value::Null), folder.path()).unwrap();
    assert!(exits.admit(&ann, &call("send", &mail)).is_err());
    let bob = who(&["key:bob".to_owned()], None);
    assert!(exits.admit(&bob, &call("send", &mail)).is_ok());
}

#[test]
fn marks_that_cannot_be_read_back_are_assumed_to_be_the_worst() {
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("data-exits.json"), "{\"callers\": 3").unwrap();
    let exits = DataExits::start(&config(&Value::Null), folder.path()).unwrap();
    assert_eq!(exits.marks(&who(&[], None)), Marks::UNKNOWN);
}

#[test]
fn the_users_own_prompt_vouches_for_exact_destinations_only() {
    let folder = tempfile::tempdir().unwrap();
    let named = folder.path().join("named.txt");
    let more = json!({"user_named_file": named.to_str().unwrap()});
    let exits = DataExits::start(&config(&more), folder.path()).unwrap();
    let ann = who(&["key:ann".to_owned()], None);
    let (none, mail) = (json!({}), json!({"to": "x@else.test"}));
    let other = json!({"to": "y@else.test"});
    exits.admit(&ann, &call("inbox", &none)).unwrap();
    assert!(exits.admit(&ann, &call("send", &mail)).is_err());
    std::fs::write(&named, "email:*@else.test\nemail:x@else.test\nnonsense\n").unwrap();
    assert!(exits.admit(&ann, &call("send", &mail)).is_ok());
    assert!(exits.admit(&ann, &call("send", &other)).is_err());
}

#[test]
fn off_builds_nothing_and_adds_nothing_to_a_written_configuration() {
    let folder = tempfile::tempdir().unwrap();
    let written = serde_json::to_value(crate::config::SecurityConfig::default()).unwrap();
    assert_eq!(written.get("data_exits"), None);
    assert!(DataExits::start(&DataExitsConfig::default(), folder.path()).is_none());
}
