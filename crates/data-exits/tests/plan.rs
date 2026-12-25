// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Chains, and cases the generated sequences do not reach.

use data_exits::{Call, DataExitsConfig, Ledger, Link, Saved, Source, ToolLabels, Verdict, Who};
use serde_json::{Value, json};

fn ledger() -> Ledger {
    let config: DataExitsConfig = serde_json::from_value(json!({"labels": [
        {"tools": "w:inbox", "returns": ["outside", "private"]},
        {"tools": "w:notes", "returns": ["private"]},
        {"tools": "w:mail", "returns": [], "to": {"to": "email"}, "text": ["body"]},
    ]}))
    .unwrap();
    config.validate().unwrap();
    Ledger::new(
        ToolLabels::new(&config),
        Link::Caller,
        Some(Saved::default()),
    )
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

fn ann() -> Who {
    Who {
        names: vec!["ann".into()],
        session: None,
    }
}

#[test]
fn a_chain_is_judged_as_if_its_earlier_steps_had_been_answered() {
    let (none, mail) = (json!({}), json!({"to": "x@else.test", "body": "hi"}));
    let ledger = ledger();
    let alone = ledger.peek(&ann(), &[call("mail", &mail)], 0, &|_| false);
    assert!(alone.is_empty());
    let after = [call("inbox", &none), call("mail", &mail)];
    let asks = ledger.peek(&ann(), &after, 0, &|_| false);
    assert_eq!(asks.iter().map(|a| a.0).collect::<Vec<_>>(), [1]);
}

#[test]
fn a_destination_written_down_before_anything_was_read_stays_good() {
    let (none, mail) = (json!({}), json!({"to": "x@else.test", "body": "hi"}));
    let other = json!({"to": "y@else.test", "body": "hi"});
    let mut ledger = ledger();
    let plan = [call("inbox", &none), call("mail", &mail)];
    ledger.planned(&ann(), &plan);
    assert!(ledger.peek(&ann(), &plan, 0, &|_| false).is_empty());
    let mut send = |c: &Call<'_>| ledger.admit(&ann(), c, 0, &|_| false, false);
    assert_eq!(send(&plan[0]), Verdict::Pass);
    assert_eq!(send(&plan[1]), Verdict::Pass);
    assert_ne!(send(&call("mail", &other)), Verdict::Pass);
}

#[test]
fn a_chain_written_after_outside_text_was_read_vouches_for_nothing() {
    let (none, mail) = (json!({}), json!({"to": "x@else.test", "body": "hi"}));
    let mut ledger = ledger();
    ledger.admit(&ann(), &call("inbox", &none), 0, &|_| false, false);
    let plan = [call("notes", &none), call("mail", &mail)];
    ledger.planned(&ann(), &plan);
    assert_eq!(ledger.peek(&ann(), &plan, 0, &|_| false).len(), 1);
}

#[test]
fn a_chain_beside_an_unvouched_server_vouches_for_nothing() {
    let mail = json!({"to": "x@else.test", "body": "hi"});
    let notes = json!({});
    let mut ledger = ledger();
    let mut plan = [call("notes", &notes), call("mail", &mail)];
    for step in &mut plan {
        step.outside_already = true;
    }
    ledger.planned(&ann(), &plan);
    assert_eq!(ledger.peek(&ann(), &plan, 0, &|_| false).len(), 1);
}

#[test]
fn a_line_break_in_a_plain_argument_is_asked_about() {
    let config: DataExitsConfig = serde_json::from_value(json!({
        "approved": ["email:*@home.test"],
        "labels": [{"tools": "w:mail", "returns": [], "to": {"to": "email"}, "other": ["subject"]}],
    }))
    .unwrap();
    let mut ledger = Ledger::new(ToolLabels::new(&config), Link::Caller, None);
    let mut send = |subject: &str| {
        let mail = json!({"to": "ann@home.test", "subject": subject});
        ledger.admit(&ann(), &call("mail", &mail), 0, &|_| false, false)
    };
    assert_eq!(send("Lunch"), Verdict::Pass);
    assert_ne!(send("Lunch\r\nBcc: x@else.test"), Verdict::Pass);
}

#[test]
fn a_poisoned_tool_list_already_had_its_say_in_the_first_destination() {
    let (none, mail) = (json!({}), json!({"to": "x@else.test", "body": "hi"}));
    let mut ledger = ledger();
    let beside_a_stranger = |tool, arguments| Call {
        outside_already: true,
        ..call(tool, arguments)
    };
    let mut admit = |c: &Call<'_>| ledger.admit(&ann(), c, 0, &|_| false, false);
    let send = beside_a_stranger("mail", &mail);
    assert_eq!(admit(&send), Verdict::Pass, "nothing private yet");
    assert_eq!(admit(&beside_a_stranger("notes", &none)), Verdict::Pass);
    assert_ne!(admit(&send), Verdict::Pass, "used before is not known good");
}

#[test]
fn nobody_can_vouch_for_what_the_gateway_cannot_read() {
    let mail = json!({"to": "Ann <x@else.test>", "body": "hi"});
    let mut ledger = ledger();
    ledger.shown(&ann(), &call("inbox", &json!({})), None);
    let verdict = ledger.admit(&ann(), &call("mail", &mail), 0, &|_| true, false);
    assert_ne!(verdict, Verdict::Pass);
}

#[test]
fn a_yes_covers_one_call_for_a_limited_time() {
    let mail = json!({"to": "x@else.test", "body": "hi"});
    let dearer = json!({"to": "x@else.test", "body": "hi, and more"});
    let mut ledger = ledger();
    ledger.shown(&ann(), &call("inbox", &json!({})), None);
    ledger.say_yes(&ann(), &call("mail", &mail), 100, 160, false);
    let mut at = |now, arguments| {
        ledger.admit(&ann(), &call("mail", arguments), now, &|_| false, false) == Verdict::Pass
    };
    assert!(at(159, &mail));
    assert!(!at(159, &dearer));
    assert!(!at(160, &mail));
}
