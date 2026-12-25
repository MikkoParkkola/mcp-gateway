// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One case each: what an undo must do, and what it must refuse.

mod shop;

use gateway_undo::{Asker, Options, Outcome, Promise, Report, Selection, undo};
use serde_json::{Value, json};
use shop::{Fault, ShopDoor, agent, asker, blocks, journal, run};

struct World {
    journal: gateway_undo::Journal,
    door: ShopDoor,
    blocks: std::collections::BTreeMap<&'static str, gateway_undo::UndoBlock>,
}

impl World {
    fn new() -> Self {
        let door = ShopDoor::new();
        door.shop(|s| s.make(&json!({"title": "old", "body": "text", "labels": ["a", "b"]})));
        door.tick(120_000);
        Self {
            journal: journal(),
            door,
            blocks: blocks(),
        }
    }

    fn call(
        &self,
        tool: &str,
        args: &Value,
        fault: Fault,
    ) -> (Promise, Option<gateway_undo::Written>) {
        let (mark, _, written) = agent(&self.journal, &self.door, &self.blocks, tool, args, fault);
        self.door.tick(1_000);
        (mark.promise, written)
    }

    fn undo_all(&self) -> Report {
        self.undo(&Selection::Session("s1".into()), Options::default())
    }

    fn undo(&self, selection: &Selection, options: Options) -> Report {
        run(undo(
            &self.journal,
            &self.door,
            selection,
            &asker(),
            options,
        ))
    }

    fn view(&self) -> Vec<String> {
        self.door.shop(|s| s.view())
    }
}

fn outcomes(report: &Report) -> Vec<Outcome> {
    report.steps.iter().map(|s| s.outcome).collect()
}

#[test]
fn an_edit_a_create_and_a_delete_come_back_in_reverse() {
    let w = World::new();
    let start = w.view();
    assert_eq!(
        w.call("edit", &json!({"id": 1, "title": "new"}), Fault::None)
            .0,
        Promise::Yes
    );
    assert_eq!(
        w.call("create", &json!({"title": "made"}), Fault::None).0,
        Promise::Yes
    );
    assert_eq!(
        w.call("delete", &json!({"id": 1}), Fault::None).0,
        Promise::Partly
    );
    let report = w.undo_all();
    assert!(report.finished && !report.complete, "{report:?}");
    assert_eq!(
        outcomes(&report),
        [
            Outcome::RestoredInPart,
            Outcome::Restored,
            Outcome::Restored
        ]
    );
    // The edit's item had a new id by then.
    assert_eq!(w.view(), start);
    // Twice is harmless.
    assert!(
        w.undo_all()
            .steps
            .iter()
            .all(|s| s.outcome == Outcome::NothingToUndo)
    );
    assert_eq!(w.view(), start);
}

#[test]
fn a_persons_edit_to_the_same_field_is_never_overwritten() {
    let w = World::new();
    w.call("edit", &json!({"id": 1, "title": "agent"}), Fault::None);
    w.door.shop(|s| s.set(1, &json!({"title": "person"})));
    let report = w.undo_all();
    assert_eq!(outcomes(&report), [Outcome::Refused]);
    assert!(!report.complete && !report.changed);
    assert!(w.view()[0].contains("person"));
}

#[test]
fn a_persons_edit_to_another_field_survives_the_undo() {
    let w = World::new();
    w.call("edit", &json!({"id": 1, "title": "agent"}), Fault::None);
    w.door.shop(|s| s.set(1, &json!({"body": "person"})));
    assert!(w.undo_all().complete);
    assert!(w.view()[0].starts_with("\"old\"|\"person\""));
}

#[test]
fn a_persons_edit_in_the_instant_after_the_write_is_seen() {
    let w = World::new();
    let (_, written) = w.call(
        "edit",
        &json!({"id": 1, "title": "agent"}),
        Fault::PersonRightAfter,
    );
    assert_eq!(written.unwrap().mark.promise, Promise::No);
    assert!(!w.undo_all().complete);
    assert!(w.view()[0].contains("a person was here"));
}

#[test]
fn a_created_item_someone_worked_on_is_not_removed() {
    for touch in ["edit", "note", "unseen"] {
        let w = World::new();
        w.call("create", &json!({"title": "made"}), Fault::None);
        w.door.shop(|s| match touch {
            "edit" => {
                s.set(2, &json!({"body": "person"}));
            }
            "note" => {
                s.notes.insert(99, (2, "person".into()));
            }
            // Only the "last changed" time shows it.
            _ => {
                s.set(2, &json!({}));
            }
        });
        let report = w.undo_all();
        assert_eq!(outcomes(&report), [Outcome::Refused], "{touch}");
        assert!(w.door.shop(|s| s.items.contains_key(&2)), "{touch}");
    }
}

#[test]
fn notes_the_agent_added_go_first() {
    let w = World::new();
    let start = w.view();
    w.call("create", &json!({"title": "made"}), Fault::None);
    w.call("add_note", &json!({"id": 2, "text": "hello"}), Fault::None);
    w.call("add_note", &json!({"id": 1, "text": "hello"}), Fault::None);
    // One call alone: a later one stands inside it.
    let first = w
        .journal
        .select(&Selection::Mine, &asker(), 0)
        .0
        .last()
        .unwrap()
        .id
        .clone();
    let one = w.undo(&Selection::Call(first), Options::default());
    assert_eq!(outcomes(&one), [Outcome::Refused]);
    assert!(one.steps[0].why.contains("Undo that one first"), "{one:?}");
    let report = w.undo_all();
    assert!(report.complete, "{report:?}");
    assert_eq!(w.view(), start);
}

#[test]
fn a_lost_answer_is_settled_by_looking() {
    for fault in [
        Fault::LostAfter,
        Fault::LostBefore,
        Fault::Late,
        Fault::ErrorAfter,
    ] {
        for (tool, args) in [
            ("edit", json!({"id": 1, "title": "new", "state": "closed"})),
            ("create", json!({"title": "made"})),
            ("delete", json!({"id": 1})),
        ] {
            let w = World::new();
            let start = w.view();
            w.call(tool, &args, fault);
            let report = w.undo_all();
            assert!(report.finished, "{tool} {fault:?} {report:?}");
            assert_eq!(
                report.complete,
                !outcomes(&report).contains(&Outcome::RestoredInPart)
            );
            w.door.tick(60_000);
            assert_eq!(w.view(), start, "{tool} {fault:?}");
        }
    }
}

#[test]
fn a_lost_undo_is_settled_by_looking_too() {
    for fault in [Fault::LostAfter, Fault::ErrorAfter] {
        for (tool, args) in [
            ("edit", json!({"id": 1, "title": "new"})),
            ("create", json!({"title": "made"})),
            ("delete", json!({"id": 1})),
        ] {
            let w = World::new();
            let start = w.view();
            w.call(tool, &args, Fault::None);
            w.door.shop(|s| s.fault = Some(fault));
            let report = w.undo_all();
            assert!(report.finished, "{tool} {fault:?} {report:?}");
            assert_eq!(
                report.complete,
                !outcomes(&report).contains(&Outcome::RestoredInPart)
            );
            assert_eq!(w.view(), start, "{tool} {fault:?}");
        }
    }
}

#[test]
fn a_product_that_lies_makes_a_loud_failure_and_is_not_believed_again() {
    let w = World::new();
    w.call("edit", &json!({"id": 1, "title": "one"}), Fault::None);
    w.call("edit", &json!({"id": 1, "body": "two"}), Fault::None);
    w.door.shop(|s| s.deaf = vec!["body"]);
    let report = w.undo_all();
    assert_eq!(outcomes(&report), [Outcome::Failed, Outcome::NotAttempted]);
    assert!(
        report.summary.starts_with("NOT FINISHED"),
        "{}",
        report.summary
    );
    w.door.shop(|s| s.deaf.clear());
    // The same kind of change is no longer promised.
    assert_eq!(
        w.call("edit", &json!({"id": 1, "body": "three"}), Fault::None)
            .0,
        Promise::No
    );
}

#[test]
fn a_write_without_a_way_back_blocks_the_session_unless_the_rest_is_asked_for() {
    let w = World::new();
    assert_eq!(
        w.call("mail", &json!({"to": "x"}), Fault::None).0,
        Promise::No
    );
    w.call("edit", &json!({"id": 1, "title": "new"}), Fault::None);
    let report = w.undo_all();
    assert!(
        !report.changed && report.summary.starts_with("Nothing was undone"),
        "{report:?}"
    );
    assert!(w.view()[0].contains("new"));
    let rest = Options {
        leave_rest: true,
        ..Options::default()
    };
    let report = w.undo(&Selection::Session("s1".into()), rest);
    assert_eq!(outcomes(&report), [Outcome::Restored, Outcome::CannotUndo]);
    assert!(!report.complete);
}

#[test]
fn an_undo_has_no_more_rights_than_the_one_who_asks() {
    let w = World::new();
    w.door.shop(|s| s.forbidden = vec!["delete"]);
    // Not promised to someone who could not send the way back.
    assert_eq!(
        w.call("create", &json!({"title": "made"}), Fault::None).0,
        Promise::No
    );
    w.door.shop(|s| s.forbidden.clear());
    w.call("create", &json!({"title": "made"}), Fault::None);
    w.door.shop(|s| s.forbidden = vec!["delete"]);
    let rest = Options {
        leave_rest: true,
        ..Options::default()
    };
    let report = w.undo(&Selection::Mine, rest);
    assert_eq!(report.steps[0].outcome, Outcome::Refused);
    // Another caller sees nothing at all; an admin does.
    let other = Asker {
        principal: "p2".into(),
        admin: false,
    };
    let session = Selection::Session("s1".into());
    assert!(
        run(undo(&w.journal, &w.door, &session, &other, rest))
            .steps
            .is_empty()
    );
    let admin = Asker {
        principal: "p3".into(),
        admin: true,
    };
    assert_eq!(
        run(undo(&w.journal, &w.door, &session, &admin, rest))
            .steps
            .len(),
        2
    );
}

#[test]
fn an_unproven_way_back_is_tried_only_when_asked_and_then_believed() {
    let mut w = World::new();
    for block in w.blocks.values_mut() {
        block.rules[0].proven = None;
    }
    assert_eq!(
        w.call("edit", &json!({"id": 1, "title": "new"}), Fault::None)
            .0,
        Promise::Unproven
    );
    assert_eq!(outcomes(&w.undo_all()), [Outcome::CannotUndo]);
    let report = w.undo(
        &Selection::Mine,
        Options {
            try_unproven: true,
            ..Options::default()
        },
    );
    assert!(report.complete, "{report:?}");
    assert_eq!(
        w.call("edit", &json!({"id": 1, "title": "newer"}), Fault::None)
            .0,
        Promise::Yes
    );
    // Another field is another way back.
    assert_eq!(
        w.call("edit", &json!({"id": 1, "body": "newer"}), Fault::None)
            .0,
        Promise::Unproven
    );
}

#[test]
fn what_no_rule_covers_is_not_promised() {
    let w = World::new();
    let unknown = json!({"id": 1, "title": "x", "notify": true});
    assert_eq!(w.call("edit", &unknown, Fault::None).0, Promise::No);
    assert_eq!(
        w.call("edit", &json!({"id": 77, "title": "x"}), Fault::None)
            .0,
        Promise::No
    );
}

#[test]
fn a_product_that_empties_what_it_is_not_given_gets_everything_back() {
    // Seen in the agent's own call, and only in the undo's.
    for from_the_start in [true, false] {
        let w = World::new();
        let start = w.view();
        if from_the_start {
            w.door.shop(|s| s.empties = vec!["body", "labels"]);
        }
        w.call("edit", &json!({"id": 1, "title": "new"}), Fault::None);
        w.door.shop(|s| s.empties = vec!["body", "labels"]);
        let report = w.undo_all();
        assert_eq!(w.view(), start, "{from_the_start} {report:?}");
        assert!(report.complete, "{report:?}");
    }
}

#[test]
fn writes_answered_with_no_content_are_undone() {
    let w = World::new();
    w.door.shop(|s| s.quiet = true);
    let start = w.view();
    w.call("edit", &json!({"id": 1, "title": "new"}), Fault::None);
    w.call("create", &json!({"title": "made"}), Fault::None);
    let report = w.undo_all();
    assert_eq!(w.view(), start, "{report:?}");
    assert!(report.complete, "{report:?}");

    // A delete, and the making again it takes: neither answer names the item.
    let (promise, _) = w.call("delete", &json!({"id": 1}), Fault::None);
    assert_eq!(promise, Promise::Partly);
    let report = w.undo_all();
    assert!(report.finished && !report.complete, "{report:?}");
    let titles = w.door.shop(|s| {
        s.items
            .values()
            .map(|i| i["title"].clone())
            .collect::<Vec<_>>()
    });
    assert_eq!(titles, [json!("old")]);
}

#[test]
fn a_field_that_cannot_be_emptied_again_is_not_promised() {
    let mut w = World::new();
    let edit = w.blocks.get_mut("edit").expect("the shop has it");
    edit.rules[0].cannot_empty.push("body".to_owned());
    w.door.shop(|s| s.set(1, &json!({"body": null})));
    assert_eq!(
        w.call("edit", &json!({"id": 1, "body": "x"}), Fault::None)
            .0,
        Promise::No
    );
    // One that holds something can be put back.
    assert_eq!(
        w.call("edit", &json!({"id": 1, "body": "y"}), Fault::None)
            .0,
        Promise::Yes
    );
}

#[test]
fn a_secret_is_not_kept_and_so_not_promised() {
    let w = World::new();
    w.door
        .shop(|s| s.set(1, &json!({"body": "key ghp_0123456789abcdefghijkl"})));
    assert_eq!(
        w.call("edit", &json!({"id": 1, "body": "x"}), Fault::None)
            .0,
        Promise::No
    );
    assert_eq!(
        w.call("edit", &json!({"id": 1, "title": "x"}), Fault::None)
            .0,
        Promise::Yes
    );
    assert!(
        w.undo(
            &Selection::Mine,
            Options {
                leave_rest: true,
                ..Options::default()
            }
        )
        .changed
    );
    // Neither the report nor a debug line shows contents.
    let (records, _) = w.journal.select(&Selection::Mine, &asker(), 0);
    assert!(!format!("{records:?}").contains("ghp_"));
}

#[test]
fn writes_that_fell_out_are_counted_not_forgotten() {
    let w = World::new();
    w.call("edit", &json!({"id": 1, "title": "one"}), Fault::None);
    w.door.tick(3_590_000);
    w.call("edit", &json!({"id": 1, "body": "two"}), Fault::None);
    w.door.tick(20_000);
    let report = w.undo_all();
    assert_eq!(report.no_longer_kept, 1);
    assert!(!report.complete && !report.changed, "{report:?}");
}
