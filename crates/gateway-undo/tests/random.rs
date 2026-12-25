// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Random sessions with faults and people editing in between. Two things
//! must always hold: a person's work survives, and an undo that calls itself
//! finished has put everything else back.

mod shop;

use gateway_undo::{Options, Selection, undo};
use serde_json::{Value, json};
use shop::{Fault, ShopDoor, agent, asker, blocks, journal, run};

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

/// The state with every value the agent wrote marked, so what should be left
/// is what never held one.
fn session(seed: u64, people: bool, faults: bool) -> (bool, bool) {
    let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (journal, door, blocks) = (journal(), ShopDoor::new(), blocks());
    for i in 0..4 {
        door.shop(|s| {
            s.make(&json!({"title": format!("start {i}"), "body": "b", "labels": ["x"]}))
        });
    }
    door.tick(300_000);
    let mut twin = Twin { writes: Vec::new() };
    let mut log: Vec<String> = Vec::new();
    let writes = 1 + dice.roll(12);
    for n in 0..writes {
        let ids: Vec<i64> = door.shop(|s| s.items.keys().copied().collect());
        let id = ids
            .get(usize::try_from(dice.roll(ids.len() as u64 + 1)).unwrap())
            .copied()
            .unwrap_or(1);
        let fault = if faults {
            [
                Fault::None,
                Fault::None,
                Fault::None,
                Fault::LostAfter,
                Fault::LostBefore,
                Fault::Late,
                Fault::ErrorAfter,
            ][usize::try_from(dice.roll(7)).unwrap()]
        } else {
            Fault::None
        };
        let (tool, args) = match dice.roll(6) {
            0 | 1 => ("edit", json!({"id": id, "title": format!("agent {n}")})),
            2 => (
                "edit",
                json!({"id": id, "body": format!("agent {n}"), "labels": ["agent"], "state": "closed"}),
            ),
            3 => ("create", json!({"title": format!("agent new {n}")})),
            4 => ("delete", json!({"id": id})),
            _ => (
                "add_note",
                json!({"id": id, "text": format!("agent note {n}")}),
            ),
        };
        log.push(format!("t-{} {tool} {args} {fault:?}", n + 1));
        agent(&journal, &door, &blocks, tool, &args, fault);
        door.tick(500 + dice.roll(9_000));
        if people && dice.roll(3) == 0 {
            // The shop's times are whole seconds. A person's change in the very
            // second a lost create lands cannot be told by anyone.
            while door.shop(|s| s.now_ms / 1000 == s.landed_ms / 1000) {
                door.tick(1_000);
            }
            let ids: Vec<i64> = door.shop(|s| s.items.keys().copied().collect());
            if let Some(id) = ids.get(usize::try_from(dice.roll(ids.len().max(1) as u64)).unwrap())
            {
                let text = format!("person {n}");
                let field = ["title", "body"][usize::try_from(dice.roll(2)).unwrap()];
                door.shop(|s| s.set(*id, &json!({field: text})));
                log.push(format!("  person {id} {field}={text}"));
                twin.person(*id, field, &text);
            }
        }
        door.tick(500);
    }
    twin.keep_visible(&door);
    let options = Options {
        leave_rest: dice.roll(2) == 0,
        ..Options::default()
    };
    let report = run(undo(
        &journal,
        &door,
        &Selection::Session("s1".into()),
        &asker(),
        options,
    ));
    door.tick(600_000);
    let all = door.shop(|s| s.view()).join("\n");
    let lost = twin.lost(&door);
    assert!(
        lost.is_empty(),
        "seed {seed}: a person's work is gone: {lost:?}\n{log:#?}\n{all}\n{report:#?}"
    );
    if report.finished {
        assert!(
            !all.contains("agent"),
            "seed {seed}: called finished, but:\n{all}\n{report:#?}"
        );
        assert_eq!(
            door.shop(|s| s.items.len()),
            4,
            "seed {seed}:\n{all}\n{report:#?}"
        );
        let closed = door.shop(|s| s.items.values().filter(|i| i["state"] != "open").count());
        assert_eq!(closed, 0, "seed {seed}:\n{all}");
    } else {
        assert!(!report.summary.starts_with("All"), "{}", report.summary);
    }
    (report.finished, report.changed)
}

/// What people wrote, by where, so that it can be looked for afterwards.
struct Twin {
    writes: Vec<(i64, String, String)>,
}

impl Twin {
    fn person(&mut self, id: i64, field: &str, text: &str) {
        self.writes.retain(|(i, f, _)| *i != id || f != field);
        self.writes.push((id, field.to_owned(), text.to_owned()));
    }

    /// What the undo must not lose: what people wrote and is there when it
    /// starts. A call of the agent's that has yet to land may still write
    /// over it, which no undo can see.
    fn keep_visible(&mut self, door: &ShopDoor) {
        door.shop(|s| {
            let landing = s.landing();
            self.writes.retain(|(id, field, text)| {
                !landing.contains(id)
                    && s.items
                        .get(id)
                        .is_some_and(|i| i[field] == Value::String(text.clone()))
            });
        });
    }

    fn lost(&self, door: &ShopDoor) -> Vec<&str> {
        door.shop(|s| {
            self.writes
                .iter()
                .filter(|(id, field, text)| {
                    s.items
                        .get(id)
                        .is_none_or(|i| i[field] != Value::String(text.clone()))
                })
                .map(|(_, _, text)| text.as_str())
                .collect()
        })
    }
}

#[test]
fn quiet_sessions_always_come_back() {
    let mut complete = 0;
    for seed in 1..=500 {
        let (done, _) = session(seed, false, false);
        complete += u32::from(done);
    }
    // The rest hold a delete of an item with notes, or an add to a missing one.
    assert!(complete > 250, "{complete} of 500");
}

#[test]
fn faults_and_people_never_make_a_silent_loss() {
    let (mut complete, mut changed) = (0, 0);
    for seed in 1..=1_500 {
        let (done, did) = session(seed, true, true);
        complete += u32::from(done);
        changed += u32::from(did);
    }
    assert!(
        complete > 75 && changed > 250,
        "{complete} complete, {changed} changed"
    );
}
