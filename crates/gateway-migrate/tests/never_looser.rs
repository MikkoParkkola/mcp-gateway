// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A thousand made-up gateways: nobody may call more after the move, by
//! the reading of the finished file that `common` keeps apart from the crate.

mod common;

use std::collections::BTreeMap;

use common::{digest, key_may, parse};
use gateway_migrate::expr::{Expr, Point, Truth};
use gateway_migrate::model::{OldGateway, Person, Product, Proof, Server, Transport};
use gateway_migrate::plan::{Given, plan};
use gateway_migrate::values::{Refs, Secret, read as value};
use serde_json::Value;

/// Numbers that come out the same in every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).expect("it is below n")
    }

    fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

const TOOLS: &[&str] = &[
    "read_file",
    "write_file",
    "list",
    "list_all",
    "delete_file",
    "run_command",
    "get",
    "get_x",
    "secret_get",
];
/// Names nobody told the gateway about: tools added later.
const LATER: &[&str] = &["later", "list_more", "write_file2", "reboot", "x_get", "g"];

fn rule(d: &mut Dice, deep: usize) -> Expr {
    let text = |d: &mut Dice| {
        d.one(&[
            "read_file",
            "write_file",
            "list",
            "get",
            "g",
            "secret",
            "file",
            "delete_file",
        ])
        .to_owned()
    };
    match d.below(if deep == 0 { 8 } else { 14 }) {
        0 => Expr::Always,
        1 => Expr::Never,
        2 | 3 => Expr::Exact(text(d)),
        4 => Expr::Prefix(text(d)),
        5 => Expr::Suffix(text(d)),
        6 => Expr::Contains(text(d)),
        7 => {
            if d.below(2) == 0 {
                Expr::Regex(format!("^{}", text(d)))
            } else {
                Expr::Unknown("a condition".to_owned())
            }
        }
        8 | 9 => rule(d, deep - 1).negate(),
        10 | 11 => Expr::any([rule(d, deep - 1), rule(d, deep - 1)]),
        _ => Expr::all([rule(d, deep - 1), rule(d, deep - 1)]),
    }
}

fn gateway(d: &mut Dice) -> OldGateway {
    let mut old = OldGateway::new(Product::AgentGateway);
    // Names that become the same name here are part of the game.
    let names = ["files", "Files", "web", "web 1", "web-1", "files_"];
    for i in 0..=d.below(4) {
        let mut s = Server::new(
            format!("s{i}"),
            d.one(&names),
            Transport::Http {
                url: value("url", &format!("https://s{i}.example.com/mcp"), Refs::Shell),
                streamable: Some(true),
            },
        );
        s.rule = if d.below(2) == 0 {
            Expr::Always
        } else {
            rule(d, 1)
        };
        for t in TOOLS {
            if d.below(4) > 0 {
                s.tools.insert((*t).to_owned());
            }
        }
        s.enabled = d.below(5) > 0;
        old.servers.push(s);
    }
    for i in 0..=d.below(3) {
        let mut p = Person::new(
            format!("p{i}"),
            Proof::KeyDigest(Secret::new(format!("key-number-{i}")).digest()),
        );
        if d.below(4) == 0 {
            p.per_minute = Some(1 + u32::try_from(d.below(90)).expect("it is small"));
        }
        for s in &old.servers {
            if d.below(3) > 0 {
                p.grant(&s.id, rule(d, 3));
            }
        }
        old.people.push(p);
    }
    if d.below(4) == 0 {
        let id = old.servers[0].id.clone();
        old.open.insert(id, rule(d, 1));
    }
    old
}

const TODAY: &[&str] = &[
    "{}",
    "backends:\n  files:\n    command: npx old-files\n",
    "security:\n  tool_policy:\n    allow: [write_file]\n",
    "security:\n  tool_policy:\n    enabled: false\n",
    "security:\n  tool_policy:\n    use_default_deny: false\n    deny: ['*']\n",
    "security:\n  tool_policy:\n    default_action: deny\n    allow: ['files:*', 'get*']\n",
    "auth:\n  enabled: true\n  api_keys:\n    - {name: old, key: env:OLD, backends: [web], allowed_tools: ['web:*']}\n",
];

/// Whether the finished file lets `key` call, were every server switched on.
fn may(after: &Value, key: &Value, server: &str, tool: &str) -> bool {
    let offered = after["backends"][server]["allowed_tools"]
        .as_array()
        .is_none_or(|l| {
            l.iter().filter_map(Value::as_str).any(|p| {
                p.strip_suffix('*')
                    .map_or(p == tool, |start| tool.starts_with(start))
            })
        });
    offered && key_may(after, key, server, tool)
}

#[test]
fn nobody_may_call_more_after_the_move() {
    let mut d = Dice(0x2026_1225);
    let env = |_: &str| None;
    let (mut asked, mut kept, mut lost, mut refused) = (0_u32, 0_u32, 0_u32, 0_u32);
    for round in 0..1000 {
        let old = gateway(&mut d);
        let today = parse(d.one(TODAY)).expect("the test's own file");
        let given = Given {
            env: &env,
            provider: None,
            existing_reach_all: false,
            env_files: Vec::new(),
        };
        let p = plan(&old, &today, &given);
        if !p.gained.is_empty() {
            // The move stops, so nothing is written; but that is no use to
            // anybody, so it must stay rare.
            refused += 1;
            continue;
        }
        let keys: BTreeMap<&str, &Value> = p.after["auth"]["api_keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| Some((k["key_sha256"].as_str()?, k)))
            .collect();
        for (i, person) in old.people.iter().enumerate() {
            let key = keys.get(digest(&format!("key-number-{i}")).as_str());
            if let (Some(was), Some(key)) = (person.per_minute, key) {
                let now = key["rate_limit"].as_u64().expect("its limit is written");
                assert!(now > 0 && now <= u64::from(was));
            }
            for s in &old.servers {
                let Some(name) = p.names.get(&s.id) else {
                    continue;
                };
                for tool in TOOLS.iter().chain(LATER) {
                    let point = Point::Name((*tool).to_owned());
                    let granted = |e: Option<&Expr>| e.is_some_and(|e| e.at(&point) == Truth::Yes);
                    let before = granted(Some(&s.rule))
                        && (granted(person.access.get(&s.id)) || granted(old.open.get(&s.id)));
                    let after = key.is_some_and(|k| may(&p.after, k, name, tool));
                    assert!(
                        before || !after,
                        "round {round}: {} gained {}:{tool}\n{:#}\n{old:#?}",
                        person.name,
                        s.name,
                        p.after
                    );
                    asked += 1;
                    kept += u32::from(before && after);
                    lost += u32::from(before && !after);
                }
            }
        }
    }
    println!("{asked} asked, {kept} kept, {lost} stricter, {refused} moves refused");
    assert!(refused == 0, "{refused} of 1000 moves were refused");
    assert!(kept > lost, "{kept} kept and {lost} lost");
}
