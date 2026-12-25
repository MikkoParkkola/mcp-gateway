// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The report of a move, in words and as data.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::model::{Fate, OldGateway, Person};
use crate::plan::{Outcome, Plan};

/// How much came over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Servers in the old files.
    pub servers: usize,
    /// Of those, written to `gateway.yaml`.
    pub servers_carried: usize,
    /// Access rules: a person or "anyone" against one server.
    pub rules: usize,
    /// Of those, exactly as before.
    pub rules_same: usize,
    /// Of those, as before save the tool names refused to all by default.
    pub rules_save_defaults: usize,
    /// Of those, carried and stricter.
    pub rules_stricter: usize,
    /// Of those, ready and waiting for a key or a provider.
    pub rules_waiting: usize,
}

impl Counts {
    /// Rules of which nothing is left.
    pub const fn rules_left(&self) -> usize {
        self.rules
            - self.rules_same
            - self.rules_save_defaults
            - self.rules_stricter
            - self.rules_waiting
    }
}

/// Count what came over.
pub fn counts(old: &OldGateway, plan: &Plan) -> Counts {
    let of = |f: fn(&Outcome) -> bool| plan.cells.iter().filter(|c| f(&c.outcome)).count();
    Counts {
        servers: old.servers.len() + old.servers_left,
        servers_carried: plan.names.len(),
        rules: plan.cells.len() + old.rules_left,
        rules_same: of(|o| *o == Outcome::Same),
        rules_save_defaults: of(|o| *o == Outcome::SaveDefaults),
        rules_stricter: of(|o| matches!(o, Outcome::Stricter(_))),
        rules_waiting: of(|o| *o == Outcome::Waiting),
    }
}

/// The report in words.
pub fn text(old: &OldGateway, plan: &Plan) -> String {
    let c = counts(old, plan);
    let mut out = format!("Moving from {}\n", old.product.title());
    if let Some(v) = &old.version {
        let _ = writeln!(out, "  format version {v}");
    }
    let _ = writeln!(
        out,
        "\nServers: {} of {} carried",
        c.servers_carried, c.servers
    );
    for server in &old.servers {
        let Some(name) = plan.names.get(&server.id) else {
            continue;
        };
        let off = plan.after["backends"][name]["enabled"] == json!(false);
        let _ = writeln!(
            out,
            "  {name}{}{}",
            if *name == server.name {
                String::new()
            } else {
                format!(" (was {:?})", server.name)
            },
            if off { ", switched off" } else { "" }
        );
    }
    let _ = writeln!(
        out,
        "\nWho may call what: {} rules, {} the same, {} the same save names refused by default, {} stricter, {} waiting for a key or sign-in, {} not carried",
        c.rules,
        c.rules_same,
        c.rules_save_defaults,
        c.rules_stricter,
        c.rules_waiting,
        c.rules_left()
    );
    let mut by_person: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for cell in &plan.cells {
        let word = match &cell.outcome {
            Outcome::Same => "same",
            Outcome::SaveDefaults => "same, save names refused by default",
            Outcome::Stricter(_) => "stricter",
            Outcome::Waiting => "waiting",
            Outcome::Gone => "not carried",
        };
        by_person
            .entry(&cell.person)
            .or_default()
            .push(format!("{} ({word})", cell.server));
    }
    for (person, servers) in by_person {
        let _ = writeln!(out, "  {person}: {}", servers.join(", "));
    }
    if plan.gained.is_empty() {
        out.push_str(
            "\nChecked over every person and every possible tool name: nobody gains access.\n",
        );
    } else {
        out.push_str("\nRefused: someone would gain access.\n");
        for line in &plan.gained {
            let _ = writeln!(out, "  {line}");
        }
    }
    for fate in [
        Fate::NeedsYou,
        Fate::NotCarried,
        Fate::Stricter,
        Fate::Changed,
        Fate::ByDesign,
    ] {
        let mut some = plan.notes.iter().filter(|n| n.fate == fate).peekable();
        if some.peek().is_none() {
            continue;
        }
        let mut title = fate.word().to_owned();
        title[..1].make_ascii_uppercase();
        let _ = writeln!(out, "\n{title}:");
        for note in some {
            let _ = writeln!(
                out,
                "  - {}: {}\n    To do: {}",
                note.what, note.why, note.todo
            );
        }
    }
    if !plan.to_set.is_empty() {
        out.push_str("\nVariables to set for mcp-gateway (the values are not shown here):\n");
        for (name, at) in &plan.to_set {
            let _ = writeln!(out, "  {name}: {at}");
        }
    }
    out
}

/// The report as data.
pub fn json(old: &OldGateway, plan: &Plan) -> Value {
    let c = counts(old, plan);
    json!({
        "schema_version": "mcp-gateway.migrate.v1",
        "product": old.product.id(),
        "format_version": old.version,
        "servers": { "total": c.servers, "carried": c.servers_carried },
        "rules": {
            "total": c.rules, "same": c.rules_same, "stricter": c.rules_stricter,
            "waiting": c.rules_waiting,
            "same_save_defaults": c.rules_save_defaults, "not_carried": c.rules_left(),
        },
        "names": old.servers.iter().filter_map(|s| {
            plan.names.get(&s.id).map(|n| json!({ "old": s.name, "new": n, "read_from": s.at }))
        }).collect::<Vec<_>>(),
        "access": plan.cells.iter().map(|cell| {
            let (outcome, lost) = match &cell.outcome {
                Outcome::Same => ("same", vec![]),
                Outcome::SaveDefaults => ("same_save_defaults", vec![]),
                Outcome::Stricter(lost) => ("stricter", lost.clone()),
                Outcome::Waiting => ("waiting", vec![]),
                Outcome::Gone => ("not_carried", vec![]),
            };
            json!({ "person": cell.person, "server": cell.server, "outcome": outcome, "no_longer_allowed": lost })
        }).collect::<Vec<_>>(),
        "people": old.people.iter().map(person).collect::<Vec<_>>(),
        "gained": plan.gained,
        "notes": plan.notes.iter().map(|n| json!({
            "fate": n.fate.word(), "what": n.what, "why": n.why, "to_do": n.todo,
        })).collect::<Vec<_>>(),
        "variables_to_set": plan.to_set,
    })
}

fn person(p: &Person) -> Value {
    json!({
        "name": p.name, "read_from": p.at, "calls_per_minute": p.per_minute,
        "usd_per_day": p.per_day_usd, "expires_at": p.expires_at,
    })
}
