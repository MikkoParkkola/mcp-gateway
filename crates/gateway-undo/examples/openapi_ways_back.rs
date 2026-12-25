// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How many writes of an API a way back can be proposed for.
//!
//! `cargo run -p gateway-undo --example openapi_ways_back -- [-v] <spec.json>...`
//! prints one line per spec and a total. `-v` prints the proposals too.

use std::collections::BTreeMap;

use gateway_undo::{Effect, openapi};
use serde_json::Value;

fn main() {
    let mut paths: Vec<String> = std::env::args().skip(1).collect();
    let show = paths.first().is_some_and(|a| a == "-v");
    if show {
        paths.remove(0);
    }
    let mut all = BTreeMap::<&str, usize>::new();
    let mut why = BTreeMap::<String, usize>::new();
    for path in &paths {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let Ok(spec) = serde_json::from_str::<Value>(&text) else {
            eprintln!("{path}: not readable as JSON");
            continue;
        };
        let mut here = BTreeMap::<&str, usize>::new();
        for proposal in openapi::propose(&spec, &|method, path| Some(format!("{method} {path}"))) {
            let rule = &proposal.block.rules[0];
            let kind = match rule.effect {
                Effect::Update => "update",
                Effect::Create => "create",
                Effect::Delete => "delete",
                Effect::Nothing | Effect::Cannot => "none",
            };
            *here.entry(kind).or_default() += 1;
            *all.entry(kind).or_default() += 1;
            if kind == "none" {
                let short: String = rule.leaves.split('`').step_by(2).collect();
                *why.entry(short).or_default() += 1;
            }
            if show {
                println!(
                    "{} {}: {}",
                    proposal.method,
                    proposal.path,
                    serde_json::to_string(&proposal.block).unwrap_or_default()
                );
            }
        }
        println!("{path} {here:?}");
    }
    let total: usize = all.values().sum();
    let found = total - all.get("none").copied().unwrap_or(0);
    println!("writes {total}, with a proposal {found}: {all:?}");
    let mut why: Vec<_> = why.into_iter().collect();
    why.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (reason, n) in why {
        println!("{n:>7}  {reason}");
    }
}
