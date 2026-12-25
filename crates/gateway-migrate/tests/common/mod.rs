// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A move from texts, and a second opinion on who may call what.
#![allow(dead_code)]

use std::collections::BTreeMap;

use gateway_migrate::model::{OldGateway, Product};
use gateway_migrate::plan::{Given, Plan, plan};
use gateway_migrate::read::{File, Source, read};
use gateway_migrate::values::Secret;
use serde_json::Value;

/// The gateway's own YAML reader.
#[path = "../../../../src/yaml/mod.rs"]
#[allow(warnings, clippy::all, clippy::pedantic)]
pub mod yaml;

pub fn parse(text: &str) -> Result<Value, String> {
    yaml::from_str(text).map_err(|e| e.to_string())
}

pub struct Move {
    pub old: OldGateway,
    pub plan: Plan,
}

#[derive(Default)]
pub struct Setup<'a> {
    pub env: &'a [(&'a str, &'a str)],
    pub existing: &'a str,
    pub provider: Option<(&'a str, &'a str)>,
    pub reach_all: bool,
}

pub fn try_move(
    product: Product,
    files: &[(&str, &str)],
    setup: &Setup<'_>,
) -> Result<Move, String> {
    let files: Vec<File> = files
        .iter()
        .map(|(n, t)| File {
            name: (*n).to_owned(),
            text: (*t).to_owned(),
        })
        .collect();
    let vars: BTreeMap<String, String> = setup
        .env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let env = |name: &str| vars.get(name).map(Secret::new);
    let old = read(
        product,
        &Source {
            files: &files,
            parse: &parse,
            env: &env,
            now: "2026-12-25T00:00:00Z",
        },
    )?;
    let given = Given {
        env: &env,
        provider: setup.provider.map(|(i, a)| (i.to_owned(), a.to_owned())),
        existing_reach_all: setup.reach_all,
        env_files: Vec::new(),
    };
    let existing = parse(setup.existing).expect("the test's own file");
    let plan = plan(&old, &existing, &given);
    Ok(Move { old, plan })
}

pub fn move_it(product: Product, files: &[(&str, &str)], env: &[(&str, &str)]) -> Move {
    let setup = Setup {
        env,
        ..Setup::default()
    };
    try_move(product, files, &setup).expect("it reads")
}

pub fn digest(key: &str) -> String {
    format!("sha256:{}", Secret::new(key).digest())
}

fn pattern(p: &str, tool: &str) -> bool {
    p.strip_suffix('*')
        .map_or(p == tool, |start| tool.starts_with(start))
}

fn list(v: &Value) -> Option<Vec<&str>> {
    v.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
}

/// `src/security/policy.rs` and `src/gateway/auth` in a dozen lines, written
/// apart from the crate's own reading of the finished file.
pub fn key_may(after: &Value, key: &Value, server: &str, tool: &str) -> bool {
    const BUILT_IN: &[&str] = &[
        "write_file",
        "delete_file",
        "run_command",
        "execute_command",
        "shell_exec",
    ];
    let policy = &after["security"]["tool_policy"];
    let hit = |l: &Value| {
        list(l)
            .unwrap_or_default()
            .iter()
            .any(|p| pattern(p, tool) || pattern(p, &format!("{server}:{tool}")))
    };
    let by_policy = if policy["enabled"] == Value::Bool(false) || hit(&policy["allow"]) {
        true
    } else if hit(&policy["deny"])
        || (policy["use_default_deny"] != Value::Bool(false) && BUILT_IN.contains(&tool))
    {
        false
    } else {
        policy["default_action"] != "deny"
    };
    let spelled = |l: &Value| {
        list(l).map(|l| {
            l.iter()
                .any(|p| pattern(p, tool) || pattern(p, &format!("{server}:{tool}")))
        })
    };
    by_policy
        && list(&key["backends"])
            .unwrap_or_default()
            .iter()
            .any(|b| *b == "*" || *b == server)
        && spelled(&key["allowed_tools"]).unwrap_or(true)
        && !spelled(&key["denied_tools"]).unwrap_or(false)
}

impl Move {
    pub fn key(&self, spec: &str) -> Option<&Value> {
        self.plan.after["auth"]["api_keys"]
            .as_array()?
            .iter()
            .find(|k| k["key_sha256"] == spec)
    }

    pub fn key_named(&self, name: &str) -> &Value {
        self.plan.after["auth"]["api_keys"]
            .as_array()
            .and_then(|l| l.iter().find(|k| k["name"] == name))
            .unwrap_or_else(|| panic!("no key {name} in {:#}", self.plan.after["auth"]))
    }

    /// Whether the holder of `key` may call; `server` by its old name.
    pub fn may(&self, key: &Value, server: &str, tool: &str) -> bool {
        let name = self
            .old
            .servers
            .iter()
            .find(|s| s.name == server)
            .and_then(|s| self.plan.names.get(&s.id));
        name.is_some_and(|n| key_may(&self.plan.after, key, n, tool))
    }

    /// Check a table of `key, server, tool, may`.
    pub fn check(&self, name: &str, table: &[(&str, &str, bool)]) {
        assert_eq!(self.plan.gained, Vec::<String>::new());
        assert_eq!(
            self.plan.after["auth"]["enabled"], true,
            "a gateway with people asks who calls"
        );
        let key = self.key_named(name);
        for (server, tool, may) in table {
            assert_eq!(
                self.may(key, server, tool),
                *may,
                "{name} calling {server}:{tool}\n{:#}\n{:#}",
                key,
                self.plan.after["security"]
            );
        }
    }

    pub fn backend(&self, server: &str) -> &Value {
        let id = self
            .old
            .servers
            .iter()
            .find(|s| s.name == server)
            .map(|s| &s.id);
        let name = id
            .and_then(|id| self.plan.names.get(id))
            .unwrap_or_else(|| panic!("{server} was not carried"));
        &self.plan.after["backends"][name]
    }

    pub fn off(&self, server: &str) -> bool {
        self.backend(server)["enabled"] == false
    }

    pub fn noted(&self, words: &str) -> bool {
        self.plan
            .notes
            .iter()
            .any(|n| format!("{} {} {}", n.what, n.why, n.todo).contains(words))
    }

    /// Everything a person might see or find on disk.
    pub fn everything(&self) -> String {
        format!(
            "{}\n{}\n{:?}\n{:?}",
            gateway_migrate::report::text(&self.old, &self.plan),
            gateway_migrate::report::json(&self.old, &self.plan),
            self.plan,
            self.old
        )
    }
}

/// A table: its name, columns and rows.
pub type Table<'a> = (&'a str, &'a [&'a str], &'a [&'a [&'a str]]);

/// A plain dump of `tables`: name, columns, rows; `~` is null.
pub fn dump(tables: &[Table<'_>]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("--\n-- PostgreSQL database dump\n--\n\n");
    for (name, columns, rows) in tables {
        let _ = writeln!(
            out,
            "COPY public.{name} ({}) FROM stdin;",
            columns.join(", ")
        );
        for row in *rows {
            let cells: Vec<String> = row
                .iter()
                .map(|c| {
                    if *c == "~" {
                        "\\N".to_owned()
                    } else {
                        c.replace('\\', "\\\\")
                    }
                })
                .collect();
            out += &cells.join("\t");
            out += "\n";
        }
        out += "\\.\n\n";
    }
    out + "--\n-- PostgreSQL database dump complete\n--\n"
}
