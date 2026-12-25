// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Compares who could call what with who will be able to.
//!
//! "Will be able to" is read from the finished file, with every moved server
//! taken as switched on. Three kinds of caller are compared: every person of
//! the old gateway, callers with no key, and the callers this gateway already
//! had, who must not find new servers within reach.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::compile::{both_lists, callable};
use crate::dest::{BUILT_IN_DENIES, Dest, strings};
use crate::expr::{Expr, Point, compare};
use crate::model::{Fate, Note, OldGateway, Proof, Who};

/// How a person of the old gateway is known in the finished file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// By the key with this `key_sha256`.
    Key(String),
    /// By a sign-in.
    SignIn {
        /// The provider.
        issuer: String,
        /// Which users.
        who: Who,
    },
    /// Not yet: they wait for a key or a provider.
    Waiting(String),
}

/// What became of one person's access to one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Exactly as before, tools added later included.
    Same,
    /// As before, save the tool names this gateway refuses to everyone by
    /// default; the old rules named none of them.
    SaveDefaults,
    /// Less than before; where.
    Stricter(Vec<String>),
    /// The rule is ready, and waits for a key or a provider.
    Waiting,
    /// Nothing is left of it.
    Gone,
}

/// One person against one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    /// The person, or "anyone".
    pub person: String,
    /// The server, by its old name.
    pub server: String,
    /// What became of the access.
    pub outcome: Outcome,
}

/// What [`prove`] compares.
pub struct Proving<'a> {
    /// The old gateway.
    pub old: &'a OldGateway,
    /// New names of its servers.
    pub names: &'a BTreeMap<String, String>,
    /// How each old person is known now.
    pub identities: &'a [Subject],
    /// Today's file.
    pub existing: Dest<'a>,
    /// The finished file.
    pub after: Dest<'a>,
    /// Whether the person agreed that wide keys reach the moved servers.
    pub existing_reach_all: bool,
}

/// The verdict.
#[derive(Debug, Default)]
pub struct Verdict {
    /// Every person against every server.
    pub cells: Vec<Cell>,
    /// Where anyone gained.
    pub gained: Vec<String>,
    /// Report lines.
    pub notes: Vec<Note>,
}

/// Compare every caller on every moved server.
pub fn prove(p: &Proving<'_>) -> Verdict {
    let mut out = Verdict::default();
    let anyone_after = |server: &str| {
        if p.after.open() {
            p.after.server_rule(server)
        } else {
            Expr::Never
        }
    };
    for server in &p.old.servers {
        let rule = &server.rule;
        let open = p.old.open.get(&server.id).cloned().unwrap_or(Expr::Never);
        let Some(name) = p.names.get(&server.id) else {
            for person in callers(p.old, &server.id) {
                out.cells.push(Cell {
                    person,
                    server: server.name.clone(),
                    outcome: Outcome::Gone,
                });
            }
            continue;
        };
        let before_open = Expr::all([rule.clone(), open.clone()]);
        let after_open = anyone_after(name);
        out.judge(
            "anyone",
            &server.name,
            &before_open,
            &after_open,
            &server.tools,
            false,
        );
        for person in &p.old.people {
            let own = person
                .access
                .get(&server.id)
                .cloned()
                .unwrap_or(Expr::Never);
            let before = Expr::all([rule.clone(), Expr::any([own, open.clone()])]);
            let who = known_as(p, person);
            let waiting = matches!(who, None | Some(Subject::Waiting(_)));
            let grant = match who {
                Some(Subject::Key(spec)) => {
                    key_with(p.after, &spec).map_or(Expr::Never, |k| Dest::key_rule(k, name))
                }
                Some(Subject::SignIn { issuer, who }) => p
                    .after
                    .sign_in_rule(&issuer, std::slice::from_ref(&who))
                    .map_or(Expr::Never, |r| Dest::sign_in_grant(r, name)),
                _ => Expr::Never,
            };
            let after = Expr::any([
                Expr::all([p.after.server_rule(name), grant]),
                after_open.clone(),
            ]);
            out.judge(
                &person.name,
                &server.name,
                &before,
                &after,
                &server.tools,
                waiting,
            );
        }
        if p.existing.backend(name).is_none() {
            out.already_here(p, &server.name, name);
        }
    }
    out.administrators(p);
    out.mixed_sign_ins(p);
    out.limits(p);
    out
}

fn callers(old: &OldGateway, server: &str) -> Vec<String> {
    let mut out: Vec<String> = old
        .people
        .iter()
        .filter(|x| x.access.get(server).is_some_and(|e| !e.is_never()))
        .map(|x| x.name.clone())
        .collect();
    if old.open.get(server).is_some_and(|e| !e.is_never()) {
        out.push("anyone".to_owned());
    }
    out
}

fn known_as(p: &Proving<'_>, person: &crate::model::Person) -> Option<Subject> {
    match &person.proof {
        Proof::KeyDigest(d) => {
            let spec = format!("sha256:{d}");
            key_with(p.after, &spec).map(|_| Subject::Key(spec))
        }
        Proof::NeedsNewKey(_) => {
            let spec = format!("env:MCP_KEY_{}", super::refs::var_word(&person.name));
            key_with(p.after, &spec).map(|_| Subject::Key(spec))
        }
        Proof::SignIn { issuer, who } => p.identities.iter().find_map(|s| match s {
            Subject::SignIn { issuer: i, who: w }
                if w == who && issuer.as_ref().is_none_or(|old| old == i) =>
            {
                Some(s.clone())
            }
            _ => None,
        }),
    }
}

fn key_with<'a>(dest: Dest<'a>, spec: &str) -> Option<&'a Value> {
    dest.keys()
        .iter()
        .find(|k| k.get("key_sha256").and_then(Value::as_str) == Some(spec))
}

/// Whether `point` is lost to the built-in denials alone, with nothing in the
/// old files to say that such a tool is there.
fn by_default(point: &Point, before: &Expr, known: &BTreeSet<String>) -> bool {
    match point {
        Point::Name(n) => {
            BUILT_IN_DENIES.contains(&n.as_str()) && !known.contains(n) && !before.names_tool(n)
        }
        Point::Rest(_) => false,
    }
}

fn can_exist(point: &Point) -> bool {
    match point {
        Point::Name(n) => callable(n),
        Point::Rest(p) => callable(p),
    }
}

impl Verdict {
    fn judge(
        &mut self,
        person: &str,
        server: &str,
        before: &Expr,
        after: &Expr,
        known: &BTreeSet<String>,
        waiting: bool,
    ) {
        let mut difference = compare(before, after, known);
        // Nobody misses a name no tool can have, unless the old files hold it.
        difference.lost.retain(|p| {
            can_exist(p) || matches!(p, Point::Name(n) if known.contains(n) || before.names_tool(n))
        });
        // A tool whose name mcp-gateway refuses can be called by nobody here.
        for point in difference.gained.iter().filter(|p| can_exist(p)) {
            self.gained.push(format!(
                "{person} would gain {} on {server:?}",
                point.describe()
            ));
        }
        if before.is_never() {
            return;
        }
        // Someone who waits for a key gets nothing by it when no part of their
        // rule can be written.
        let empty = waiting && both_lists(before, known).is_nothing();
        let outcome = if empty {
            Outcome::Gone
        } else if waiting {
            Outcome::Waiting
        } else if difference.lost.is_empty() {
            Outcome::Same
        } else if after.is_never() {
            Outcome::Gone
        } else if difference.lost.iter().all(|p| by_default(p, before, known)) {
            self.notes.push(Note::new(
                Fate::Stricter,
                "tools whose name says they write, delete or run",
                format!(
                    "this gateway refuses {} names to everyone by default (security.tool_policy): {}",
                    BUILT_IN_DENIES.len(),
                    BUILT_IN_DENIES.join(", ")
                ),
                "where someone needs one, add `server:tool` to security.tool_policy.allow",
            ));
            Outcome::SaveDefaults
        } else {
            Outcome::Stricter(difference.lost.iter().map(Point::describe).collect())
        };
        if matches!(outcome, Outcome::Stricter(_) | Outcome::Gone) {
            self.lost(person, server, before, &outcome);
        }
        self.cells.push(Cell {
            person: person.to_owned(),
            server: server.to_owned(),
            outcome,
        });
    }

    /// Name what one person can no longer call on one server.
    fn lost(&mut self, person: &str, server: &str, before: &Expr, outcome: &Outcome) {
        let (fate, mut why) = match outcome {
            Outcome::Stricter(lost) => (
                Fate::Stricter,
                format!("no longer allowed: {}", lost.join("; ")),
            ),
            _ if person == "anyone" => (
                Fate::NotCarried,
                "a caller without a key can call none of its tools here".to_owned(),
            ),
            _ => (
                Fate::NotCarried,
                "none of its tools can be called".to_owned(),
            ),
        };
        let mut beyond = before.beyond_prefix();
        beyond.sort();
        beyond.dedup();
        if !beyond.is_empty() {
            why.extend([
                " (rules here know exact names and prefix* only, not ",
                &beyond.join(", "),
                ")",
            ]);
        }
        self.notes.push(Note::new(
            fate,
            format!("{person} on server {server:?}"),
            why,
            if person == "anyone" {
                "give those callers a key with the tools they need"
            } else {
                "add the tools they need by name to their allowed_tools"
            },
        ));
    }

    /// Callers this gateway already had, against a server they never had.
    fn already_here(&mut self, p: &Proving<'_>, server: &str, name: &str) {
        let mut wide = Vec::new();
        for key in p.existing.keys() {
            let who = key.get("name").and_then(Value::as_str).unwrap_or("a key");
            if key.get("admin").and_then(Value::as_bool) == Some(true)
                || Dest::key_rule(key, name).is_never()
            {
                continue;
            }
            wide.push(format!("the key {who:?}"));
        }
        for rule in p.existing.sign_in_rules() {
            if !Dest::sign_in_grant(rule, name).is_never() {
                wide.push("a sign-in rule for every server".to_owned());
            }
        }
        for who in wide {
            if p.existing_reach_all {
                self.notes.push(Note::new(
                    Fate::Changed,
                    who,
                    "it reaches every server of this gateway, the moved ones included, as you agreed",
                    "nothing, or list the servers it may reach",
                ));
            } else {
                self.gained.push(format!(
                    "{who}, already on this gateway, would reach the moved server {server:?} because it reaches every server"
                ));
            }
        }
    }

    /// Whoever runs this gateway can reach all of it, and is told so.
    fn administrators(&mut self, p: &Proving<'_>) {
        let bearer = p.existing.pointer("/auth/bearer_token").is_some();
        let mut who: Vec<String> = p
            .existing
            .keys()
            .iter()
            .filter(|k| k.get("admin").and_then(Value::as_bool) == Some(true))
            .map(|k| {
                let name = k.get("name").and_then(Value::as_str);
                format!("the admin key {:?}", name.unwrap_or("without a name"))
            })
            .collect();
        if bearer {
            who.push("auth.bearer_token".to_owned());
        }
        if !who.is_empty() && !p.names.is_empty() {
            self.notes.push(Note::new(
                Fate::Changed,
                format!("who runs this gateway: {}", who.join(", ")),
                "administrators reach every server, the moved ones included",
                "nothing, if only administrators of this gateway hold these",
            ));
        }
    }

    /// A person in two groups is judged by the first matching rule alone:
    /// check every pair of the moved sign-ins.
    fn mixed_sign_ins(&mut self, p: &Proving<'_>) {
        let signs: Vec<_> = p
            .old
            .people
            .iter()
            .filter_map(|x| match known_as(p, x) {
                Some(Subject::SignIn { issuer, who }) => Some((x, issuer, who)),
                _ => None,
            })
            .collect();
        for (i, (a, issuer, who_a)) in signs.iter().enumerate() {
            for (b, other, who_b) in &signs[i + 1..] {
                if issuer != other {
                    continue;
                }
                let Some(rule) = p
                    .after
                    .sign_in_rule(issuer, &[who_a.clone(), who_b.clone()])
                else {
                    continue;
                };
                for server in &p.old.servers {
                    let Some(name) = p.names.get(&server.id) else {
                        continue;
                    };
                    let grant = |x: &crate::model::Person| {
                        x.access.get(&server.id).cloned().unwrap_or(Expr::Never)
                    };
                    let open = p.old.open.get(&server.id).cloned().unwrap_or(Expr::Never);
                    let before =
                        Expr::all([server.rule.clone(), Expr::any([grant(a), grant(b), open])]);
                    let after =
                        Expr::all([p.after.server_rule(name), Dest::sign_in_grant(rule, name)]);
                    let difference = compare(&before, &after, &server.tools);
                    for point in difference.gained.iter().filter(|p| can_exist(p)) {
                        self.gained.push(format!(
                            "someone who is both {} and {} would gain {} on {:?}",
                            a.name,
                            b.name,
                            point.describe(),
                            server.name
                        ));
                    }
                    if !difference.lost.is_empty() {
                        self.notes.push(Note::new(
                            Fate::Stricter,
                            format!("people who are both {} and {}", a.name, b.name),
                            "the old gateway added their rules together; here the first matching sign-in rule is the only one read",
                            "put them in one group, or add a sign-in rule for them before the others",
                        ));
                    }
                }
            }
        }
    }

    /// A limit must not come out wider than it was.
    fn limits(&mut self, p: &Proving<'_>) {
        for person in &p.old.people {
            let Some(Subject::Key(spec)) = known_as(p, person) else {
                continue;
            };
            let Some(key) = key_with(p.after, &spec) else {
                continue;
            };
            if strings(key.get("backends")).unwrap_or_default().is_empty() {
                continue;
            }
            if let Some(was) = person.per_minute {
                let now = key.get("rate_limit").and_then(Value::as_u64).unwrap_or(0);
                if now == 0 || now > u64::from(was) {
                    self.gained.push(format!(
                        "{} would be allowed more calls a minute than {was}",
                        person.name
                    ));
                }
            }
            if let Some(end) = &person.expires_at
                && key.get("expires_at").and_then(Value::as_str) != Some(end)
            {
                self.gained.push(format!(
                    "the key of {} would no longer end at {end}",
                    person.name
                ));
            }
        }
    }
}
