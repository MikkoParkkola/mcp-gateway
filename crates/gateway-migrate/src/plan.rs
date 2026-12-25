// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Works out the change to `gateway.yaml` and proves it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::compile::{allow_list, both_lists};
use crate::dest::{Dest, ONLY, merge, strings};
use crate::expr::Expr;
use crate::model::{Fate, Note, OldGateway, Person, Proof, Who};
use crate::values::Secret;

mod prove;
mod refs;
mod servers;

pub use prove::{Cell, Outcome, Subject};
use refs::Refer;

/// What the person moving the gateway supplies.
pub struct Given<'a> {
    /// The value of an environment variable, when it is set.
    pub env: &'a dyn Fn(&str) -> Option<Secret>,
    /// The identity provider of people the old files know only by address or
    /// group: its issuer address and the audience of its tokens.
    pub provider: Option<(String, String)>,
    /// Let keys that already reach every server of this gateway reach the
    /// moved ones too.
    pub existing_reach_all: bool,
    /// Files of variables to name under `env_files`, where the gateway will
    /// find what `env` already finds in them.
    pub env_files: Vec<String>,
}

/// A planned move.
#[derive(Debug)]
pub struct Plan {
    /// What is added to `gateway.yaml`; an empty mapping when nothing is.
    pub delta: Value,
    /// The finished tree.
    pub after: Value,
    /// Report lines, the reader's and the plan's.
    pub notes: Vec<Note>,
    /// Every person against every server, before and after.
    pub cells: Vec<Cell>,
    /// Where anyone gained access. The move is refused unless this is empty.
    pub gained: Vec<String>,
    /// The new name of each old server, by its id.
    pub names: BTreeMap<String, String>,
    /// Variables a person must set, and where the value stands today.
    pub to_set: BTreeMap<String, String>,
}

impl Plan {
    /// Whether there is nothing to write.
    pub fn is_empty(&self) -> bool {
        self.delta.as_object().is_some_and(Map::is_empty)
    }
}

/// Plan the move of `old` into `existing`, the tree of today's
/// `gateway.yaml`.
pub fn plan(old: &OldGateway, existing: &Value, given: &Given<'_>) -> Plan {
    let mut existing = existing.clone();
    if existing.is_null() {
        existing = json!({});
    }
    let mut work = Work {
        old,
        dest: Dest::new(&existing),
        given,
        notes: old.notes.clone(),
        refer: Refer::new(given.env),
        names: BTreeMap::new(),
        delta: json!({}),
        identities: Vec::new(),
    };
    work.servers();
    work.people();
    work.env_files();
    let Work {
        mut notes,
        refer,
        names,
        delta,
        identities,
        ..
    } = work;
    let mut after = existing.clone();
    merge(&mut after, &delta);
    let proof = prove::prove(&prove::Proving {
        old,
        names: &names,
        identities: &identities,
        existing: Dest::new(&existing),
        after: Dest::new(&after),
        existing_reach_all: given.existing_reach_all,
    });
    notes.extend(proof.notes);
    notes.sort();
    notes.dedup();
    Plan {
        delta,
        after,
        notes,
        cells: proof.cells,
        gained: proof.gained,
        names,
        to_set: refer.missing(),
    }
}

struct Work<'a> {
    old: &'a OldGateway,
    dest: Dest<'a>,
    given: &'a Given<'a>,
    notes: Vec<Note>,
    refer: Refer<'a>,
    names: BTreeMap<String, String>,
    delta: Value,
    /// How each old person is known in the finished file.
    identities: Vec<Subject>,
}

impl Work<'_> {
    fn env_files(&mut self) {
        for file in &self.given.env_files {
            let there = self.dest.pointer("/env_files").and_then(Value::as_array);
            if !there.is_some_and(|l| l.iter().any(|f| f == file)) {
                put(&mut self.delta, &["env_files"], &json!([file]));
            }
        }
    }
}

/// `delta` with `value` at `path`; a list there grows by it.
fn put(delta: &mut Value, path: &[&str], value: &Value) {
    let nested = path
        .iter()
        .rev()
        .fold(value.clone(), |inner, key| json!({ *key: inner }));
    merge(delta, &nested);
}

/// A name for a file: letters, digits and `._-`, never empty.
fn tidy(name: &str) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches(['-', '.']).to_owned();
    if out.is_empty() {
        "server".to_owned()
    } else {
        out
    }
}

impl Work<'_> {
    fn note(&mut self, fate: Fate, what: &str, why: &str, todo: &str) {
        self.notes.push(Note::new(fate, what, why, todo));
    }

    /// What `person` could call, open servers included, by server id.
    fn reach(&self, person: &Person) -> BTreeMap<String, Expr> {
        let mut reach = person.access.clone();
        for (server, rule) in &self.old.open {
            let had = reach.remove(server).unwrap_or(Expr::Never);
            reach.insert(server.clone(), Expr::any([had, rule.clone()]));
        }
        reach.retain(|server, rule| !rule.is_never() && self.names.contains_key(server));
        reach
    }

    fn people(&mut self) {
        if self.old.people.is_empty() {
            if !self.dest.open() && !self.old.open.is_empty() {
                self.note(
                    Fate::Stricter,
                    "callers with no key",
                    "the old gateway asked nobody for a key; this one does, and nothing says who its callers are",
                    "give each caller an API key (mcp-gateway hash-key) whose `backends` lists the moved servers",
                );
            }
            return;
        }
        self.shut();
        let mut taken: BTreeSet<String> = self
            .dest
            .keys()
            .iter()
            .filter_map(|k| k.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        let mut digests: BTreeMap<String, String> = BTreeMap::new();
        let mut providers: BTreeSet<String> = BTreeSet::new();
        // `Everyone` last: the first matching sign-in rule is the only one
        // read, and it matches all.
        let mut people: Vec<&Person> = self.old.people.iter().collect();
        people.sort_by_key(|p| match &p.proof {
            Proof::SignIn { who, .. } => match who {
                Who::Email(_) => 1,
                Who::Group(_) => 2,
                Who::Everyone => 3,
            },
            _ => 0,
        });
        for person in people {
            let subject = match &person.proof {
                Proof::KeyDigest(digest) => {
                    if let Some(first) = digests.get(digest) {
                        let why = format!("the same key is already moved as {first:?}");
                        self.note(
                            Fate::NotCarried,
                            &format!("key {:?}", person.name),
                            &why,
                            "give this person a key of their own",
                        );
                        continue;
                    }
                    digests.insert(digest.clone(), person.name.clone());
                    self.key(person, digest, &format!("sha256:{digest}"), &mut taken)
                }
                Proof::NeedsNewKey(why) => self.new_key(person, why, &mut taken),
                Proof::SignIn { issuer, who } => {
                    self.sign_in(person, issuer.as_deref(), who, &mut providers)
                }
            };
            self.identities.push(subject);
        }
    }

    /// Ask everyone for a key from now on.
    fn shut(&mut self) {
        if !self.dest.auth_on() {
            put(&mut self.delta, &["auth", "enabled"], &json!(true));
            // The gateway refuses to start with keys and no record of calls.
            if self.dest.flag("/security/transparency_log/enabled") == Some(false) {
                let path = ["security", "transparency_log", "enabled"];
                put(&mut self.delta, &path, &json!(true));
            }
        }
        let doors = self.dest.public_doors();
        if !doors.is_empty() {
            let all = strings(self.dest.pointer("/auth/public_paths")).unwrap_or_default();
            let only: Vec<&str> = all.into_iter().filter(|p| !doors.contains(p)).collect();
            put(
                &mut self.delta,
                &["auth", "public_paths"],
                &json!({ ONLY: only }),
            );
        }
        if self.dest.open() {
            self.note(
                Fate::Stricter,
                "callers with no key",
                "the old gateway knew its callers, so this one now asks everyone for a key",
                "anyone who uses this gateway without a key today needs one: the one in auth.bearer_token, or their own under auth.api_keys",
            );
        }
    }

    /// A person whose key this gateway cannot be given: they need a new one,
    /// taken from a variable that holds its digest.
    fn new_key(&mut self, person: &Person, why: &str, taken: &mut BTreeSet<String>) -> Subject {
        let var = format!("MCP_KEY_{}", refs::var_word(&person.name));
        let digest = (self.given.env)(&var).filter(|v| v.len() == 71);
        if digest.is_some() {
            return self.key(person, &var, &format!("env:{var}"), taken);
        }
        self.note(
            Fate::NeedsYou,
            &format!("{} ({})", person.name, person.at),
            &format!("needs a new key: {why}"),
            &format!(
                "make a key, put what `mcp-gateway hash-key` prints for it in the variable {var}, and run the move again"
            ),
        );
        Subject::Waiting(person.name.clone())
    }

    fn key(
        &mut self,
        person: &Person,
        digest: &str,
        spec: &str,
        taken: &mut BTreeSet<String>,
    ) -> Subject {
        let there = self
            .dest
            .keys()
            .iter()
            .any(|k| k.get("key_sha256").and_then(Value::as_str) == Some(spec));
        if there {
            return Subject::Key(spec.to_owned());
        }
        let reach = self.reach(person);
        if reach.is_empty() {
            self.note(
                Fate::NotCarried,
                &format!("{} ({})", person.name, person.at),
                "the old gateway let this key call no tool",
                "nothing, or give the person a key with the servers they need",
            );
            return Subject::Waiting(person.name.clone());
        }
        let mut name = tidy(&person.name);
        if taken.contains(&name) {
            name = format!(
                "{name}-{}",
                &digest.to_ascii_lowercase()[..6.min(digest.len())]
            );
            self.note(
                Fate::Changed,
                &format!("{} ({})", person.name, person.at),
                &format!("another key has that name, so this one is called {name}"),
                "nothing, or rename it under auth.api_keys",
            );
        }
        taken.insert(name.clone());
        let mut backends = Vec::new();
        let mut allowed = Vec::new();
        let mut denied = Vec::new();
        let mut limited = false;
        for (id, rule) in &reach {
            let Some(server) = self.old.server(id) else {
                continue;
            };
            let to = &self.names[id];
            let lists = both_lists(
                &Expr::all([server.rule.clone(), rule.clone()]),
                &server.tools,
            );
            if lists.is_nothing() {
                continue;
            }
            backends.push(to.clone());
            match lists.allow {
                Some(list) => {
                    limited = true;
                    allowed.extend(list.iter().map(|t| format!("{to}:{t}")));
                }
                None => allowed.push(format!("{to}:*")),
            }
            denied.extend(lists.deny.iter().map(|t| format!("{to}:{t}")));
        }
        let mut entry = json!({ "name": name, "key_sha256": spec, "backends": backends });
        if limited {
            entry["allowed_tools"] = json!(allowed);
        }
        if !denied.is_empty() {
            entry["denied_tools"] = json!(denied);
        }
        if let Some(limit) = person.per_minute {
            entry["rate_limit"] = json!(limit);
        }
        if let Some(end) = &person.expires_at {
            entry["expires_at"] = json!(end);
        }
        put(&mut self.delta, &["auth", "api_keys"], &json!([entry]));
        self.budget(person, &name);
        Subject::Key(spec.to_owned())
    }

    fn budget(&mut self, person: &Person, key: &str) {
        let Some(limit) = person.per_day_usd else {
            return;
        };
        put(
            &mut self.delta,
            &["cost_governance", "budgets", "per_key", key],
            &json!(limit),
        );
        if self.dest_flag("/cost_governance/enabled") != Some(true) {
            put(
                &mut self.delta,
                &["cost_governance", "enabled"],
                &json!(true),
            );
        }
    }

    fn dest_flag(&self, path: &str) -> Option<bool> {
        self.dest.flag(path)
    }

    fn sign_in(
        &mut self,
        person: &Person,
        issuer: Option<&str>,
        who: &Who,
        providers: &mut BTreeSet<String>,
    ) -> Subject {
        let given = self.given.provider.clone();
        let Some(issuer) = issuer
            .map(str::to_owned)
            .or(given.as_ref().map(|g| g.0.clone()))
        else {
            self.note(
                Fate::NeedsYou,
                &format!("{} ({})", person.name, person.at),
                "the old files name this person or group but not the identity provider that knows them",
                "run the move again with --issuer and --audience of the provider they sign in with",
            );
            return Subject::Waiting(person.name.clone());
        };
        let subject = Subject::SignIn {
            issuer: issuer.clone(),
            who: who.clone(),
        };
        let mut matching = json!({ "issuer": issuer });
        match who {
            Who::Email(e) => matching["email"] = json!(e),
            Who::Group(g) => matching["group"] = json!(g),
            Who::Everyone => {}
        }
        if self
            .dest
            .sign_in_rules()
            .iter()
            .any(|r| r.get("match") == Some(&matching))
        {
            return subject;
        }
        let mut backends = Vec::new();
        let mut tools = Vec::new();
        for (id, rule) in &self.reach(person) {
            let Some(server) = self.old.server(id) else {
                continue;
            };
            let to = &self.names[id];
            match allow_list(rule, &server.tools) {
                None => tools.push(format!("{to}:*")),
                Some(list) if list.is_empty() => continue,
                Some(list) => tools.extend(list.iter().map(|t| format!("{to}:{t}"))),
            }
            backends.push(to.clone());
        }
        if backends.is_empty() {
            return Subject::Waiting(person.name.clone());
        }
        if providers.insert(issuer.clone()) {
            self.provider(&issuer, given.map(|g| g.1), who);
        }
        let mut scopes = json!({ "backends": backends, "tools": tools });
        if let Some(limit) = person.per_minute {
            scopes["rate_limit"] = json!(limit);
        }
        put(
            &mut self.delta,
            &["key_server", "policies"],
            &json!([{ "match": matching, "scopes": scopes }]),
        );
        subject
    }

    fn provider(&mut self, issuer: &str, audience: Option<String>, who: &Who) {
        if self.dest_flag("/key_server/enabled") != Some(true) {
            put(&mut self.delta, &["key_server", "enabled"], &json!(true));
        }
        if self.dest.provider(issuer) {
            return;
        }
        let audience = audience.unwrap_or_else(|| "mcp-gateway".to_owned());
        let mut entry = json!({ "issuer": issuer, "audiences": [audience] });
        if matches!(who, Who::Email(_)) {
            entry["email_trusted"] = json!(true);
        }
        put(&mut self.delta, &["key_server", "oidc"], &json!([entry]));
        self.note(
            Fate::NeedsYou,
            &format!("sign-in at {issuer}"),
            "people now sign in through the key server of this gateway",
            &format!(
                "check that the provider issues tokens for the audience {audience:?} and that its users cannot edit their own address or groups"
            ),
        );
    }
}
