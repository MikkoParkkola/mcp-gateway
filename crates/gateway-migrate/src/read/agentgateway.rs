// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! agentgateway, its MCP part.
//!
//! Follows `github.com/agentgateway/agentgateway` at `86fef7a4` (Apache-2.0):
//! `crates/agentgateway/src/types/local.rs` (the file format),
//! `http/apikey.rs`, `http/jwt.rs`, and the rule sets of `mcp/rbac.rs`.
//!
//! - Servers are `targets` of an `mcp` backend, under `binds`, `routes`,
//!   `backends`, or the top-level `mcp` with its `endpoints`.
//! - Rules (`mcpAuthorization.rules`, CEL): any `deny` that holds refuses; all
//!   `require` must hold; then any `allow` that holds allows. With allow rules
//!   and none holding the call is refused; with only denials it is allowed. A
//!   condition that ends in an error does not hold.
//! - `apiKey` and `jwtAuth` let a caller with no key or token through unless
//!   `mode: strict`; `optional` is the default.
//! - Everything under `llm` is model routing, which mcp-gateway does not do.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::Source;
use super::cel::{self, Thing};
use super::litellm::args;
use crate::expr::Expr;
use crate::model::{Fate, OldGateway, Person, Product, Proof, Server, Transport, Who};
use crate::obj::{Obj, empty, texts};
use crate::values::{Refs, Secret, Template, read as value};

/// Policies that change neither who gets in nor what they may call.
const QUIET: &[&str] = &[
    "cors",
    "responseHeaderModifier",
    "requestRedirect",
    "urlRewrite",
    "timeout",
    "retry",
    "backendTLS",
    "backendTunnel",
    "requestMirror",
    "directResponse",
    "logging",
    "tracing",
    "accessLog",
    "metrics",
    "a2a",
    "http",
    "tcp",
    "health",
    "ai",
    "backendAuth",
    "requestHeaderModifier",
    "transformations",
];

/// A person, and what a path in a condition is for them.
type Caller = (Person, Box<dyn Fn(&str) -> Thing>);

/// Everything that stands between a caller and a set of targets.
struct Door<'a> {
    at: String,
    targets: Vec<(&'a Value, String)>,
    /// Policies from the outside in.
    policies: Vec<(&'a Value, String)>,
    /// A condition of the route itself this crate cannot carry.
    condition: Option<String>,
}

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::AgentGateway);
    let docs = source.docs()?;
    let mut ids = BTreeMap::new();
    let mut any = false;
    for doc in &docs {
        let Some(root) = doc.tree.as_object() else {
            continue;
        };
        if ![
            "binds",
            "mcp",
            "routes",
            "backends",
            "llm",
            "gateways",
            "config",
            "listeners",
        ]
        .iter()
        .any(|k| root.contains_key(*k))
        {
            continue;
        }
        any = true;
        if root.get("apiVersion").is_some() {
            return Err(format!(
                "{} is a Kubernetes resource; give the file agentgateway itself runs with (agentgateway -f)",
                doc.name
            ));
        }
        if root.get("llm").is_some_and(|v| !empty(v)) {
            old.note(
                Fate::ByDesign,
                format!("llm ({})", doc.name),
                "model routing; mcp-gateway routes tools, and the client calls its model itself",
                "keep agentgateway for the models, and point only the MCP clients here",
            );
        }
        for door in doors(&doc.tree, doc.name) {
            pass(&mut old, &mut ids, &door)?;
        }
    }
    if !any {
        return Err("none of the files is a configuration of agentgateway".to_owned());
    }
    Ok(old)
}

fn items<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = (usize, &'a Value)> {
    v.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn doors<'a>(root: &'a Value, file: &str) -> Vec<Door<'a>> {
    let mut out = Vec::new();
    let global: Vec<(&Value, String)> = root
        .get("policies")
        .filter(|p| p.is_object())
        .map(|p| (p, format!("{file}, policies")))
        .into_iter()
        .collect();
    // Named backends, for routes that point at them.
    let named: BTreeMap<&str, &Value> = items(root, "backends")
        .filter_map(|(_, b)| Some((b.get("name")?.as_str()?, b)))
        .collect();
    let mut route = |r: &'a Value, at: String, outer: Vec<(&'a Value, String)>| {
        let mut policies = outer;
        policies.extend(r.get("policies").map(|p| (p, format!("{at}, policies"))));
        let condition = items(r, "matches")
            .any(|(_, m)| {
                ["headers", "query", "method"]
                    .iter()
                    .any(|k| m.get(*k).is_some_and(|v| !empty(v)))
            })
            .then(|| "the route's own conditions on headers, query or method".to_owned());
        for (i, b) in items(r, "backends") {
            let b = b
                .get("backend")
                .and_then(Value::as_str)
                .and_then(|n| named.get(n.trim_start_matches('/')))
                .copied()
                .unwrap_or(b);
            let Some(mcp) = b.get("mcp") else { continue };
            let at = format!("{at}, backends[{i}].mcp");
            let mut policies = policies.clone();
            policies.extend(b.get("policies").map(|p| (p, format!("{at}, policies"))));
            out.push(Door {
                targets: items(mcp, "targets")
                    .map(|(j, t)| (t, format!("{at}.targets[{j}]")))
                    .collect(),
                at,
                policies,
                condition: condition.clone(),
            });
        }
    };
    for (i, bind) in items(root, "binds") {
        for (j, listener) in items(bind, "listeners") {
            let mut outer = global.clone();
            outer.extend(
                listener
                    .get("policies")
                    .map(|p| (p, format!("{file}, binds[{i}].listeners[{j}].policies"))),
            );
            for (k, r) in items(listener, "routes") {
                route(
                    r,
                    format!("{file}, binds[{i}].listeners[{j}].routes[{k}]"),
                    outer.clone(),
                );
            }
        }
    }
    let mut at_gateways = global.clone();
    for (name, g) in root
        .get("gateways")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        at_gateways.extend(
            g.get("policies")
                .map(|p| (p, format!("{file}, gateways.{name}.policies"))),
        );
    }
    for (k, r) in items(root, "routes") {
        route(r, format!("{file}, routes[{k}]"), at_gateways.clone());
    }
    if let Some(mcp) = root.get("mcp") {
        let at = format!("{file}, mcp");
        let mut top = at_gateways;
        top.extend(mcp.get("policies").map(|p| (p, format!("{at}.policies"))));
        out.push(Door {
            targets: items(mcp, "targets")
                .map(|(j, t)| (t, format!("{at}.targets[{j}]")))
                .collect(),
            at: at.clone(),
            policies: top.clone(),
            condition: None,
        });
        for (e, endpoint) in items(mcp, "endpoints") {
            let at = format!("{at}.endpoints[{e}]");
            let mut policies = top.clone();
            policies.extend(
                endpoint
                    .get("policies")
                    .map(|p| (p, format!("{at}.policies"))),
            );
            out.push(Door {
                targets: items(endpoint, "targets")
                    .map(|(j, t)| (t, format!("{at}.targets[{j}]")))
                    .collect(),
                at,
                policies,
                condition: None,
            });
        }
    }
    out
}

/// One set of rules.
#[derive(Default)]
struct Set<'a> {
    allow: Vec<&'a str>,
    deny: Vec<&'a str>,
    require: Vec<&'a str>,
}

impl Set<'_> {
    fn tools(&self, lookup: cel::Lookup<'_>) -> Expr {
        let of = |rules: &[&str]| -> Vec<Expr> {
            rules
                .iter()
                .map(|r| cel::condition(r, lookup).yes)
                .collect()
        };
        let mut parts = vec![Expr::any(of(&self.deny)).negate()];
        parts.extend(of(&self.require));
        if !self.allow.is_empty() {
            parts.push(Expr::any(of(&self.allow)));
        }
        Expr::all(parts)
    }
}

/// The policies of one door, inner ones over outer ones; rules add up.
#[derive(Default)]
struct Rules<'a> {
    /// `mcpAuthorization`.
    mcp: Set<'a>,
    /// `authorization`, about the request that carries the call.
    http: Set<'a>,
    api_key: Option<&'a Value>,
    jwt: Vec<&'a Value>,
    limits: Vec<&'a Value>,
    unknown: Vec<String>,
}

impl<'a> Rules<'a> {
    fn add(&mut self, policies: &'a Value) {
        let Some(o) = Obj::new(policies) else { return };
        o.skip(QUIET);
        for (key, set) in [
            ("mcpAuthorization", &mut self.mcp),
            ("authorization", &mut self.http),
        ] {
            let Some(rules) = o.get(key) else { continue };
            for (_, rule) in items(rules, "rules") {
                match rule {
                    Value::String(allow) => set.allow.push(allow),
                    rule => {
                        let kinds = [("allow", 0), ("deny", 1), ("require", 2)];
                        match kinds
                            .iter()
                            .find_map(|(k, n)| Some((rule.get(*k)?.as_str()?, *n)))
                        {
                            Some((r, 0)) => set.allow.push(r),
                            Some((r, 1)) => set.deny.push(r),
                            Some((r, _)) => set.require.push(r),
                            None => self
                                .unknown
                                .push(format!("a rule of {key} this version does not know")),
                        }
                    }
                }
            }
        }
        self.api_key = o.get("apiKey").or(self.api_key);
        if let Some(jwt) = o.first(&["mcpAuthentication", "jwtAuth"]) {
            self.jwt = match jwt.get("providers").and_then(Value::as_array) {
                Some(all) => all.iter().collect(),
                None => vec![jwt],
            };
        }
        if let Some(limits) = o.get("localRateLimit").and_then(Value::as_array) {
            self.limits = limits.iter().collect();
        }
        self.unknown
            .extend(o.unread().iter().map(|k| format!("the policy {k}")));
    }

    /// The tools `target` offers a caller for whom paths look up so.
    fn tools(&self, lookup: cel::Lookup<'_>) -> Expr {
        let request = |path: &str| {
            if path.starts_with("mcp") {
                Thing::Unknown(format!("the request rule on {path}"))
            } else {
                lookup(path)
            }
        };
        let mut parts = vec![self.mcp.tools(lookup), self.http.tools(&request)];
        parts.extend(self.unknown.iter().map(|u| Expr::Unknown(u.clone())));
        Expr::all(parts)
    }

    fn strict(v: &Value) -> bool {
        v.get("mode")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("strict"))
    }

    /// Every address and group a token rule names.
    fn token_people(&self) -> BTreeSet<Who> {
        let mut out = BTreeSet::from([Who::Everyone]);
        for rule in self
            .mcp
            .allow
            .iter()
            .chain(&self.mcp.require)
            .chain(&self.http.allow)
        {
            for (_, [path, quoted]) in
                captures(r#"jwt\.([A-Za-z_]+)\s*==\s*["']([^"']+)["']"#, rule)
            {
                if path == "email" {
                    out.insert(Who::Email(quoted.to_owned()));
                }
            }
            for (_, [group, path]) in captures(r#"["']([^"']+)["']\s+in\s+jwt\.([A-Za-z_]+)"#, rule)
            {
                if path == "groups" {
                    out.insert(Who::Group(group.to_owned()));
                }
            }
            for (_, [group]) in captures(r#"jwt\.groups\.contains\(\s*["']([^"']+)["']"#, rule) {
                out.insert(Who::Group(group.to_owned()));
            }
            for (_, [body]) in captures(r"jwt\.groups\.exists\(([^)]*)\)", rule) {
                for (_, [group]) in captures(r#"["']([^"']+)["']"#, body) {
                    out.insert(Who::Group(group.to_owned()));
                }
            }
        }
        out
    }
}

fn captures<'h, const N: usize>(pattern: &str, text: &'h str) -> Vec<(&'h str, [&'h str; N])> {
    regex::Regex::new(pattern)
        .map(|r| r.captures_iter(text).map(|c| c.extract()).collect())
        .unwrap_or_default()
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn pass(
    old: &mut OldGateway,
    ids: &mut BTreeMap<String, String>,
    door: &Door<'_>,
) -> Result<(), String> {
    let mut rules = Rules::default();
    let mut headers = BTreeMap::new();
    for (policies, _) in &door.policies {
        rules.add(policies);
        added_headers(policies, &mut headers);
    }
    rules.unknown.extend(door.condition.clone());
    let mut servers = Vec::new();
    for (target, at) in &door.targets {
        if let Some((id, name)) = server(old, ids, target, at, &headers)? {
            let mut own = Vec::new();
            if let Some(p) = target.get("policies") {
                own.push(p);
            }
            servers.push((id, name, own));
        }
    }
    let mut people: Vec<Caller> = Vec::new();
    for (i, key) in rules.api_key.iter().flat_map(|k| items(k, "keys")) {
        let number = old.people.len() + i + 1;
        people.push(key_person(
            old,
            key,
            &format!("{}, apiKey.keys[{i}]", door.at),
            number,
        ));
    }
    for jwt in &rules.jwt {
        let issuer = jwt.get("issuer").and_then(Value::as_str).map(str::to_owned);
        for who in rules.token_people() {
            people.push(token_person(issuer.clone(), who, &door.at));
        }
    }
    let both =
        rules.api_key.is_some_and(Rules::strict) && rules.jwt.iter().any(|j| Rules::strict(j));
    if both {
        rules.unknown.push("a key and a token together".to_owned());
    }
    let grant = |lookup: &dyn Fn(&str) -> Thing, name: &str, own: &[&Value]| {
        let look = |path: &str| match path {
            "mcp.tool.name" => Thing::Tool,
            "mcp.tool.target" => Thing::Text(name.to_owned()),
            "mcp.methodName" => Thing::Text("tools/call".to_owned()),
            p if p == "mcp.resource"
                || p == "mcp.prompt"
                || p.starts_with("mcp.resource.")
                || p.starts_with("mcp.prompt.") =>
            {
                Thing::Missing
            }
            p => lookup(p),
        };
        let mut inner = Rules::default();
        for p in own {
            inner.add(p);
        }
        Expr::all([
            rules.tools(&look),
            if own.is_empty() {
                Expr::Always
            } else {
                inner.tools(&look)
            },
        ])
    };
    let nobody = |path: &str| {
        if path.starts_with("request") || path.starts_with("source") {
            Thing::Unknown(format!("the condition on {path}"))
        } else {
            Thing::Missing
        }
    };
    let open =
        !rules.api_key.is_some_and(Rules::strict) && !rules.jwt.iter().any(|j| Rules::strict(j));
    let share = u32::try_from(people.len().max(1)).unwrap_or(u32::MAX);
    let limit = super::buckets::limit(old, &rules.limits, &door.at, share);
    for (id, name, own) in &servers {
        if open {
            let rule = grant(&nobody, name, own);
            let had = old.open.remove(id).unwrap_or(Expr::Never);
            old.open.insert(id.clone(), Expr::any([had, rule]));
        }
        for (person, lookup) in &mut people {
            person.grant(id, grant(&**lookup, name, own));
        }
    }
    if limit.is_some() && open {
        for s in old
            .servers
            .iter_mut()
            .filter(|s| servers.iter().any(|(id, _, _)| *id == s.id))
        {
            s.keep_off.push(
                "callers with no key shared one limit of calls; here a limit belongs to a key"
                    .to_owned(),
            );
        }
    }
    for (mut person, _) in people {
        person.per_minute = limit;
        merge_person(old, person);
    }
    Ok(())
}

/// The same key at two doors is one person with both grants.
fn merge_person(old: &mut OldGateway, person: Person) {
    if let Some(had) = old.people.iter_mut().find(|p| {
        p.proof == person.proof && (p.name == person.name || matches!(p.proof, Proof::KeyDigest(_)))
    }) {
        for (server, rule) in person.access {
            had.grant(&server, rule);
        }
        had.per_minute = match (had.per_minute, person.per_minute) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        return;
    }
    old.people.push(person);
}

fn key_person(old: &mut OldGateway, key: &Value, at: &str, number: usize) -> Caller {
    let metadata = key.get("metadata").cloned().unwrap_or(Value::Null);
    let name = ["name", "user", "username", "id"]
        .iter()
        .find_map(|k| metadata.get(*k)?.as_str())
        .map_or_else(|| format!("agentgateway-key-{number}"), str::to_owned);
    let hash = key
        .get("keyHash")
        .and_then(Value::as_str)
        .and_then(|h| h.strip_prefix("sha256:"));
    let proof = match (hash, key.get("key").and_then(Value::as_str)) {
        (Some(h), _) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Proof::KeyDigest(h.to_ascii_lowercase())
        }
        (_, Some(raw)) => Source::proof_of(&Secret::new(raw)),
        _ => Proof::NeedsNewKey(
            "its entry holds neither a key nor a digest that can be read".to_owned(),
        ),
    };
    if key.get("budgets").is_some_and(|b| !empty(b)) {
        old.note(
            Fate::ByDesign,
            format!("budgets of key {name:?}"),
            "they are charged for model answers, which mcp-gateway does not route",
            "keep them where the models are called",
        );
    }
    let mut person = Person::new(name, proof);
    at.clone_into(&mut person.at);
    let lookup = move |path: &str| {
        let Some(rest) = path.strip_prefix("apiKey.") else {
            return if path == "apiKey" {
                Thing::Truth(true)
            } else if path.starts_with("jwt") {
                Thing::Missing
            } else {
                Thing::Unknown(format!("the condition on {path}"))
            };
        };
        match rest.split('.').try_fold(&metadata, |v, k| v.get(k)) {
            Some(Value::String(s)) => Thing::Text(s.clone()),
            Some(Value::Bool(b)) => Thing::Truth(*b),
            Some(v @ Value::Array(_)) => texts(v).map_or_else(
                || Thing::Unknown(format!("the condition on {path}")),
                Thing::List,
            ),
            Some(_) => Thing::Unknown(format!("the condition on {path}")),
            None => Thing::Missing,
        }
    };
    (person, Box::new(lookup))
}

fn token_person(issuer: Option<String>, who: Who, at: &str) -> Caller {
    let from = issuer
        .as_ref()
        .map_or_else(String::new, |i| format!(" at {i}"));
    let name = match &who {
        Who::Email(e) => format!("{e}{from}"),
        Who::Group(g) => format!("group {g}{from}"),
        Who::Everyone => format!("everyone who signs in{from}"),
    };
    let mut person = Person::new(
        name,
        Proof::SignIn {
            issuer,
            who: who.clone(),
        },
    );
    person.at = format!("{at}, jwtAuth");
    let lookup = move |path: &str| match (path, &who) {
        ("jwt.email", Who::Email(e)) => Thing::Text(e.clone()),
        ("jwt.groups", Who::Group(g)) => Thing::AtLeast(vec![g.clone()]),
        (p, _) if p.starts_with("apiKey") => Thing::Missing,
        (p, _) => Thing::Unknown(format!("the condition on {p}")),
    };
    (person, Box::new(lookup))
}

fn added_headers(policies: &Value, out: &mut BTreeMap<String, Template>) {
    for part in ["add", "set"] {
        for (k, v) in policies
            .pointer(&format!("/requestHeaderModifier/{part}"))
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            out.insert(
                k.clone(),
                value(k, v.as_str().unwrap_or_default(), Refs::Shell),
            );
        }
    }
    if let Some(key) = policies.pointer("/backendAuth/key") {
        let raw = key
            .as_str()
            .or_else(|| key.get("value").and_then(Value::as_str))
            .unwrap_or_default();
        out.insert(
            "Authorization".to_owned(),
            value("token", raw, Refs::Shell).after("Bearer "),
        );
    }
}

/// The server a target stands for: its id and its name in rules.
fn server(
    old: &mut OldGateway,
    ids: &mut BTreeMap<String, String>,
    target: &Value,
    at: &str,
    outer: &BTreeMap<String, Template>,
) -> Result<Option<(String, String)>, String> {
    let o = Obj::need(target, at)?;
    o.skip(&["policies", "listCache"]);
    let name = o
        .str("name")
        .ok_or_else(|| format!("{at}: a target has no name"))?
        .to_owned();
    // The same target at two doors is one server.
    let mark = format!("{target}{outer:?}");
    if let Some(id) = ids.get(&mark) {
        return Ok(Some((id.clone(), name)));
    }
    let mut leave = |why: &str, todo: &str| {
        old.servers_left += 1;
        old.note(
            Fate::NotCarried,
            format!("server {name:?} ({at})"),
            why,
            todo,
        );
    };
    let transport = if let Some(stdio) = o.get("stdio") {
        let words = stdio.get("args").and_then(texts).unwrap_or_default();
        let mut argv = vec![value(
            "command",
            stdio.get("cmd").and_then(Value::as_str).unwrap_or_default(),
            Refs::Shell,
        )];
        argv.extend(args(words, Refs::Shell));
        Transport::Stdio { argv, cwd: None }
    } else if let Some((b, sse)) = o
        .get("mcp")
        .map(|b| (b, false))
        .or_else(|| o.get("sse").map(|b| (b, true)))
    {
        let Some(url) = address(b, if sse { "/sse" } else { "/mcp" }) else {
            leave(
                "it points at a backend named elsewhere, not at an address",
                "add it with `mcp-gateway add` and its address",
            );
            return Ok(None);
        };
        Transport::Http {
            url: value("url", &url, Refs::Shell),
            streamable: Some(!sse),
        }
    } else if o.get("openapi").is_some() {
        leave(
            "agentgateway makes its tools from an OpenAPI file; there is no MCP server behind it",
            "bring the same file in with `mcp-gateway cap import`, which makes the tools here",
        );
        return Ok(None);
    } else {
        leave(
            "its kind is not known to this version",
            "add it with `mcp-gateway add`",
        );
        return Ok(None);
    };
    let n = ids.len() + 1;
    let id = format!("{name}#{n}");
    let mut s = Server::new(&id, &name, transport);
    at.clone_into(&mut s.at);
    if let Some(stdio) = o.get("stdio") {
        for (k, v) in stdio
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            s.env.insert(
                k.clone(),
                value(
                    k,
                    v.as_str()
                        .map_or_else(|| v.to_string(), str::to_owned)
                        .as_str(),
                    Refs::Shell,
                ),
            );
        }
    } else {
        s.headers.clone_from(outer);
        if let Some(p) = target.get("policies") {
            added_headers(p, &mut s.headers);
        }
    }
    if o.get("condition").is_some() {
        s.keep_off.push(
            "it was offered only under a condition, which this gateway does not have".to_owned(),
        );
    }
    let unread = o.unread();
    if !unread.is_empty() {
        s.keep_off.push(format!(
            "its entry has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    old.servers.push(s);
    ids.insert(mark, id.clone());
    Ok(Some((id, name)))
}

fn address(b: &Value, path: &str) -> Option<String> {
    let host = b.get("host")?.as_str()?;
    if host.contains("://") {
        return Some(host.to_owned());
    }
    let port = b.get("port").and_then(Value::as_u64);
    let path = b.get("path").and_then(Value::as_str).unwrap_or(path);
    let scheme = if port == Some(443) { "https" } else { "http" };
    let host = host.split_once(':').map_or_else(
        || {
            format!(
                "{host}{}",
                port.map(|p| format!(":{p}")).unwrap_or_default()
            )
        },
        |_| host.to_owned(),
    );
    Some(format!("{scheme}://{host}{path}"))
}
