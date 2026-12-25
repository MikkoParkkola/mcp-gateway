// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Kong AI Gateway, its MCP part.
//!
//! Read from decK's declarative file (`_format_version: "3.0"`). Follows
//! Kong's documentation, `github.com/Kong/developer.konghq.com` at
//! `52aa8861`: the plugins `ai-mcp-proxy`, `acl`, `key-auth` and
//! `rate-limiting`, and the schema of `ai-mcp-proxy` for version 3.17; and
//! `github.com/Kong/deck` at `d120398` (Apache-2.0).
//!
//! - `passthrough-listener` stands in front of a real MCP server, which is
//!   carried. The `conversion-*` modes make tools out of REST calls, so there
//!   is no server to carry.
//! - A tool with an `acl` of its own follows that alone; the rest follow
//!   `default_acl`. In either, a denial wins, and once anything is allowed
//!   everyone else is refused. With no list at all the tool is open.
//! - Of plugins of one name, the one nearest the call counts: route, then
//!   service, then global.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Source, floor_u32};
use crate::expr::Expr;
use crate::model::{Fate, OldGateway, Person, Product, Proof, Server, Transport};
use crate::obj::{Obj, number, texts, truth};
use crate::values::{Piece, Refs, Secret, Template, read as value};

/// Plugins that watch, or change an answer, and never decide who gets in.
const QUIET: &[&str] = &[
    "cors",
    "prometheus",
    "file-log",
    "http-log",
    "tcp-log",
    "udp-log",
    "syslog",
    "loggly",
    "statsd",
    "statsd-advanced",
    "datadog",
    "opentelemetry",
    "zipkin",
    "kafka-log",
    "correlation-id",
    "request-size-limiting",
    "response-transformer",
    "response-transformer-advanced",
    "proxy-cache",
    "proxy-cache-advanced",
    "ai-proxy",
    "ai-proxy-advanced",
];

/// Ways to say who is calling that a key here cannot take over.
const SIGN_INS: &[&str] = &[
    "openid-connect",
    "jwt",
    "oauth2",
    "basic-auth",
    "hmac-auth",
    "ldap-auth",
    "ldap-auth-advanced",
    "mtls-auth",
    "ai-mcp-oauth2",
    "oauth2-introspection",
    "header-cert-auth",
    "vault-auth",
];

struct Consumer<'a> {
    name: String,
    username: Option<&'a str>,
    custom_id: Option<&'a str>,
    id: Option<&'a str>,
    acls: BTreeSet<&'a str>,
    groups: BTreeSet<&'a str>,
    keys: Vec<&'a str>,
    row: &'a Value,
    at: String,
}

/// A plugin with where it stands.
type Plugins<'a> = BTreeMap<&'a str, &'a Value>;

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::Kong);
    let docs = source.docs()?;
    let mut any = false;
    for doc in &docs {
        let root = &doc.tree;
        let Some(version) = root.get("_format_version") else {
            continue;
        };
        any = true;
        let version = version
            .as_str()
            .map_or_else(|| version.to_string(), str::to_owned);
        if !matches!(version.as_str(), "3.0" | "3" | "3.1") {
            return Err(format!(
                "{}: the file is in format {version}, and this reader knows 3.0; bring it up to date with `deck file convert`",
                doc.name
            ));
        }
        old.version = Some(version);
        file(source, &mut old, root, doc.name)?;
    }
    if !any {
        return Err("none of the files is a declarative configuration of Kong (it starts with _format_version)".to_owned());
    }
    Ok(old)
}

fn items<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// `x` or `{name: x}`.
fn named(v: &Value) -> Option<&str> {
    v.as_str()
        .or_else(|| text(v, "name"))
        .or_else(|| text(v, "id"))
        .or_else(|| text(v, "username"))
}

fn enabled(v: &Value) -> bool {
    v.get("enabled").and_then(truth) != Some(false)
}

/// Lay the plugins of `v` over those that stand further out.
fn over<'a>(outer: &Plugins<'a>, v: &'a Value) -> Plugins<'a> {
    let mut out = outer.clone();
    for p in items(v, "plugins").filter(|p| enabled(p)) {
        if let Some(name) = text(p, "name") {
            out.insert(name, p);
        }
    }
    out
}

fn file(source: &Source<'_>, old: &mut OldGateway, root: &Value, file: &str) -> Result<(), String> {
    let consumers = consumers(root, file)?;
    let mut global = Plugins::new();
    // Plugins at the top may be bound to one service, route or consumer.
    let mut bound: Vec<&Value> = Vec::new();
    for p in items(root, "plugins").filter(|p| enabled(p)) {
        if ["service", "route", "consumer", "consumer_group"]
            .iter()
            .any(|k| p.get(*k).is_some_and(|v| !v.is_null()))
        {
            bound.push(p);
        } else if let Some(name) = text(p, "name") {
            global.insert(name, p);
        }
    }
    let nil = Value::Null;
    let mut routes: Vec<(&Value, &Value)> = Vec::new();
    for s in items(root, "services") {
        let before = routes.len();
        routes.extend(items(s, "routes").map(|r| (s, r)));
        let own = named(s);
        routes.extend(
            items(root, "routes")
                .filter(|r| own.is_some() && r.get("service").and_then(named) == own)
                .map(|r| (s, r)),
        );
        if routes.len() == before {
            routes.push((s, &nil));
        }
    }
    routes.extend(
        items(root, "routes")
            .filter(|r| r.get("service").is_none_or(Value::is_null))
            .map(|r| (&nil, r)),
    );
    let mut found = Vec::new();
    for (s, r) in routes {
        let mut plugins = over(&global, s);
        lay_bound(&mut plugins, &bound, "service", named(s));
        plugins = over(&plugins, r);
        lay_bound(&mut plugins, &bound, "route", named(r));
        // A plugin for one consumer or group changes the rule for them alone.
        let special: Vec<&str> = bound
            .iter()
            .filter(|p| p.get("consumer").or(p.get("consumer_group")).is_some())
            .filter_map(|p| text(p, "name"))
            .collect();
        if let Some(proxy) = plugins.get("ai-mcp-proxy") {
            let name = text(s, "name")
                .or(text(r, "name"))
                .unwrap_or("mcp")
                .to_owned();
            found.push(Stop {
                name,
                service: s,
                route: r,
                proxy,
                plugins: plugins.clone(),
                special,
            });
        }
    }
    let tags: BTreeMap<&str, usize> = found
        .iter()
        .enumerate()
        .filter(|(_, s)| s.mode() == "listener")
        .filter_map(|(i, s)| Some((s.tag()?, i)))
        .collect();
    let mut asked = BTreeSet::new();
    let mut people: Vec<Person> = consumers.iter().flat_map(|c| person(source, c)).collect();
    for stop in &found {
        let front = if stop.mode() == "upstream-server" {
            let before = stop.tag().and_then(|t| tags.get(t));
            before.map_or(Front::Missing, |i| Front::At(&found[*i]))
        } else {
            Front::None
        };
        stop.carry(old, &consumers, &mut people, &front, file, &mut asked)?;
    }
    for c in &consumers {
        for p in items(c.row, "plugins").filter(|p| enabled(p)) {
            let name = text(p, "name").unwrap_or_default();
            let mine = people.iter_mut().filter(|p| p.at == c.at);
            if let Some(rate) = rate(p) {
                for p in mine {
                    p.per_minute = Some(
                        p.per_minute
                            .map_or(floor_u32(rate), |n| n.min(floor_u32(rate))),
                    );
                }
            } else if !QUIET.contains(&name) {
                for p in mine {
                    old.rules_left += p.access.len();
                    p.access.clear();
                }
                old.note(Fate::NotCarried, format!("consumer {:?} ({})", c.name, c.at), format!("it is limited by the plugin {name}, which rules here cannot say, so it gets no server"), "add it under auth.api_keys yourself with the servers it may use");
            }
        }
    }
    old.people.extend(people);
    Ok(())
}

fn lay_bound<'a>(plugins: &mut Plugins<'a>, bound: &[&'a Value], kind: &str, own: Option<&str>) {
    for p in bound {
        if own.is_some()
            && p.get(kind).and_then(named) == own
            && p.get("consumer").is_none()
            && let Some(name) = text(p, "name")
        {
            plugins.insert(name, p);
        }
    }
}

fn consumers<'a>(root: &'a Value, file: &str) -> Result<Vec<Consumer<'a>>, String> {
    let mut out = Vec::new();
    for (i, row) in items(root, "consumers").enumerate() {
        let (username, custom_id) = (text(row, "username"), text(row, "custom_id"));
        let name = username.or(custom_id).or(text(row, "id")).ok_or_else(|| {
            format!("{file}, consumers[{i}]: it has neither username nor custom_id")
        })?;
        let mut groups: BTreeSet<&str> = items(row, "groups").filter_map(named).collect();
        for g in items(root, "consumer_groups") {
            if items(g, "consumers")
                .filter_map(named)
                .any(|c| Some(c) == username || Some(c) == text(row, "id"))
            {
                groups.extend(text(g, "name"));
            }
        }
        // Entities may stand on their own with `consumer: name`.
        let mine = |list: &'static str| {
            items(root, list).filter(move |e| e.get("consumer").and_then(named) == Some(name))
        };
        out.push(Consumer {
            name: name.to_owned(),
            username,
            custom_id,
            id: text(row, "id"),
            acls: items(row, "acls")
                .chain(mine("acls"))
                .filter_map(|a| text(a, "group"))
                .collect(),
            groups,
            keys: items(row, "keyauth_credentials")
                .chain(mine("keyauth_credentials"))
                .filter_map(|k| text(k, "key"))
                .collect(),
            row,
            at: format!("{file}, consumer {name}"),
        });
    }
    Ok(out)
}

/// One person for each key of a consumer.
fn person(source: &Source<'_>, c: &Consumer<'_>) -> Vec<Person> {
    let mut out: Vec<Person> = Vec::new();
    for (i, key) in c.keys.iter().enumerate() {
        let proof = match value("key", key, Refs::Kong).0.as_slice() {
            [Piece::Var(var)] => source.proof_of_var(var),
            _ if key.contains("{vault://") => {
                Proof::NeedsNewKey("the old key stands in a vault".to_owned())
            }
            _ => Source::proof_of(&Secret::new(*key)),
        };
        let name = if i == 0 {
            c.name.clone()
        } else {
            format!("{}-{}", c.name, i + 1)
        };
        out.push(Person::new(name, proof));
    }
    if out.is_empty() {
        out.push(Person::new(
            c.name.clone(),
            Proof::NeedsNewKey("the file holds no key of this consumer".to_owned()),
        ));
    }
    for p in &mut out {
        p.at.clone_from(&c.at);
    }
    out
}

/// Calls a minute a limiting plugin lets through.
fn rate(plugin: &Value) -> Option<f64> {
    let config = plugin.get("config")?;
    match text(plugin, "name")? {
        "rate-limiting" => [
            ("second", 1.0 / 60.0),
            ("minute", 1.0),
            ("hour", 60.0),
            ("day", 1440.0),
            ("month", 44640.0),
            ("year", 527_040.0),
        ]
        .iter()
        .filter_map(|(k, minutes)| {
            let n = config.get(*k).and_then(number)?;
            // More than that at once was never let through.
            Some(if *minutes < 1.0 { n } else { n / minutes })
        })
        .reduce(f64::min),
        "rate-limiting-advanced" => {
            let list = |k: &str| {
                config
                    .get(k)
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(number).collect::<Vec<_>>())
            };
            let (limits, windows) = (list("limit")?, list("window_size")?);
            limits
                .iter()
                .zip(&windows)
                .map(|(n, secs)| if *secs < 60.0 { *n } else { n * 60.0 / secs })
                .reduce(f64::min)
        }
        _ => None,
    }
}

/// A place where MCP is spoken.
struct Stop<'a> {
    name: String,
    service: &'a Value,
    route: &'a Value,
    proxy: &'a Value,
    plugins: Plugins<'a>,
    special: Vec<&'a str>,
}

/// Whether lists let someone carrying `marks` in.
fn passes(acl: &Value, marks: &BTreeSet<&str>) -> bool {
    let hit = |k: &str| {
        acl.get(k)
            .and_then(texts)
            .is_none_or(|l| l.iter().any(|g| marks.contains(g.as_str())))
    };
    let has = |k: &str| acl.get(k).is_some_and(|v| !crate::obj::empty(v));
    // A list that cannot be read counts against the caller.
    !(has("deny") && hit("deny"))
        && (!has("allow") || (acl.get("allow").and_then(texts).is_some() && hit("allow")))
}

/// Groups for the acl plugin, and those for rules about tools.
type Marks = (BTreeSet<String>, BTreeSet<String>);

/// What stands before a plugin that serves tools through another.
enum Front<'a> {
    /// Nothing; it is reached by itself.
    None,
    /// A listener the file does not hold.
    Missing,
    /// This one.
    At(&'a Stop<'a>),
}

/// Who shares one count of `plugin`.
fn share(plugin: Option<&Value>, consumers: usize) -> f64 {
    let config = plugin.and_then(|p| p.get("config"));
    let by = config
        .and_then(|c| text(c, "limit_by").or(text(c, "identifier")))
        .unwrap_or("consumer");
    if by == "consumer" {
        1.0
    } else {
        f64::from(u32::try_from(consumers.max(1)).unwrap_or(u32::MAX))
    }
}

impl<'a> Stop<'a> {
    fn config(&self) -> &'a Value {
        self.proxy.get("config").unwrap_or(&Value::Null)
    }

    fn mode(&self) -> &'a str {
        text(self.config(), "mode").unwrap_or_default()
    }

    fn tag(&self) -> Option<&'a str> {
        self.config().pointer("/server/tag").and_then(Value::as_str)
    }

    fn on(&self, key: &str) -> bool {
        self.config().get(key).and_then(truth) == Some(true)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one entry of the old file, field by field"
    )]
    fn carry(
        &self,
        old: &mut OldGateway,
        consumers: &[Consumer<'_>],
        people: &mut [Person],
        front: &Front<'_>,
        file: &str,
        asked: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let at = format!("{file}, {}", self.name);
        match self.mode() {
            "passthrough-listener" | "upstream-server" => {}
            // It only joins others, which are carried or named themselves.
            "listener" => return Ok(()),
            "conversion-listener" | "conversion-only" => {
                old.servers_left += 1;
                old.note(Fate::NotCarried, format!("server {:?} ({at})", self.name), "Kong turns REST calls into its tools; there is no MCP server behind it", "bring the API's OpenAPI file in with `mcp-gateway cap import`, or write the calls as capabilities");
                return Ok(());
            }
            _ => {
                return Err(format!(
                    "{at}: the plugin ai-mcp-proxy has a mode this version does not know"
                ));
            }
        }
        let o = Obj::need(self.config(), &at)?;
        o.skip(&[
            "mode",
            "logging",
            "tools",
            "default_acl",
            "include_consumer_groups",
            "consumer_identifier",
            "acl_attribute_type",
            "access_token_claim_field",
            "server",
            "max_request_body_size",
            "proxy_config",
            "tools_cache_ttl_seconds",
        ]);
        let id = format!("{at}#{}", old.servers.len());
        let Some(url) = self.url() else {
            old.servers_left += 1;
            old.note(
                Fate::NotCarried,
                format!("server {:?} ({at})", self.name),
                "its service has no address in the file",
                "add it with `mcp-gateway add`",
            );
            return Ok(());
        };
        let mut s = Server::new(
            &id,
            &self.name,
            Transport::Http {
                url,
                streamable: Some(true),
            },
        );
        s.at.clone_from(&at);
        s.enabled = enabled(self.service);
        s.tools = items(self.config(), "tools")
            .filter_map(|t| text(t, "name"))
            .map(str::to_owned)
            .collect();
        self.headers(&mut s);
        if !crate::obj::empty(self.config().get("proxy_config").unwrap_or(&Value::Null)) {
            s.keep_off
                .push("Kong reaches it through a proxy of its own (proxy_config)".to_owned());
        }
        let unread = o.unread();
        if !unread.is_empty() {
            s.keep_off.push(format!(
                "ai-mcp-proxy has settings this version does not know: {}",
                unread.join(", ")
            ));
        }
        let mut stands = self.stands();
        let mut fronts = vec![self];
        match front {
            Front::At(f) => {
                stands.extend(f.stands());
                fronts.push(f);
            }
            Front::Missing => {
                stands.push("it is offered through a listener that is not in the file".to_owned());
            }
            Front::None => {}
        }
        let sign_in = fronts
            .iter()
            .any(|f| SIGN_INS.iter().any(|n| f.plugins.contains_key(n)));
        let key = fronts.iter().find_map(|f| f.plugins.get("key-auth"));
        if sign_in && asked.insert(at.clone()) {
            old.note(
                Fate::NeedsYou,
                format!("signing in to {:?} ({at})", self.name),
                "Kong checks tokens or certificates there, which this move does not carry",
                "give people API keys, or set up key_server with your identity provider",
            );
        }
        let anonymous = key.is_some_and(|k| {
            k.pointer("/config/anonymous")
                .is_some_and(|v| !crate::obj::empty(v))
        });
        let shared = self
            .plugins
            .get("rate-limiting")
            .or(self.plugins.get("rate-limiting-advanced"))
            .copied();
        let limit = shared.and_then(rate);
        if limit.is_some() && ((key.is_none() && !sign_in) || anonymous) {
            s.keep_off.push(
                "callers without a key were limited by address; here a limit belongs to a key"
                    .to_owned(),
            );
        }
        old.servers.push(s);
        let rule = |marks: &dyn Fn(&Stop<'_>) -> Marks| {
            let mut parts: Vec<Expr> = stands.iter().map(|w| Expr::Unknown(w.clone())).collect();
            for f in &fronts {
                let (groups, tools) = marks(f);
                parts.push(f.rule(
                    &groups.iter().map(String::as_str).collect(),
                    &tools.iter().map(String::as_str).collect(),
                ));
            }
            Expr::all(parts)
        };
        if (key.is_none() && !sign_in) || anonymous {
            let open = rule(&|_| (BTreeSet::new(), BTreeSet::new()));
            old.open.insert(id.clone(), open);
        }
        for c in consumers {
            // With tokens alone nobody can be matched to a consumer.
            if key.is_none() && sign_in {
                continue;
            }
            let expr = rule(&|f| f.marks(c));
            if expr.is_never() {
                continue;
            }
            for p in people.iter_mut().filter(|p| p.at == c.at) {
                p.grant(&id, expr.clone());
                if let Some(rate) = limit {
                    let share = share(shared, consumers.len());
                    let n = floor_u32(rate / share);
                    p.per_minute = Some(p.per_minute.map_or(n, |had| had.min(n)));
                }
            }
        }
        Ok(())
    }

    /// What `c` counts as: for the acl plugin, and for rules about tools.
    fn marks(&self, c: &Consumer<'_>) -> Marks {
        let own = |s: &&str| (*s).to_owned();
        let mut groups: BTreeSet<String> = c.acls.iter().map(own).collect();
        if self
            .plugins
            .get("acl")
            .and_then(|p| p.pointer("/config/include_consumer_groups"))
            .and_then(truth)
            == Some(true)
        {
            groups.extend(c.groups.iter().map(own));
        }
        let by = match text(self.config(), "consumer_identifier").unwrap_or("username") {
            "consumer_id" => c.id,
            "custom_id" => c.custom_id,
            _ => c.username,
        };
        let mut tools: BTreeSet<String> = by.iter().map(own).collect();
        if self.on("include_consumer_groups") {
            tools.extend(c.groups.iter().map(own));
        }
        (groups, tools)
    }

    /// The tools open to someone who counts as these.
    fn rule(&self, groups: &BTreeSet<&str>, marks: &BTreeSet<&str>) -> Expr {
        if let Some(acl) = self.plugins.get("acl")
            && !passes(acl.get("config").unwrap_or(&Value::Null), groups)
        {
            return Expr::Never;
        }
        let config = self.config();
        let default = match config.get("default_acl").filter(|v| !crate::obj::empty(v)) {
            None => Expr::Always,
            Some(Value::Array(list)) => {
                Expr::all(
                    list.iter()
                        .map(|a| match text(a, "scope").unwrap_or("tools") {
                            "tools" if passes(a, marks) => Expr::Always,
                            "tools" => Expr::Never,
                            other => Expr::Unknown(format!("a default_acl for {other}")),
                        }),
                )
            }
            Some(one) => {
                if passes(one, marks) {
                    Expr::Always
                } else {
                    Expr::Never
                }
            }
        };
        let mut named = Vec::new();
        let mut open = Vec::new();
        for t in items(config, "tools") {
            let Some(acl) = t.get("acl").filter(|a| !crate::obj::empty(a)) else {
                continue;
            };
            let Some(name) = text(t, "name") else {
                return Expr::Unknown("a tool with an acl and no name".to_owned());
            };
            named.push(name);
            if passes(acl, marks) {
                open.push(name);
            }
        }
        let rest = Expr::all([Expr::names(named).negate(), default]);
        Expr::any([rest, Expr::names(open)])
    }

    /// What stands in the way that no rule here can say.
    fn stands(&self) -> Vec<String> {
        let mut out = Vec::new();
        let kind = text(self.config(), "acl_attribute_type").unwrap_or("consumer");
        if kind != "consumer" {
            out.push(format!(
                "its rules look at a part of the caller's token ({kind})"
            ));
        }
        for name in self.plugins.keys().chain(&self.special) {
            let known = QUIET.contains(name)
                || SIGN_INS.contains(name)
                || matches!(
                    *name,
                    "ai-mcp-proxy"
                        | "acl"
                        | "key-auth"
                        | "rate-limiting"
                        | "rate-limiting-advanced"
                        | "request-transformer"
                );
            if !known {
                out.push(format!("the plugin {name}"));
            }
        }
        for special in &self.special {
            if matches!(
                *special,
                "acl" | "ai-mcp-proxy" | "rate-limiting" | "rate-limiting-advanced"
            ) {
                out.push(format!("a plugin {special} bound to one consumer or group"));
            }
        }
        if self
            .route
            .get("headers")
            .is_some_and(|v| !crate::obj::empty(v))
            || self
                .route
                .get("snis")
                .is_some_and(|v| !crate::obj::empty(v))
        {
            out.push("the route's own conditions on headers or names".to_owned());
        }
        out
    }

    fn url(&self) -> Option<Template> {
        if let Some(url) = text(self.service, "url") {
            return Some(value("url", url, Refs::Kong));
        }
        let host = text(self.service, "host")?;
        let scheme = text(self.service, "protocol").unwrap_or("http");
        let port = self
            .service
            .get("port")
            .and_then(number)
            .map_or(if scheme == "https" { 443 } else { 80 }, floor_u32);
        let port = if (scheme, port) == ("https", 443) || (scheme, port) == ("http", 80) {
            String::new()
        } else {
            format!(":{port}")
        };
        Some(value(
            "url",
            &format!(
                "{scheme}://{host}{port}{}",
                text(self.service, "path").unwrap_or("/")
            ),
            Refs::Kong,
        ))
    }

    /// Headers Kong adds on the way to the server.
    fn headers(&self, s: &mut Server) {
        let Some(config) = self
            .plugins
            .get("request-transformer")
            .and_then(|p| p.get("config"))
        else {
            return;
        };
        for part in ["add", "replace", "append"] {
            for h in config
                .pointer(&format!("/{part}/headers"))
                .and_then(texts)
                .unwrap_or_default()
            {
                if let Some((k, v)) = h.split_once(':') {
                    let (k, v) = (k.trim(), v.trim());
                    let scheme = ["Bearer ", "Basic ", "Token "]
                        .iter()
                        .find(|p| v.starts_with(**p));
                    let template = match scheme {
                        Some(p) => value(k, &v[p.len()..], Refs::Kong).after(p),
                        None => value(k, v, Refs::Kong),
                    };
                    s.headers.insert(k.to_owned(), template);
                }
            }
        }
    }
}
