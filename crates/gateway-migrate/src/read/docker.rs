// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Docker MCP Gateway.
//!
//! Follows `github.com/docker/mcp-gateway` at `4b5180c5` (MIT):
//!
//! - `~/.docker/mcp/registry.yaml` names the servers that are on;
//!   `catalogs/*.yaml` says what each is (`pkg/catalog/types.go`);
//!   `config.yaml` holds their settings; `tools.yaml` the chosen tools.
//! - A Compose file whose service runs `docker/mcp-gateway` with flags, and a
//!   profile (`pkg/workingset/workingset.go`, version 1), do the same job.
//! - Which tools are on: `isToolEnabled`, `pkg/gateway/capabilitites.go`. With
//!   `--tools`, only those entries count (`*`, `tool`, `server:tool`,
//!   `server:*`, or the image in place of the server) and `tools.yaml` is not
//!   read. Without it a server absent from `tools.yaml` has every tool, later
//!   ones too, and a server that is there has exactly the listed ones.
//! - Who may call: over stdio, whoever starts the gateway; over the network,
//!   one bearer token, unless `--allow-unauthenticated` (`pkg/gateway/run.go`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Doc, Source, base_name, docker_run};
use crate::expr::Expr;
use crate::model::{Fate, OldGateway, Person, Product, Proof, Server, Transport};
use crate::obj::{Obj, texts};
use crate::values::{Refs, Secret, read as value};

#[derive(Default)]
struct Parts {
    /// Catalog entries by server name, and the file each came from.
    catalog: BTreeMap<String, (Value, String)>,
    /// Servers that are on, when a file says so.
    on: Option<BTreeSet<String>>,
    /// `--servers`, which takes the place of `registry.yaml`.
    on_flags: Option<BTreeSet<String>>,
    /// A flag this version does not know, which may well be a limit.
    unknown: Vec<String>,
    /// `--enable-all-servers`.
    all: bool,
    config: Value,
    tools: BTreeMap<String, Option<Vec<String>>>,
    /// `--tools`.
    tool_flags: Vec<String>,
    /// How callers prove themselves; `None` is stdio.
    door: Option<Proof>,
    open: bool,
    profile: Vec<(Value, String)>,
}

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::Docker);
    let mut parts = Parts {
        config: Value::Null,
        ..Parts::default()
    };
    let mut known = false;
    for doc in source.docs()? {
        known |= parts.take(source, &mut old, &doc)?;
    }
    if !known {
        return Err("none of the files is a registry.yaml, tools.yaml, config.yaml, catalog, profile or Compose file of Docker MCP Gateway".to_owned());
    }
    parts.servers(&mut old)?;
    parts.profile(&mut old)?;
    parts.people(&mut old);
    if !parts.unknown.is_empty() {
        for s in &mut old.servers {
            s.keep_off.push(format!(
                "the old gateway ran with settings this version does not know: {}",
                parts.unknown.join(", ")
            ));
        }
    }
    Ok(old)
}

fn inner(source: &Source<'_>, doc: &Doc<'_>, key: &str) -> Result<Value, String> {
    match doc.tree.get(key) {
        Some(Value::String(text)) => (source.parse)(text)
            .map_err(|e| format!("{}: the part {key} cannot be read: {e}", doc.name)),
        Some(other) => Ok(other.clone()),
        None => Ok(Value::Null),
    }
}

impl Parts {
    /// Take what `doc` holds; whether it is a file of this gateway.
    fn take(
        &mut self,
        source: &Source<'_>,
        old: &mut OldGateway,
        doc: &Doc<'_>,
    ) -> Result<bool, String> {
        let tree = &doc.tree;
        if tree.is_null() {
            return Ok(matches!(
                base_name(doc.name),
                "tools.yaml" | "config.yaml" | "registry.yaml"
            ));
        }
        if tree.get("catalogFiles").is_some() && tree.get("registry").is_some() {
            // `docker mcp ... backup dump`: every file as text in one.
            self.registry(&inner(source, doc, "registry")?, doc.name)?;
            self.config = inner(source, doc, "config")?;
            self.tools(&inner(source, doc, "tools")?, doc.name)?;
            for (name, text) in tree["catalogFiles"].as_object().into_iter().flatten() {
                if let Some(text) = text.as_str() {
                    let catalog = (source.parse)(text).map_err(|e| {
                        format!("{}: the catalog {name} cannot be read: {e}", doc.name)
                    })?;
                    self.catalog(&catalog, &format!("{}, catalog {name}", doc.name));
                }
            }
            return Ok(true);
        }
        if let Some(services) = tree.get("services").and_then(Value::as_object) {
            let mut any = false;
            for (name, service) in services {
                let image = service
                    .get("image")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if image
                    .split([':', '@'])
                    .next()
                    .is_some_and(|i| i.ends_with("docker/mcp-gateway"))
                {
                    self.service(
                        source,
                        old,
                        service,
                        &format!("{}, service {name}", doc.name),
                    )?;
                    any = true;
                }
            }
            return Ok(any);
        }
        if tree.get("servers").is_some_and(Value::is_array) && tree.get("id").is_some() {
            let version = tree.get("version").and_then(Value::as_u64);
            if version != Some(1) {
                return Err(format!(
                    "{}: only version 1 of a profile is known, and this one is {}",
                    doc.name,
                    version.map_or("without a version".to_owned(), |v| format!("version {v}"))
                ));
            }
            old.version = Some("profile 1".to_owned());
            for entry in tree["servers"].as_array().into_iter().flatten() {
                self.profile.push((entry.clone(), doc.name.to_owned()));
            }
            return Ok(true);
        }
        if let Some(registry) = tree.get("registry") {
            let described = registry.as_object().is_some_and(|r| {
                r.values().any(|v| {
                    v.get("image").is_some() || v.get("type").is_some() || v.get("remote").is_some()
                })
            });
            if described {
                self.catalog(tree, doc.name);
            } else {
                self.registry(tree, doc.name)?;
            }
            return Ok(true);
        }
        match base_name(doc.name) {
            "tools.yaml" => self.tools(tree, doc.name)?,
            "config.yaml" => self.config = tree.clone(),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn registry(&mut self, tree: &Value, at: &str) -> Result<(), String> {
        let Some(registry) = tree.get("registry") else {
            return Ok(());
        };
        let on = self.on.get_or_insert_default();
        match registry {
            Value::Object(map) => on.extend(map.keys().cloned()),
            Value::Null => {}
            _ => {
                return Err(format!(
                    "{at}: registry should be a mapping of server names"
                ));
            }
        }
        Ok(())
    }

    fn catalog(&mut self, tree: &Value, at: &str) {
        for (name, entry) in tree
            .get("registry")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            self.catalog
                .insert(name.clone(), (entry.clone(), at.to_owned()));
        }
    }

    fn tools(&mut self, tree: &Value, at: &str) -> Result<(), String> {
        for (server, list) in tree.as_object().into_iter().flatten() {
            let list = match list {
                Value::Null => Some(Vec::new()),
                other => Some(texts(other).ok_or_else(|| {
                    format!("{at}: the tools of {server} should be a list of names")
                })?),
            };
            self.tools.insert(server.clone(), list);
        }
        Ok(())
    }

    /// A Compose service: its flags take the place of the files.
    #[allow(
        clippy::too_many_lines,
        reason = "one entry of the old file, field by field"
    )]
    fn service(
        &mut self,
        source: &Source<'_>,
        old: &mut OldGateway,
        service: &Value,
        at: &str,
    ) -> Result<(), String> {
        let words: Vec<String> = match service.get("command") {
            Some(Value::String(s)) => s.split_whitespace().map(str::to_owned).collect(),
            Some(list) => {
                texts(list).ok_or_else(|| format!("{at}: command should be a list of texts"))?
            }
            None => Vec::new(),
        };
        let mut network = false;
        let mut words = words.into_iter().peekable();
        while let Some(word) = words.next() {
            let (flag, given) = match word.split_once('=') {
                Some((f, v)) => (f.to_owned(), Some(v.to_owned())),
                None => (word, None),
            };
            let mut taken = || {
                given
                    .clone()
                    .or_else(|| words.next_if(|w| !w.starts_with('-')))
            };
            let list = |v: Option<String>| -> Vec<String> {
                v.unwrap_or_default()
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            match flag.as_str() {
                "--servers" => self.on_flags.get_or_insert_default().extend(list(taken())),
                "--tools" => self.tool_flags.extend(list(taken())),
                "--transport" => network = taken().is_some_and(|t| t != "stdio"),
                "--port" => {
                    taken();
                    network = true;
                }
                "--allow-unauthenticated" => self.open = given.as_deref() != Some("false"),
                "--interceptor" | "--interceptors" => {
                    taken();
                    old.note(
                        Fate::NotCarried,
                        format!("interceptors ({at})"),
                        "they run a program or call an address around each tool call; this gateway has hooks and a firewall of its own instead",
                        "look at security.firewall and hooks in docs/CONFIGURATION for the same effect",
                    );
                }
                "--enable-all-servers" => self.all = given.as_deref() != Some("false"),
                "--oci-ref" | "--mcp-registry" => {
                    taken();
                    old.servers_left += 1;
                    old.note(
                        Fate::NotCarried,
                        format!("servers named by {flag} ({at})"),
                        "their description stands on the network, not in these files",
                        "add them with `mcp-gateway add`",
                    );
                }
                "--catalog"
                | "--additional-catalog"
                | "--additional-registry"
                | "--additional-config"
                | "--additional-tools-config"
                | "--host"
                | "--log"
                | "--secrets"
                | "--config"
                | "--registry"
                | "--tools-config"
                | "--memory"
                | "--cpus"
                | "--gateway-name"
                | "--session"
                | "--profile" => {
                    taken();
                }
                "--verify-signatures" | "--block-network" | "--block-secrets"
                    if given.as_deref() != Some("false") =>
                {
                    old.note(
                            Fate::NotCarried,
                            format!("{flag} ({at})"),
                            "a check of the old gateway around every container",
                            "security.firewall here scans calls and answers for secrets; image signatures and network limits belong to Docker itself",
                        );
                }
                "--verify-signatures"
                | "--block-network"
                | "--block-secrets"
                | "--preserve-tool-schema-dialect"
                | "--log-calls"
                | "--dry-run"
                | "--verbose"
                | "--long-lived"
                | "--debug-dns"
                | "--watch"
                | "--static" => {}
                other if other.starts_with('-') => self.unknown.push(other.to_owned()),
                _ => {}
            }
        }
        if network {
            let given = env_of(service, "MCP_GATEWAY_AUTH_TOKEN");
            self.door = Some(match given {
                Some(raw) => match value("token", &raw, Refs::Shell).0.as_slice() {
                    [crate::values::Piece::Var(var)] => source.proof_of_var(var),
                    _ => Source::proof_of(&Secret::new(raw)),
                },
                None => Proof::NeedsNewKey(
                    "the old gateway made up a token each time it started".to_owned(),
                ),
            });
        }
        Ok(())
    }

    /// The rule for the tools of one server.
    fn rule(&self, server: &str, image: Option<&str>) -> Expr {
        if self.tool_flags.is_empty() {
            return match self.tools.get(server) {
                None => Expr::Always,
                Some(list) => Expr::names(list.iter().flatten()),
            };
        }
        Expr::any(self.tool_flags.iter().map(|flag| {
            let (of, tool) = match flag.rsplit_once(':') {
                // `server:tool`; an image may hold colons of its own.
                Some((of, tool)) => (Some(of), tool),
                None => (None, flag.as_str()),
            };
            if of.is_some_and(|of| of != server && Some(of) != image) {
                Expr::Never
            } else if tool == "*" {
                Expr::Always
            } else {
                Expr::Exact(tool.to_owned())
            }
        }))
    }

    fn servers(&self, old: &mut OldGateway) -> Result<(), String> {
        let on: Vec<String> = match self.on_flags.as_ref().or(self.on.as_ref()) {
            _ if self.all => self.catalog.keys().cloned().collect(),
            Some(on) => on.iter().cloned().collect(),
            None if self.profile.is_empty() => {
                return Err("the files do not say which servers are switched on: add registry.yaml (usually ~/.docker/mcp/registry.yaml), or the Compose file that names them after --servers".to_owned());
            }
            None => Vec::new(),
        };
        for name in on {
            let Some((entry, at)) = self.catalog.get(&name) else {
                old.servers_left += 1;
                old.note(
                    Fate::NotCarried,
                    format!("server {name:?}"),
                    "it is switched on, but no catalog among the files says what it is",
                    "add the catalog file (usually ~/.docker/mcp/catalogs/docker-mcp.yaml) and run the move again",
                );
                continue;
            };
            let at = format!("{at}, registry.{name}");
            self.one(old, &name, entry, &self.config, &at)?;
        }
        Ok(())
    }

    fn one(
        &self,
        old: &mut OldGateway,
        name: &str,
        entry: &Value,
        config: &Value,
        at: &str,
    ) -> Result<(), String> {
        let spec = Obj::need(entry, at)?;
        match docker_run::server(old, name, &spec, config, at) {
            Ok(mut server) => {
                at.clone_into(&mut server.at);
                server.rule = self.rule(name, spec.str("image"));
                old.servers.push(server);
            }
            Err(why) => {
                old.servers_left += 1;
                old.note(
                    Fate::NotCarried,
                    format!("server {name:?} ({at})"),
                    why,
                    "run it as an MCP server of its own and add it with `mcp-gateway add`",
                );
            }
        }
        Ok(())
    }

    /// The servers of a profile.
    fn profile(&self, old: &mut OldGateway) -> Result<(), String> {
        for (i, (entry, file)) in self.profile.iter().enumerate() {
            let at = format!("{file}, servers[{i}]");
            let o = Obj::need(entry, &at)?;
            o.skip(&["secrets", "source", "catalogRef", "catalog_ref", "policy"]);
            let kind = o.str("type").unwrap_or_default();
            let snapshot = o.get("snapshot").and_then(|s| s.get("server"));
            let tools = match o.get("tools") {
                None => None,
                Some(v) => {
                    Some(texts(v).ok_or_else(|| format!("{at}: tools should be a list of names"))?)
                }
            };
            let name = snapshot
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
                .or_else(|| o.str("image"))
                .or_else(|| o.str("endpoint"))
                .map_or_else(|| format!("server-{}", i + 1), short);
            let mut config = serde_json::Map::new();
            config.insert(
                name.clone(),
                o.get("config").cloned().unwrap_or(Value::Null),
            );
            let before = old.servers.len();
            match (snapshot, kind, o.str("endpoint")) {
                (Some(spec), _, _) => self.one(old, &name, spec, &Value::Object(config), &at)?,
                (None, "remote", Some(url)) => {
                    let mut s = Server::new(
                        &name,
                        &name,
                        Transport::Http {
                            url: value("url", url, Refs::Shell),
                            streamable: None,
                        },
                    );
                    s.at.clone_from(&at);
                    old.servers.push(s);
                }
                _ => {
                    old.servers_left += 1;
                    old.note(
                        Fate::NotCarried,
                        format!("server {name:?} ({at})"),
                        "the profile names it but holds no snapshot of what it is",
                        "export the profile again with a current version of the old gateway, or add its catalog",
                    );
                }
            }
            if old.servers.len() > before
                && let Some(server) = old.servers.last_mut()
            {
                server.rule = match tools {
                    None => Expr::Always,
                    Some(list) => Expr::names(list),
                };
                let unread = o.unread();
                if !unread.is_empty() {
                    server.keep_off.push(format!(
                        "its entry has settings this version does not know: {}",
                        unread.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }

    fn people(&self, old: &mut OldGateway) {
        let all: Vec<String> = old.servers.iter().map(|s| s.id.clone()).collect();
        match &self.door {
            Some(proof) if !self.open => {
                let mut person = Person::new("docker-gateway-token", proof.clone());
                "MCP_GATEWAY_AUTH_TOKEN".clone_into(&mut person.at);
                for id in &all {
                    person.grant(id, Expr::Always);
                }
                old.people.push(person);
            }
            _ => old
                .open
                .extend(all.into_iter().map(|id| (id, Expr::Always))),
        }
    }
}

/// The last word of an image or address, without its tag.
fn short(name: &str) -> String {
    let name = name
        .split_once("://")
        .map_or(name, |(_, rest)| rest.split('/').next().unwrap_or(rest));
    let last = name.rsplit('/').next().unwrap_or(name);
    last.split(['@', ':']).next().unwrap_or(last).to_owned()
}

/// The variable `key` of a Compose service, in either spelling.
fn env_of(service: &Value, key: &str) -> Option<String> {
    match service.get("environment")? {
        Value::Object(map) => map
            .get(key)
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned)),
        Value::Array(list) => list.iter().filter_map(Value::as_str).find_map(|e| {
            let (k, v) = e.split_once('=').unwrap_or((e, ""));
            (k == key).then(|| {
                if v.is_empty() {
                    format!("${{{k}}}")
                } else {
                    v.to_owned()
                }
            })
        }),
        _ => None,
    }
}
