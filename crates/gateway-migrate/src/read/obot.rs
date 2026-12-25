// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Obot, its MCP part.
//!
//! Follows `github.com/obot-platform/obot` at `145ca3fe` (MIT):
//! `apiclient/types/mcpserver.go`, `accesscontrolrule.go`, `vmcp.go`,
//! `pkg/mcp/types.go` (how a runtime becomes a process) and
//! `docs/docs/configuration/mcp-server-gitops.md`.
//!
//! Read from catalogue files (one entry a file, YAML or JSON) and from saved
//! answers of Obot's API (`{"items": [...]}`): catalogue entries, access
//! control rules, virtual servers and users.
//!
//! - An access control rule adds: it gives its subjects its resources. There
//!   is no rule that takes away, and it speaks of whole servers.
//! - A virtual server (`vmcp`) narrows to tools; see `obot_vmcp`.
//! - People sign in, so they are carried as sign-in rules by address, and
//!   need the list of users where a rule names a user by number.

use std::collections::BTreeMap;

use serde_json::Value;

use super::litellm::args;
use super::{Doc, Source, obot_vmcp};
use crate::expr::Expr;
use crate::model::{Fate, OAuth, OldGateway, Person, Product, Proof, Server, Transport, Who};
use crate::obj::{Obj, empty, truth};
use crate::values::{Refs, Template, read as value};

/// Parts of an entry that change neither who may call it nor how it runs.
const QUIET: &[&str] = &[
    "metadata",
    "entryKey",
    "name",
    "shortDescription",
    "description",
    "icon",
    "repoURL",
    "toolPreview",
    "upgradeNote",
    "minObotVersion",
    "maxObotVersion",
    "serverUserType",
    "resources",
    "staticConfigurationRevision",
    "type",
    "runtime",
    "uvxConfig",
    "npxConfig",
    "containerizedConfig",
    "remoteConfig",
    "config",
    "env",
    "headers",
    "id",
];

/// What the files hold, by kind.
#[derive(Default)]
pub struct Shelf {
    /// Server id by any name an entry goes by.
    pub ids: BTreeMap<String, String>,
    /// Servers by catalogue.
    pub catalogs: BTreeMap<String, Vec<String>>,
    /// Address of a user by number.
    users: BTreeMap<String, String>,
    /// Name of a group by id.
    groups: BTreeMap<String, String>,
}

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::Obot);
    let docs = source.docs()?;
    let mut shelf = Shelf::default();
    let items: Vec<(String, &Value)> = docs.iter().flat_map(split).collect();
    let mut rules = Vec::new();
    let mut virtuals = Vec::new();
    for (at, item) in &items {
        if item.get("components").is_some()
            || item.get("type").and_then(Value::as_str) == Some("vmcp")
        {
            virtuals.push((at, *item));
        } else if item.get("subjects").is_some() && item.get("resources").is_some() {
            rules.push((at, *item));
        } else if item.get("email").is_some() && item.get("id").is_some() {
            if let (Some(id), Some(email)) =
                (id_of(item), item.get("email").and_then(Value::as_str))
            {
                shelf.users.insert(id, email.to_owned());
            }
        } else if item.get("runtime").is_some() || item.pointer("/manifest/runtime").is_some() {
            let manifest = item.get("manifest").unwrap_or(item);
            entry(&mut old, &mut shelf, item, manifest, at)?;
        } else if let (Some(id), Some(name), true) = (
            id_of(item),
            item.get("name").and_then(Value::as_str),
            at.contains("group"),
        ) {
            shelf.groups.insert(id, name.to_owned());
        }
    }
    if old.servers.is_empty() && old.servers_left == 0 && virtuals.is_empty() {
        return Err(
            "none of the files is a catalogue entry or a saved answer of Obot's API".to_owned(),
        );
    }
    let mut people = People::default();
    for (at, rule) in &rules {
        access_rule(&mut old, &shelf, &mut people, rule, at)?;
    }
    for (at, vmcp) in &virtuals {
        obot_vmcp::read(&mut old, &mut shelf, &mut people, vmcp, at)?;
    }
    if rules.is_empty() && virtuals.is_empty() {
        old.note(
            Fate::NeedsYou,
            "who may use which server",
            "the files hold the catalogue alone, so nobody but one new key is given access",
            "save Obot's access control rules and users beside the catalogue, or give people keys here",
        );
        let mut owner = Person::new(
            "obot-owner",
            Proof::NeedsNewKey("the catalogue names no people".to_owned()),
        );
        "the catalogue".clone_into(&mut owner.at);
        for s in &old.servers {
            owner.access.insert(s.id.clone(), Expr::Always);
        }
        people.0.push(owner);
    }
    old.people.extend(people.0);
    Ok(old)
}

/// The entries of a file: one, a list, or an answer's `items`.
fn split<'a>(doc: &'a Doc<'_>) -> Vec<(String, &'a Value)> {
    let list = doc
        .tree
        .as_array()
        .or_else(|| doc.tree.get("items").and_then(Value::as_array));
    match list {
        Some(list) => list
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("{}[{i}]", doc.name), v))
            .collect(),
        None => vec![(doc.name.to_owned(), &doc.tree)],
    }
}

fn id_of(item: &Value) -> Option<String> {
    match item.get("id")? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// People found so far; a subject named twice is one person.
#[derive(Default)]
pub struct People(Vec<Person>);

impl People {
    /// The person `subject` names.
    pub fn of(&mut self, known: &Shelf, subject: &Value, at: &str) -> &mut Person {
        let kind = subject
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = subject
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let sign_in = |who| Proof::SignIn { issuer: None, who };
        let (name, proof) = match kind {
            "selector" if id == "*" => ("everyone who signs in".to_owned(), sign_in(Who::Everyone)),
            "user" => match known.users.get(id) {
                Some(email) => (email.clone(), sign_in(Who::Email(email.clone()))),
                None => (format!("obot-user-{id}"), Proof::NeedsNewKey("the rule names the user by number, and the list of users is not among the files".to_owned())),
            },
            "group" => {
                let group = known.groups.get(id).map_or(id, String::as_str);
                (format!("group {group}"), sign_in(Who::Group(group.to_owned())))
            }
            _ => (format!("obot-{kind}-{id}"), Proof::NeedsNewKey(format!("{kind} is a role inside Obot, which no sign-in carries"))),
        };
        let found = self
            .0
            .iter()
            .position(|p| p.name == name && p.proof == proof);
        let i = found.unwrap_or_else(|| {
            let mut p = Person::new(name, proof);
            at.clone_into(&mut p.at);
            self.0.push(p);
            self.0.len() - 1
        });
        &mut self.0[i]
    }
}

fn access_rule(
    old: &mut OldGateway,
    shelf: &Shelf,
    people: &mut People,
    rule: &Value,
    at: &str,
) -> Result<(), String> {
    let rule = rule.get("manifest").unwrap_or(rule);
    let o = Obj::need(rule, at)?;
    o.skip(&[
        "id",
        "created",
        "deleted",
        "links",
        "metadata",
        "type",
        "mcpCatalogID",
        "powerUserWorkspaceID",
        "powerUserID",
        "generated",
        "displayName",
        "revision",
    ]);
    let list = |k: &str| {
        o.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let (subjects, resources) = (list("subjects"), list("resources"));
    let unread = o.unread();
    if !unread.is_empty() {
        old.rules_left += subjects.len().max(1);
        old.note(
            Fate::NotCarried,
            format!("access rule {at}"),
            format!(
                "it has settings this version does not know: {}",
                unread.join(", ")
            ),
            "give the people it names their access yourself",
        );
        return Ok(());
    }
    let mut servers = Vec::new();
    for r in &resources {
        let id = r.get("id").and_then(Value::as_str).unwrap_or_default();
        match r.get("type").and_then(Value::as_str).unwrap_or_default() {
            // Everything of the rule's own catalogue; where the rule does not
            // say which, only what is known to be in the default one.
            "selector" => {
                let of = o.str("mcpCatalogID").unwrap_or("default");
                servers.extend(shelf.catalogs.get(of).into_iter().flatten().cloned());
            }
            "mcpCatalog" => servers.extend(shelf.catalogs.get(id).into_iter().flatten().cloned()),
            _ => match shelf.ids.get(id) {
                Some(server) => servers.push(server.clone()),
                None => old.note(
                    Fate::NotCarried,
                    format!("access rule {at}"),
                    format!("it names the server {id:?}, which is not among the files"),
                    "add the catalogue that holds it",
                ),
            },
        }
    }
    for s in &subjects {
        let person = people.of(shelf, s, at);
        for server in &servers {
            person.grant(server, Expr::Always);
        }
    }
    Ok(())
}

/// One catalogue entry as a server.
pub fn entry(
    old: &mut OldGateway,
    shelf: &mut Shelf,
    item: &Value,
    manifest: &Value,
    at: &str,
) -> Result<Option<String>, String> {
    let name = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_owned();
    let key = manifest.get("entryKey").and_then(Value::as_str);
    let id = id_of(item)
        .or_else(|| key.map(str::to_owned))
        .unwrap_or_else(|| name.clone());
    let o = Obj::need(manifest, at)?;
    o.skip(QUIET);
    let mut s = match runtime(manifest) {
        Ok((transport, off)) => {
            let mut s = Server::new(&id, &name, transport);
            s.keep_off.extend(off);
            s
        }
        Err((why, todo)) => {
            old.servers_left += 1;
            old.note(
                Fate::NotCarried,
                format!("server {name:?} ({at})"),
                why,
                todo,
            );
            return Ok(None);
        }
    };
    at.clone_into(&mut s.at);
    manifest
        .get("shortDescription")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .clone_into(&mut s.description);
    for t in manifest
        .get("toolPreview")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        s.tools
            .extend(t.get("name").and_then(Value::as_str).map(str::to_owned));
    }
    settings(&mut s, manifest);
    let remote = manifest.get("remoteConfig");
    if remote
        .and_then(|r| r.get("staticOAuthRequired"))
        .and_then(truth)
        == Some(true)
    {
        s.oauth = Some(OAuth {
            scopes: Vec::new(),
            client_id: Some(Template::hidden("")),
            client_secret: Some(Template::hidden("")),
        });
    }
    if o.get("injectObotHeaders").is_some_and(|v| !empty(v)) {
        s.keep_off
            .push("Obot sends it headers about the caller, which this gateway does not".to_owned());
    }
    let unread: Vec<String> = o
        .unread()
        .into_iter()
        .filter(|k| k != "injectObotHeaders")
        .collect();
    if !unread.is_empty() {
        s.keep_off.push(format!(
            "its entry has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    let catalog = ["mcpCatalogID", "catalogName", "mcpCatalogId"]
        .iter()
        .find_map(|k| item.get(*k)?.as_str())
        .unwrap_or("default");
    shelf
        .catalogs
        .entry(catalog.to_owned())
        .or_default()
        .push(id.clone());
    for known in [Some(id.as_str()), key] {
        shelf.ids.extend(known.map(|k| (k.to_owned(), id.clone())));
    }
    old.servers.push(s);
    Ok(Some(id))
}

type Refusal = (&'static str, &'static str);

/// How an entry is reached, and what keeps it off for now.
fn runtime(manifest: &Value) -> Result<(Transport, Option<String>), Refusal> {
    let part = |k: &str| manifest.get(k).cloned().unwrap_or(Value::Null);
    let word = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let words = |v: &Value| {
        v.get("args")
            .and_then(crate::obj::texts)
            .unwrap_or_default()
    };
    match manifest
        .get("runtime")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        kind @ ("npx" | "uvx") => {
            let config = part(&format!("{kind}Config"));
            let package = word(&config, "package").ok_or((
                "its entry names no package",
                "add it with `mcp-gateway add`",
            ))?;
            let mut argv = vec![Template::text(kind)];
            match word(&config, "command").filter(|_| kind == "uvx") {
                Some(command) => argv.extend([
                    Template::text("--from"),
                    Template::text(package),
                    value("command", &command, Refs::Braces),
                ]),
                None => argv.push(Template::text(package)),
            }
            argv.extend(args(words(&config), Refs::Braces));
            Ok((Transport::Stdio { argv, cwd: None }, None))
        }
        "containerized" => {
            let config = part("containerizedConfig");
            let inside = config.get("port").and_then(Value::as_u64).unwrap_or(8099);
            let path = word(&config, "path").unwrap_or_else(|| "/mcp".to_owned());
            let image = word(&config, "image")
                .ok_or(("its entry names no image", "add it with `mcp-gateway add`"))?;
            let slash = if path.starts_with('/') { "" } else { "/" };
            Ok((
                Transport::Http {
                    url: Template::text(format!("http://127.0.0.1:{inside}{slash}{path}")),
                    streamable: Some(true),
                },
                Some(format!(
                    "Obot starts its container ({image}) and speaks HTTP to it; this gateway starts programs that speak over their input and output. Start the container yourself with port {inside} published, then turn this server on"
                )),
            ))
        }
        "remote" => {
            let config = part("remoteConfig");
            if word(&config, "tunnelName").is_some()
                || config.get("tunnelRequired").and_then(truth) == Some(true)
            {
                return Err((
                    "Obot reaches it through a tunnel of its own",
                    "add it with `mcp-gateway add` at an address this machine can reach",
                ));
            }
            match word(&config, "fixedURL")
                .or_else(|| word(&config, "url"))
                .or_else(|| word(&config, "urlTemplate"))
            {
                Some(url) => Ok((
                    Transport::Http {
                        url: value("url", &url, Refs::Braces),
                        streamable: None,
                    },
                    None,
                )),
                None => Err((
                    "each person gives their own address for it in Obot",
                    "add each address with `mcp-gateway add`",
                )),
            }
        }
        "openapi" => Err((
            "Obot makes its tools from an OpenAPI file; there is no MCP server behind it",
            "bring the same file in with `mcp-gateway cap import`",
        )),
        "composite" => Err((
            "it is several servers under one name, in Obot's older form",
            "convert it to a vMCP in Obot first, or add its parts with `mcp-gateway add`",
        )),
        _ => Err((
            "its runtime is not known to this version",
            "add it with `mcp-gateway add`",
        )),
    }
}

/// Configuration values as variables and headers.
fn settings(s: &mut Server, manifest: &Value) {
    let lists = [
        (manifest.get("config"), None),
        (manifest.get("env"), Some("env")),
        (manifest.get("headers"), Some("header")),
        (manifest.pointer("/remoteConfig/headers"), Some("header")),
    ];
    for (list, usage) in lists {
        for c in list.and_then(Value::as_array).into_iter().flatten() {
            let Some(key) = c.get("key").and_then(Value::as_str) else {
                continue;
            };
            let on = |k: &str| c.get(k).and_then(truth) == Some(true);
            let usage = usage
                .or_else(|| c.get("usage").and_then(Value::as_str))
                .unwrap_or("env");
            if usage == "interpolated" || on("interpolated") {
                continue;
            }
            if usage == "file" || usage == "dynamicFile" || on("file") || on("dynamicFile") {
                s.keep_off.push(format!("Obot writes its setting {key} to a file and passes the path; write the file yourself and set {key} to it"));
                continue;
            }
            let given = c
                .get("value")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty());
            let must =
                on("required") || on("static") || c.get("secretBinding").is_some_and(|b| !empty(b));
            // What each person typed into Obot is not in the files.
            let template = match given {
                Some(v) if on("sensitive") => Template::hidden(v),
                Some(v) => value(key, v, Refs::Braces),
                None if must && usage == "env" && !on("sensitive") => Template::var(key),
                None if must => Template::hidden(""),
                None => continue,
            };
            let prefix = c.get("prefix").and_then(Value::as_str).unwrap_or_default();
            let template = if prefix.is_empty() {
                template
            } else {
                template.after(prefix)
            };
            let to = if usage == "header" {
                &mut s.headers
            } else {
                &mut s.env
            };
            to.insert(key.to_owned(), template);
        }
    }
}
