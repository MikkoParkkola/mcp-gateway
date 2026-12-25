// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `MetaMCP`.
//!
//! Follows `github.com/metatool-ai/metamcp` at `05818ec2` (MIT):
//! `apps/backend/src/db/schema.ts`, the API key middleware under
//! `apps/backend/src/middleware`, and the tool filter of
//! `apps/backend/src/lib/metamcp`.
//!
//! Everything stands in `PostgreSQL`, so the whole of it is read from a plain
//! `pg_dump`; the server list alone also comes from the page's own export,
//! `{"mcpServers": {...}}`.
//!
//! - A namespace holds servers and may switch one, or one of its tools, off.
//!   A tool the namespace has never seen is on.
//! - An endpoint offers one namespace. With API keys on, a public endpoint
//!   (no owner) takes any active key, and a private one only its owner's
//!   keys. With neither API keys nor OAuth it is open to anyone.

use std::collections::BTreeMap;

use serde_json::Value;

use super::dump::{self, Tables};
use super::litellm::args;
use super::{Source, floor_u32};
use crate::expr::Expr;
use crate::model::{Fate, OldGateway, Person, Product, Proof, Server, Transport};
use crate::obj::{Obj, number, truth};
use crate::values::{Refs, Secret, Template, read as value};

const TABLES: &[&str] = &[
    "mcp_servers",
    "tools",
    "namespaces",
    "endpoints",
    "namespace_server_mappings",
    "namespace_tool_mappings",
    "api_keys",
];

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::MetaMcp);
    let docs = source.docs()?;
    let tables = dump::tables(source, &docs, TABLES)?;
    if tables.contains_key("mcp_servers") {
        for (i, row) in rows(&tables, "mcp_servers").enumerate() {
            let id = text(row, "uuid")
                .ok_or_else(|| format!("mcp_servers, row {}: it has no uuid", i + 1))?;
            let mut row = row.clone();
            row["args"] = Value::from(dump::list(row.get("args"))?);
            row["env"] = dump::json(row.get("env"))?;
            row["headers"] = dump::json(row.get("headers"))?;
            let name = text(&row, "name").unwrap_or(id).to_owned();
            server(&mut old, id, &name, &row, &format!("mcp_servers, {name}"))?;
        }
        rules(&mut old, &tables)?;
        return Ok(old);
    }
    for doc in &docs {
        let Some(servers) = doc.tree.get("mcpServers").and_then(Value::as_object) else {
            continue;
        };
        for (name, entry) in servers {
            server(
                &mut old,
                name,
                name,
                entry,
                &format!("{}, mcpServers.{name}", doc.name),
            )?;
        }
    }
    if old.servers.is_empty() && old.servers_left == 0 {
        return Err(
            "none of the files is a database dump or a server export of MetaMCP".to_owned(),
        );
    }
    old.note(
        Fate::NeedsYou,
        "namespaces, endpoints and API keys",
        "the server export does not hold them, so nobody but one new key is given access",
        "add a dump: pg_dump --format=plain of the MetaMCP database, saved as a .sql file",
    );
    let mut person = Person::new(
        "metamcp-owner",
        Proof::NeedsNewKey("the server export holds no keys".to_owned()),
    );
    "the server export".clone_into(&mut person.at);
    for id in old.servers.iter().map(|s| s.id.clone()).collect::<Vec<_>>() {
        person.grant(&id, Expr::Always);
    }
    old.people.push(person);
    Ok(old)
}

fn rows<'a>(tables: &'a Tables, name: &str) -> impl Iterator<Item = &'a Value> {
    tables.get(name).into_iter().flatten()
}

fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn flag(row: &Value, key: &str) -> bool {
    row.get(key).and_then(truth) == Some(true)
}

fn server(
    old: &mut OldGateway,
    id: &str,
    name: &str,
    entry: &Value,
    at: &str,
) -> Result<(), String> {
    let o = Obj::need(entry, at)?;
    o.skip(&[
        "uuid",
        "name",
        "created_at",
        "updated_at",
        "user_id",
        "error_status",
        "id",
        "disabled",
        "autoApprove",
    ]);
    let kind = o
        .str("type")
        .unwrap_or_default()
        .to_ascii_uppercase()
        .replace(['-', ' '], "_");
    let url = o.str("url").filter(|u| !u.is_empty());
    let command = o.str("command").filter(|c| !c.is_empty());
    let transport = match (kind.as_str(), url, command) {
        ("" | "STDIO", None, Some(command)) | ("STDIO", _, Some(command)) => {
            let mut argv = vec![value("command", command, Refs::Braces)];
            argv.extend(args(o.list("args")?.unwrap_or_default(), Refs::Braces));
            Transport::Stdio { argv, cwd: None }
        }
        (kind, Some(url), _) if kind != "STDIO" => Transport::Http {
            url: value("url", url, Refs::Braces),
            streamable: match kind {
                "SSE" => Some(false),
                "STREAMABLE_HTTP" | "STREAMABLEHTTP" => Some(true),
                _ => None,
            },
        },
        _ => {
            old.servers_left += 1;
            old.note(
                Fate::NotCarried,
                format!("server {name:?} ({at})"),
                "its entry has neither a command nor an address",
                "add it with `mcp-gateway add`",
            );
            return Ok(());
        }
    };
    o.skip(&["url", "command", "args"]);
    let mut s = Server::new(id, name, transport);
    at.clone_into(&mut s.at);
    o.str("description")
        .unwrap_or_default()
        .clone_into(&mut s.description);
    s.enabled = !flag(entry, "disabled");
    for (k, v) in o
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        s.env.insert(
            k.clone(),
            value(k, v.as_str().unwrap_or_default(), Refs::Braces),
        );
    }
    for (k, v) in o
        .get("headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        s.headers.insert(
            k.clone(),
            value(k, v.as_str().unwrap_or_default(), Refs::Braces),
        );
    }
    let bearer = o
        .first(&["bearer_token", "bearerToken"])
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    if let Some(token) = bearer {
        let token: Template = value("token", token, Refs::Braces).after("Bearer ");
        s.headers.insert("Authorization".to_owned(), token);
    }
    if o.first(&["forward_headers", "forwardHeaders"])
        .is_some_and(|v| !crate::obj::empty(v) && v.as_str() != Some("{}"))
    {
        s.keep_off.push("it is sent headers of each caller (forward headers), which this gateway does not pass on by itself".to_owned());
    }
    let unread = o.unread();
    if !unread.is_empty() {
        s.keep_off.push(format!(
            "its entry has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    old.servers.push(s);
    Ok(())
}

/// What each namespace offers, by server id.
fn offers(old: &mut OldGateway, tables: &Tables) -> BTreeMap<String, BTreeMap<String, Expr>> {
    let mut names: BTreeMap<&str, &str> = BTreeMap::new();
    for tool in rows(tables, "tools") {
        if let (Some(id), Some(name)) = (text(tool, "uuid"), text(tool, "name")) {
            names.insert(id, name);
            if let Some(s) = old
                .servers
                .iter_mut()
                .find(|s| Some(s.id.as_str()) == text(tool, "mcp_server_uuid"))
            {
                s.tools.insert(name.to_owned());
            }
        }
    }
    let mut out: BTreeMap<String, BTreeMap<String, Expr>> = BTreeMap::new();
    for m in rows(tables, "namespace_server_mappings") {
        if let (Some(ns), Some(server)) = (text(m, "namespace_uuid"), text(m, "mcp_server_uuid")) {
            // Anything but ACTIVE is off.
            let rule = if text(m, "status") == Some("ACTIVE") {
                Expr::Always
            } else {
                Expr::Never
            };
            out.entry(ns.to_owned())
                .or_default()
                .insert(server.to_owned(), rule);
        }
    }
    let mut renamed = 0;
    for m in rows(tables, "namespace_tool_mappings") {
        let (Some(ns), Some(server), Some(tool)) = (
            text(m, "namespace_uuid"),
            text(m, "mcp_server_uuid"),
            text(m, "tool_uuid"),
        ) else {
            continue;
        };
        renamed += usize::from(text(m, "override_name").is_some());
        if text(m, "status") == Some("ACTIVE") {
            continue;
        }
        let Some(rule) = out.get_mut(ns).and_then(|n| n.get_mut(server)) else {
            continue;
        };
        let off = match names.get(tool) {
            Some(name) => Expr::Exact((*name).to_owned()).negate(),
            // A tool is off and its name is not in the dump: trust nothing.
            None => Expr::Unknown("a switched-off tool whose name is not in the dump".to_owned()),
        };
        *rule = Expr::all([rule.clone(), off]);
    }
    if renamed > 0 {
        old.note(
            Fate::NotCarried,
            format!("{renamed} renamed tools"),
            "MetaMCP showed them under another name; here a tool keeps the name its server gives it",
            "tell the people who use them the tool's own name",
        );
    }
    out
}

fn rules(old: &mut OldGateway, tables: &Tables) -> Result<(), String> {
    let offers = offers(old, tables);
    let keys: Vec<&Value> = rows(tables, "api_keys")
        .filter(|k| flag(k, "is_active"))
        .collect();
    let mut people: Vec<Person> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let proof = text(k, "key").map_or_else(
                || Proof::NeedsNewKey("the dump does not hold its key".to_owned()),
                |key| Source::proof_of(&Secret::new(key)),
            );
            let mut p = Person::new(
                text(k, "name").map_or_else(|| format!("metamcp-key-{}", i + 1), str::to_owned),
                proof,
            );
            p.at = format!("api_keys, row {}", i + 1);
            p
        })
        .collect();
    for e in rows(tables, "endpoints") {
        let name = text(e, "name").unwrap_or("unnamed");
        let label = format!("endpoint {name:?}");
        let Some(offer) = text(e, "namespace_uuid").and_then(|n| offers.get(n)) else {
            continue;
        };
        if flag(e, "enable_metamcp_admin_tools") {
            old.note(
                Fate::NotCarried,
                format!("{label}, administration tools"),
                "MetaMCP offered tools that change MetaMCP itself",
                "use the pages and commands of this gateway instead",
            );
        }
        let key_auth = flag(e, "enable_api_key_auth");
        let oauth = flag(e, "enable_oauth");
        if oauth {
            old.note(
                Fate::NeedsYou,
                format!("{label}, sign-in with OAuth"),
                "people signed in with their MetaMCP account, which does not exist here",
                "give them API keys, or set up key_server with your own identity provider",
            );
        }
        let owner = text(e, "user_id");
        let holders: Vec<usize> = (0..keys.len())
            .filter(|i| key_auth && owner.is_none_or(|o| text(keys[*i], "user_id") == Some(o)))
            .collect();
        let limit = limit(old, e, &label, holders.len())?;
        for (server, rule) in offer {
            if old.server(server).is_none() {
                continue;
            }
            if !key_auth && !oauth {
                let had = old.open.remove(server).unwrap_or(Expr::Never);
                old.open
                    .insert(server.clone(), Expr::any([had, rule.clone()]));
                if limit.is_some()
                    && let Some(s) = old.servers.iter_mut().find(|s| s.id == *server)
                {
                    s.keep_off.push(format!(
                        "{label} limited its calls over all callers; here a limit belongs to a key"
                    ));
                }
            }
            for i in &holders {
                people[*i].grant(server, rule.clone());
            }
        }
        for i in holders {
            let p = &mut people[i];
            p.per_minute = match (p.per_minute, limit) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    old.people = people;
    Ok(())
}

/// Calls a minute for each of `holders` keys of an endpoint.
fn limit(
    old: &mut OldGateway,
    e: &Value,
    label: &str,
    holders: usize,
) -> Result<Option<u32>, String> {
    let rate = |on: &str, max: &str, secs: &str| -> Result<Option<f64>, String> {
        if !flag(e, on) {
            return Ok(None);
        }
        let get = |k: &str| e.get(k).and_then(number).filter(|n| *n > 0.0);
        match (get(max), get(secs)) {
            (Some(n), Some(s)) => Ok(Some(n * 60.0 / s)),
            _ => Err(format!(
                "{label}: its limit is on, but {max} or {secs} cannot be read"
            )),
        }
    };
    let all = rate("enable_max_rate", "max_rate", "max_rate_seconds")?;
    let each = rate(
        "enable_client_max_rate",
        "client_max_rate",
        "client_max_rate_seconds",
    )?;
    let share = all.map(|r| {
        if holders > 1 {
            old.note(
                Fate::Stricter,
                format!("{label}, limit of calls"),
                format!("{holders} keys shared it; here each gets an equal part"),
                "raise rate_limit on the keys that need more",
            );
        }
        r / f64::from(u32::try_from(holders.max(1)).unwrap_or(u32::MAX))
    });
    Ok([share, each]
        .into_iter()
        .flatten()
        .reduce(f64::min)
        .map(floor_u32))
}
