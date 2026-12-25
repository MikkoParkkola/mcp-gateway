// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Portkey, its MCP gateway.
//!
//! Portkey is a hosted service with no export file, so this reads saved
//! answers of its Admin API. Follows the public documentation read on
//! 2026-12-25 at `docs.portkey.ai/docs/product/mcp-gateway/` (access control,
//! tool provisioning, registry, authentication, guardrails) and the pages of
//! the Admin API for MCP integrations and MCP servers.
//!
//! Files are told apart by what they hold; a list that belongs to one
//! integration or server says so in the file's name, by its slug:
//!
//! - an MCP integration: where the server is and how to sign in to it;
//! - an MCP server: an integration offered in one workspace;
//! - `capabilities`: each tool with `enabled`, for the whole organisation (on
//!   the integration) and for the workspace (on the server). A tool must be on
//!   at both. What happens to a tool added later is not documented, so only
//!   the tools listed as on are carried;
//! - `user-access`: who may use a server, with `default_user_access`.
//!
//! Keys cannot be read back out of Portkey, so everyone needs a new one.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::Source;
use crate::expr::Expr;
use crate::model::{Fate, OAuth, OldGateway, Person, Product, Proof, Server, Transport};
use crate::obj::{Obj, empty, truth};
use crate::values::{Refs, Template, read as value};

/// Tools on, and all tools named.
type Tools = (BTreeSet<String>, BTreeSet<String>);

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::Portkey);
    let docs = source.docs()?;
    let mut integrations: BTreeMap<String, &Value> = BTreeMap::new();
    let mut offers: Vec<(&Value, String)> = Vec::new();
    let mut tools: Vec<(&str, Tools)> = Vec::new();
    let mut access: Vec<(&str, &Value)> = Vec::new();
    for doc in &docs {
        if doc.tree.get("default_user_access").is_some() {
            access.push((doc.name, &doc.tree));
            continue;
        }
        let list: Vec<&Value> = match doc
            .tree
            .get("data")
            .and_then(Value::as_array)
            .or_else(|| doc.tree.as_array())
        {
            Some(list) => list.iter().collect(),
            None => vec![&doc.tree],
        };
        if !list.is_empty()
            && list.iter().all(|v| {
                v.get("type").is_some() && v.get("name").is_some() && v.get("enabled").is_some()
            })
        {
            tools.push((doc.name, listed(&list)));
            continue;
        }
        for (i, item) in list.into_iter().enumerate() {
            if item.get("mcp_integration_id").is_some() {
                offers.push((item, format!("{}[{i}]", doc.name)));
            } else if item.get("url").is_some() && item.get("transport").is_some() {
                for key in ["id", "slug"] {
                    if let Some(k) = item.get(key).and_then(Value::as_str) {
                        integrations.insert(k.to_owned(), item);
                    }
                }
            } else if item.get("guardrails").is_some() || item.get("checks").is_some() {
                return Err(format!(
                    "{} holds guardrails, which may refuse calls by their content; take them out of the folder, and expect the tools they guard to be written here without them only after you agree",
                    doc.name
                ));
            }
        }
    }
    if integrations.is_empty() {
        return Err(
            "none of the files is a saved answer of Portkey's Admin API about MCP integrations"
                .to_owned(),
        );
    }
    old.note(
        Fate::NeedsYou,
        "guardrails on tool calls",
        "Portkey may refuse a call by its content; the answers about servers do not say whether any guardrail does",
        "look at the guardrails whose target is mcp_tools, and keep a tool off here while you need them",
    );
    let mut offered = BTreeSet::new();
    for (offer, at) in &offers {
        let key = offer
            .get("mcp_integration_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let details = offer
            .get("mcp_integration_details")
            .filter(|d| d.get("url").is_some());
        let Some(integration) = integrations.get(key).copied().or(details) else {
            old.servers_left += 1;
            old.note(
                Fate::NotCarried,
                format!("server ({at})"),
                "its integration is not among the files",
                "save the integration it names as well",
            );
            continue;
        };
        offered.insert(slug(integration));
        let org = find(&tools, &["integration"], &[slug(integration)]);
        let own = find(
            &tools,
            &["server"],
            &[
                slug(offer),
                offer.get("id").and_then(Value::as_str).unwrap_or_default(),
            ],
        );
        server(&mut old, integration, Some(offer), at, org, own, &access)?;
    }
    let mut seen = BTreeSet::new();
    for integration in integrations.values().copied() {
        if !offered.contains(slug(integration)) && seen.insert(slug(integration)) {
            let org = find(&tools, &["integration"], &[slug(integration)]);
            server(
                &mut old,
                integration,
                None,
                "an integration offered in no workspace",
                org,
                None,
                &access,
            )?;
        }
    }
    Ok(old)
}

fn slug(v: &Value) -> &str {
    ["slug", "id", "name"]
        .iter()
        .find_map(|k| v.get(*k)?.as_str())
        .unwrap_or("unnamed")
}

fn listed(list: &[&Value]) -> Tools {
    let mut out = Tools::default();
    for t in list
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("tool"))
    {
        if let Some(name) = t.get("name").and_then(Value::as_str) {
            out.1.insert(name.to_owned());
            let on = |k: &str| t.get(k).is_none_or(|v| truth(v) == Some(true));
            if on("enabled") && on("integration_enabled") {
                out.0.insert(name.to_owned());
            }
        }
    }
    out
}

/// The list whose file is named after one of `slugs`.
fn find<'a>(tools: &'a [(&str, Tools)], kinds: &[&str], slugs: &[&str]) -> Option<&'a Tools> {
    let named = |file: &str| {
        let words: Vec<&str> = file.split(['/', '\\']).collect();
        slugs.iter().any(|s| {
            !s.is_empty()
                && words
                    .iter()
                    .any(|w| *w == *s || w.split('.').any(|p| p == *s))
        })
    };
    let mut hits = tools
        .iter()
        .filter(|(file, _)| named(file) && kinds.iter().all(|k| file.contains(k)));
    match (hits.next(), hits.next()) {
        (Some((_, t)), None) => Some(t),
        _ => None,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn server(
    old: &mut OldGateway,
    integration: &Value,
    offer: Option<&Value>,
    at: &str,
    org: Option<&Tools>,
    own: Option<&Tools>,
    access: &[(&str, &Value)],
) -> Result<(), String> {
    let named = offer.unwrap_or(integration);
    let name = slug(named).to_owned();
    let o = Obj::need(integration, at)?;
    let url = value("url", o.str("url").unwrap_or_default(), Refs::Literal);
    let streamable = match o.str("transport").unwrap_or_default() {
        "http" => Some(true),
        "sse" => Some(false),
        _ => None,
    };
    let id = format!("{name}#{}", old.servers.len());
    let mut s = Server::new(&id, &name, Transport::Http { url, streamable });
    s.at = format!("{at}, {name}");
    o.str("description")
        .unwrap_or_default()
        .clone_into(&mut s.description);
    let active = |v: &Value| {
        v.get("status")
            .and_then(Value::as_str)
            .is_none_or(|s| s == "active")
    };
    s.enabled = active(integration) && offer.is_none_or(active);
    let config = match o.get("configurations") {
        Some(Value::String(text)) => serde_json::from_str(text).unwrap_or(Value::Null),
        Some(v) => v.clone(),
        None => Value::Null,
    };
    if let Some(headers) = config.get("custom_headers").and_then(Value::as_object) {
        for (k, v) in headers {
            s.headers.insert(
                k.clone(),
                value(k, v.as_str().unwrap_or_default(), Refs::Literal),
            );
        }
    }
    match o.str("auth_type").unwrap_or("none") {
        "headers" if s.headers.is_empty() => {
            s.headers.insert(
                "Authorization".to_owned(),
                Template::hidden("").after("Bearer "),
            );
        }
        "none" | "headers" => {}
        "oauth_auto" => s.oauth = Some(OAuth::default()),
        "oauth_client_credentials" => {
            s.oauth = Some(OAuth {
                scopes: Vec::new(),
                client_id: Some(Template::hidden("")),
                client_secret: Some(Template::hidden("")),
            });
        }
        _ => s
            .keep_off
            .push("its way of signing in is not known to this version".to_owned()),
    }
    for (key, v) in config.as_object().into_iter().flatten() {
        if key != "custom_headers" && !key.starts_with("oauth") && !empty(v) {
            s.keep_off.push(format!(
                "Portkey's setting {key} on it has no counterpart here"
            ));
        }
    }
    let (org_on, org_all) = org.cloned().unwrap_or_default();
    s.tools = org_all;
    let rule = match (org, own) {
        (Some(_), None) if offer.is_none() => Expr::names(&org_on),
        (org, Some((on, all))) => {
            s.tools.extend(all.iter().cloned());
            // Off for the organisation is off everywhere.
            Expr::names(on.iter().filter(|t| org.is_none() || org_on.contains(*t)))
        }
        _ => Expr::Unknown(
            "which tools are on: the capabilities of this server are not among the files"
                .to_owned(),
        ),
    };
    old.servers.push(s);
    let Some(offer) = offer else {
        old.note(
            Fate::NeedsYou,
            format!("server {name:?} ({at})"),
            "it was offered in no workspace, so nobody could call it",
            "give a key its name when somebody should",
        );
        return Ok(());
    };
    let workspace = offer
        .get("workspace_id")
        .and_then(Value::as_str)
        .unwrap_or("workspace");
    let slugs = [
        slug(offer),
        offer.get("id").and_then(Value::as_str).unwrap_or_default(),
    ];
    let who: Vec<&Value> = access
        .iter()
        .filter(|(file, _)| {
            slugs
                .iter()
                .any(|s| !s.is_empty() && file.split(['/', '\\', '.']).any(|w| w == *s))
        })
        .map(|(_, v)| *v)
        .collect();
    let why = || Proof::NeedsNewKey("Portkey does not give keys back".to_owned());
    let mut grant = |name: String, rule: Expr| {
        if let Some(p) = old.people.iter_mut().find(|p| p.name == name) {
            p.grant(&id, rule);
        } else {
            let mut p = Person::new(name, why());
            at.clone_into(&mut p.at);
            p.grant(&id, rule);
            old.people.push(p);
        }
    };
    let [list] = who.as_slice() else {
        grant(
            format!("workspace-{workspace}"),
            Expr::all([
                rule,
                Expr::Unknown("who may use it: its user access is not among the files".to_owned()),
            ]),
        );
        return Ok(());
    };
    for u in list
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let word = |k: &str| u.get(k).and_then(Value::as_str).unwrap_or_default();
        let name = format!("{} {}", word("first_name"), word("last_name"));
        let name = if name.trim().is_empty() {
            word("user_id").to_owned()
        } else {
            name.trim().to_owned()
        };
        if u.get("enabled").and_then(truth) == Some(true) {
            grant(name, rule.clone());
        }
    }
    // A key of the workspace belongs to nobody, and follows the default.
    if list.get("default_user_access").and_then(Value::as_str) == Some("allow") {
        grant(format!("workspace-{workspace}"), rule);
    }
    Ok(())
}
