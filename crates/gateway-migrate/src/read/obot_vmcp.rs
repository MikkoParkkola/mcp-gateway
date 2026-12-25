// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Obot's virtual servers.
//!
//! Follows `apiclient/types/vmcp.go` and `pkg/vmcp/profiles.go` at
//! `145ca3fe`. A virtual server joins components, each a catalogue entry with
//! its own configuration. Where a component lists tools (`toolOverrides`),
//! only the enabled ones exist; with no list, every tool does. Profiles add:
//! one gives its subjects all components, or some, each with all its tools
//! (`allowedTools` absent) or only those named; an empty list gives none.

use serde_json::Value;

use super::obot::{People, Shelf, entry};
use crate::expr::Expr;
use crate::model::{Fate, OldGateway};
use crate::obj::{Obj, truth};
use crate::values::{Template, literal};

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
pub fn read(
    old: &mut OldGateway,
    shelf: &mut Shelf,
    people: &mut People,
    item: &Value,
    at: &str,
) -> Result<(), String> {
    let vmcp = item.get("manifest").unwrap_or(item);
    let name = vmcp
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_owned();
    let list = |k: &str| {
        vmcp.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    // Component id, its server, the tools it has.
    let mut parts: Vec<(String, String, Expr)> = Vec::new();
    for (i, c) in list("components").iter().enumerate() {
        let at = format!("{at}, components[{i}]");
        let o = Obj::need(c, &at)?;
        o.skip(&[
            "mcpCatalogID",
            "sourceDigest",
            "forceSingleUser",
            "oauthCredentialID",
        ]);
        let title = o.str("name").unwrap_or("unnamed");
        let id = o.str("id").unwrap_or(title).to_owned();
        let source = ["mcpServerCatalogEntryID", "mcpServerCatalogEntryKey"]
            .iter()
            .filter_map(|k| o.str(k))
            .find_map(|k| shelf.ids.get(k).cloned());
        let server = match (
            source,
            o.get("catalogEntry").and_then(|e| e.get("manifest")),
        ) {
            (Some(server), _) => Some(server),
            (None, Some(manifest)) => entry(old, shelf, &Value::Null, manifest, &at)?,
            (None, None) => {
                old.servers_left += 1;
                old.note(
                    Fate::NotCarried,
                    format!("component {title:?} of {name:?} ({at})"),
                    "its catalogue entry is not among the files",
                    "add the catalogue that holds it",
                );
                None
            }
        };
        let Some(mut server) = server else { continue };
        let settings = o
            .get("configuration")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let overrides = o
            .get("toolOverrides")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if o.str("toolPrefix").is_some_and(|p| !p.is_empty())
            || overrides.iter().any(|t| {
                t.get("overrideName")
                    .and_then(Value::as_str)
                    .is_some_and(|n| !n.is_empty())
            })
        {
            old.note(
                Fate::NotCarried,
                format!("new tool names in {title:?} of {name:?} ({at})"),
                "here a tool keeps the name its server gives it",
                "tell the people who use them the tool's own name",
            );
        }
        let tools = if overrides.is_empty() {
            Expr::Always
        } else {
            Expr::names(
                overrides
                    .iter()
                    .filter(|t| t.get("enabled").and_then(truth) == Some(true))
                    .filter_map(|t| t.get("name")?.as_str()),
            )
        };
        let unread = o.unread();
        if !settings.is_empty() || !unread.is_empty() {
            server = own_copy(
                old,
                shelf,
                &server,
                &format!("{name}-{title}"),
                &settings,
                &unread,
                &at,
            );
        }
        parts.push((id, server, tools));
    }
    for (i, p) in list("profiles").iter().enumerate() {
        let at = format!("{at}, profiles[{i}]");
        let o = Obj::need(p, &at)?;
        o.skip(&["id", "name"]);
        let permissions = o
            .first(&["vmcpPermissions", "permissions"])
            .cloned()
            .unwrap_or(Value::Null);
        let subjects = o
            .get("subjects")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let unread = o.unread();
        if !unread.is_empty() {
            old.rules_left += subjects.len().max(1);
            old.note(
                Fate::NotCarried,
                format!("profile {at}"),
                format!(
                    "it has settings this version does not know: {}",
                    unread.join(", ")
                ),
                "give the people it names their access yourself",
            );
            continue;
        }
        let all = permissions.get("allowAllComponents").and_then(truth) == Some(true);
        for (id, server, tools) in &parts {
            let rule = match permissions.get("allowedComponents").and_then(|c| c.get(id)) {
                _ if all => Expr::Always,
                None => continue,
                Some(set) => match set.get("allowedTools").filter(|t| !t.is_null()) {
                    None => Expr::Always,
                    Some(list) => match crate::obj::texts(list) {
                        Some(names) => Expr::names(names),
                        None => Expr::Unknown("a list of tools that cannot be read".to_owned()),
                    },
                },
            };
            for s in &subjects {
                people
                    .of(shelf, s, &at)
                    .grant(server, Expr::all([rule.clone(), tools.clone()]));
            }
        }
    }
    Ok(())
}

/// A component with settings of its own is a server of its own.
fn own_copy(
    old: &mut OldGateway,
    shelf: &mut Shelf,
    of: &str,
    name: &str,
    settings: &[Value],
    unread: &[String],
    at: &str,
) -> String {
    let Some(mut s) = old.server(of).cloned() else {
        return of.to_owned();
    };
    s.id = format!("{of}/{at}");
    name.clone_into(&mut s.name);
    at.clone_into(&mut s.at);
    for c in settings {
        let Some(key) = c.get("key").and_then(Value::as_str) else {
            continue;
        };
        let given = c
            .get("value")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty());
        let to = if s.headers.contains_key(key) {
            &mut s.headers
        } else {
            &mut s.env
        };
        match c
            .get("policy")
            .and_then(Value::as_str)
            .unwrap_or("userAllowed")
        {
            "prohibited" => {
                to.remove(key);
            }
            // The API leaves a fixed value out of what it returns.
            "fixed" => {
                to.insert(
                    key.to_owned(),
                    given.map_or_else(|| Template::hidden(""), |v| literal(key, v)),
                );
            }
            _ => {}
        }
    }
    if !unread.is_empty() {
        s.keep_off.push(format!(
            "its component has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    let id = s.id.clone();
    shelf.ids.insert(id.clone(), id.clone());
    old.servers.push(s);
    id
}
