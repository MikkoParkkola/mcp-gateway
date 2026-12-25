// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `ContextForge` MCP Gateway.
//!
//! Follows `github.com/IBM/mcp-context-forge` at `336b7f35`, version 1.1.4
//! (Apache-2.0): `mcpgateway/services/export_service.py` (what
//! `mcpgateway export` writes), `mcpgateway/db.py`, `mcpgateway/auth.py`,
//! `mcpgateway/middleware/token_scoping.py` and `middleware/rbac.py`.
//!
//! - The export holds federated servers (`gateways`), virtual servers
//!   (`servers`, a chosen set of tools) and REST tools. It holds no tokens.
//! - Tokens stand in the table `email_api_tokens` as the SHA-256 of the
//!   token, so with a dump a person keeps the token they have.
//! - A call passes two checks. The token's teams: public tools for everyone,
//!   team tools for the token's team, private ones for their owner. And the
//!   person's roles: one of them must hold `tools.execute` or `*`. On `/mcp`
//!   only a role for everything counts; a role held in the token's team
//!   counts on the address of a virtual server (`/servers/ID/mcp`), so such
//!   a token reaches the tools of virtual servers alone
//!   (`transports/streamablehttp_transport.py`, `services/permission_service.py`).
//! - A token may be held to one virtual server, and to addresses, hours or
//!   amounts; the last three have no counterpart, so such a token is not
//!   carried.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::dump::{self, Tables};
use super::{Doc, Source, rfc3339};
use crate::expr::Expr;
use crate::model::{Fate, OAuth, OldGateway, Person, Product, Proof, Server, Transport};
use crate::obj::{Obj, empty, truth};
use crate::values::{Refs, Template, read as value};

const TABLES: &[&str] = &[
    "gateways",
    "tools",
    "servers",
    "server_tool_association",
    "email_api_tokens",
    "email_users",
    "roles",
    "user_roles",
    "email_team_members",
    "email_teams",
];

/// Settings of a federated server that change neither who may call it nor
/// how it is reached.
const QUIET: &[&str] = &[
    "id",
    "name",
    "status",
    "status_message",
    "registration_attempts",
    "next_retry_at",
    "last_error",
    "lifecycle_claimed_by",
    "lifecycle_claimed_at",
    "lifecycle_claim_expires_at",
    "upstream_instructions",
    "slug",
    "description",
    "capabilities",
    "tags",
    "created_at",
    "updated_at",
    "created_by",
    "modified_by",
    "version",
    "created_from_ip",
    "created_via",
    "created_user_agent",
    "modified_from_ip",
    "modified_via",
    "modified_user_agent",
    "import_batch_id",
    "federation_source",
    "last_seen",
    "last_refresh_at",
    "refresh_interval_seconds",
    "health_check",
    "health_check_interval",
    "health_check_timeout",
    "health_check_retries",
    "initial_capabilities",
    "reachable",
    "gateway_mode",
    "tool_validation_policy",
    "identity_propagation",
    "registration_metadata",
    "ca_certificate_sig",
    "signing_algorithm",
    "auth_username",
    "auth_header_key",
    "team_id",
    "owner_email",
    "visibility",
    "is_active",
    "enabled",
    "credentials_required",
    "auth_value",
    "auth_query_params",
    "auth_headers",
];

pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::ContextForge);
    let docs = source.docs()?;
    let tables = dump::tables(source, &docs, TABLES)?;
    if tables.contains_key("gateways") {
        for row in rows(&tables, "gateways") {
            gateway(&mut old, row, "gateways")?;
        }
        for row in rows(&tables, "tools") {
            if text(row, "gateway_id").is_none() {
                rest_tool(&mut old, row, "tools");
            }
        }
        people(source, &mut old, &tables)?;
        return Ok(old);
    }
    let mut any = false;
    for doc in &docs {
        any |= export(&mut old, doc)?;
    }
    if !any {
        return Err("none of the files is an export or a database dump of ContextForge".to_owned());
    }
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

fn on(row: &Value) -> bool {
    ["is_active", "enabled"]
        .iter()
        .filter_map(|k| row.get(*k))
        .filter_map(truth)
        .all(|b| b)
}

fn gateway(old: &mut OldGateway, row: &Value, file: &str) -> Result<(), String> {
    let name = text(row, "name").unwrap_or("unnamed").to_owned();
    let at = format!("{file}, {name}");
    // A JSON column of SQLite holds the word null where nothing is set.
    let mut row = row.clone();
    if let Some(fields) = row.as_object_mut() {
        fields.retain(|_, v| v.as_str() != Some("null"));
    }
    let row = &row;
    let o = Obj::need(row, &at)?;
    o.skip(QUIET);
    let Some(url) = o.str("url").filter(|u| !u.is_empty()) else {
        old.servers_left += 1;
        old.note(
            Fate::NotCarried,
            format!("server {name:?} ({at})"),
            "its entry has no address",
            "add it with `mcp-gateway add`",
        );
        return Ok(());
    };
    let streamable = match o
        .str("transport")
        .unwrap_or("SSE")
        .to_ascii_uppercase()
        .as_str()
    {
        "SSE" => Some(false),
        "STREAMABLEHTTP" | "STREAMABLE_HTTP" | "HTTP" => Some(true),
        _ => None,
    };
    let id = text(row, "id").unwrap_or(&name).to_owned();
    let mut s = Server::new(
        &id,
        &name,
        Transport::Http {
            url: value("url", url, Refs::Shell),
            streamable,
        },
    );
    s.at = at;
    text(row, "description")
        .unwrap_or_default()
        .clone_into(&mut s.description);
    s.enabled = on(row);
    let kind = o.str("auth_type").unwrap_or_default().to_ascii_lowercase();
    // Credentials are left out of an export and encrypted in the database.
    match kind.as_str() {
        "" | "none" => {}
        "bearer" => {
            s.headers.insert(
                "Authorization".into(),
                Template::hidden("").after("Bearer "),
            );
        }
        "basic" => {
            s.headers
                .insert("Authorization".into(), Template::hidden("").after("Basic "));
        }
        "oauth" => {
            let config = dump::json(o.get("oauth_config"))?;
            let get = |k: &str| {
                config
                    .get(k)
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
            };
            s.oauth = Some(OAuth {
                scopes: config
                    .get("scopes")
                    .and_then(crate::obj::texts)
                    .unwrap_or_default(),
                client_id: get("client_id").map(|v| value("id", v, Refs::Shell)),
                client_secret: get("client_secret").map(|_| Template::hidden("")),
            });
        }
        "authheaders" | "headers" => {
            let key = text(row, "auth_header_key").unwrap_or("Authorization");
            s.headers.insert(key.to_owned(), Template::hidden(""));
        }
        other => s
            .keep_off
            .push(format!("its sign-in {other:?} must be set up anew here")),
    }
    o.skip(&["oauth_config"]);
    if o.get("passthrough_headers")
        .is_some_and(|v| !matches!(dump::list(Some(v)), Ok(l) if l.is_empty()))
    {
        s.keep_off.push("it is sent headers of each caller (passthrough_headers), which this gateway does not pass on by itself".to_owned());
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

fn rest_tool(old: &mut OldGateway, row: &Value, file: &str) {
    let name = text(row, "original_name")
        .or(text(row, "name"))
        .unwrap_or("unnamed");
    let kind = text(row, "integration_type").unwrap_or("REST");
    old.note(
        Fate::NotCarried,
        format!("tool {name:?} ({file})"),
        format!("ContextForge turned a {kind} address into it; there is no MCP server behind it"),
        "describe it as a capability (docs/CAPABILITIES) or bring its OpenAPI file in with `mcp-gateway cap import`",
    );
}

/// One export file; whether it is one.
#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn export(old: &mut OldGateway, doc: &Doc<'_>) -> Result<bool, String> {
    let Some(entities) = doc.tree.get("entities") else {
        return Ok(false);
    };
    for field in ["version", "exported_at", "exported_by"] {
        if doc.tree.get(field).is_none() {
            return Err(format!(
                "{}: an export of ContextForge has the field {field}, and this file does not",
                doc.name
            ));
        }
    }
    let version = doc
        .tree
        .get("contextforge_version")
        .or_else(|| doc.tree.get("version"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if version
        .split(['.', '-'])
        .next()
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|major| major > 1 && major < 2000)
    {
        return Err(format!(
            "{}: ContextForge {version} is newer than the versions this reader knows (0 and 1)",
            doc.name
        ));
    }
    old.version = Some(version.to_owned());
    let list = |key: &str| {
        entities
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    for row in list("gateways") {
        gateway(old, &row, doc.name)?;
    }
    for row in list("tools") {
        rest_tool(old, &row, doc.name);
    }
    let why = || {
        Proof::NeedsNewKey(
            "an export holds no tokens; add a dump of the database to keep them".to_owned(),
        )
    };
    // Whoever runs ContextForge reaches every server.
    let mut admin = Person::new("contextforge-admin", why());
    doc.name.clone_into(&mut admin.at);
    for id in old.servers.iter().map(|s| s.id.clone()).collect::<Vec<_>>() {
        admin.grant(&id, Expr::Always);
    }
    old.people.push(admin);
    // Each virtual server is an address with its own set of tools.
    for row in list("servers") {
        let name = text(&row, "name").unwrap_or("unnamed").to_owned();
        let mut person = Person::new(format!("server-{name}"), why());
        person.at = format!("{}, virtual server {name}", doc.name);
        let mut left_out = 0;
        for tool in row
            .get("tool_refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let of = old.servers.iter_mut().find(|s| {
                text(tool, "gateway_id") == Some(&s.id)
                    || text(tool, "gateway_name") == Some(&s.name)
            });
            match (of, text(tool, "original_name")) {
                (Some(s), Some(t)) => {
                    s.tools.insert(t.to_owned());
                    person.grant(&s.id.clone(), Expr::Exact(t.to_owned()));
                }
                _ => left_out += 1,
            }
        }
        if left_out > 0 || row.get("tool_refs_complete").and_then(truth) == Some(false) {
            old.note(
                Fate::Stricter,
                format!("virtual server {name:?} ({})", doc.name),
                "some of its tools do not name an MCP server of this export, so they are left out",
                "add them to the allowed_tools of its key",
            );
        }
        if !on(&row) {
            old.note(
                Fate::NotCarried,
                format!("virtual server {name:?} ({})", doc.name),
                "it was switched off",
                "nothing, or give it a key",
            );
            continue;
        }
        old.people.push(person);
    }
    for part in ["prompts", "resources", "roots"] {
        let n = list(part).len();
        if n > 0 {
            old.note(
                Fate::NotCarried,
                format!("{n} {part} ({})", doc.name),
                "ContextForge kept them itself; here they come from the servers",
                "serve them from an MCP server, if anybody uses them",
            );
        }
    }
    Ok(true)
}

/// A tool of a federated server, as rules see it.
struct Tool<'a> {
    id: &'a str,
    server: &'a str,
    name: &'a str,
    row: &'a Value,
}

struct Caller<'a> {
    email: &'a str,
    team: Option<&'a str>,
}

impl Caller<'_> {
    /// Whether the token's teams let it see `row`.
    fn sees(&self, row: &Value) -> bool {
        match text(row, "visibility") {
            Some("public") => true,
            Some("team") => self.team.is_some() && text(row, "team_id") == self.team,
            // Private things need a token of a team besides ownership.
            Some("private") => self.team.is_some() && text(row, "owner_email") == Some(self.email),
            _ => false,
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn people(source: &Source<'_>, old: &mut OldGateway, tables: &Tables) -> Result<(), String> {
    let Some(tokens) = tables.get("email_api_tokens") else {
        return Err("the dump holds no table email_api_tokens; dump the whole database".to_owned());
    };
    let tools: Vec<Tool<'_>> = rows(tables, "tools")
        .filter_map(|row| {
            Some(Tool {
                id: text(row, "id")?,
                server: text(row, "gateway_id")?,
                name: text(row, "original_name")?,
                row,
            })
        })
        .collect();
    for t in &tools {
        if let Some(s) = old.servers.iter_mut().find(|s| s.id == t.server) {
            s.tools.insert(t.name.to_owned());
        }
    }
    let gateways: BTreeMap<&str, &Value> = rows(tables, "gateways")
        .filter_map(|g| Some((text(g, "id").or(text(g, "name"))?, g)))
        .collect();
    for (i, row) in tokens.iter().enumerate() {
        let email = text(row, "user_email").unwrap_or_default();
        let name = format!(
            "{}-{}",
            email.split('@').next().unwrap_or_default(),
            text(row, "name").unwrap_or("token")
        );
        let at = format!("email_api_tokens, row {}", i + 1);
        let left = |old: &mut OldGateway, why: &str, todo: &str| {
            old.note(
                Fate::NotCarried,
                format!("token {name:?} ({at})"),
                why,
                todo,
            );
        };
        if !on(row) || text(row, "expires_at").is_some_and(|e| source.ended(e)) {
            left(
                old,
                "it was revoked or has ended",
                "nothing, or give the person a new key",
            );
            continue;
        }
        let mut held = Vec::new();
        for limit in ["ip_restrictions", "time_restrictions", "usage_limits"] {
            if !empty(&dump::json(row.get(limit))?) {
                held.push(limit);
            }
        }
        if !held.is_empty() {
            old.rules_left += 1;
            left(
                old,
                &format!(
                    "it is limited by {}, which rules here cannot say, so it gets no server",
                    held.join(", ")
                ),
                "add it under auth.api_keys yourself with the servers it may use",
            );
            continue;
        }
        let team = text(row, "team_id");
        let scopes = dump::list(row.get("resource_scopes"))?;
        let may = scopes.is_empty()
            || scopes
                .iter()
                .any(|s| s == "*" || s == "tools.execute" || s == "tools.*");
        let reach = reach(source, tables, email, team)?;
        if !may || reach == Reach::Nothing {
            left(
                old,
                "neither its own permissions nor the roles of its owner include tools.execute (that its owner is an administrator today does not say what the token may do)",
                "nothing, or give the person a key",
            );
            continue;
        }
        let digest = text(row, "token_hash")
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut person = Person::new(
            name.clone(),
            digest.map_or_else(
                || Proof::NeedsNewKey("the dump does not hold the digest of its token".to_owned()),
                |d| Proof::KeyDigest(d.to_ascii_lowercase()),
            ),
        );
        person.at.clone_from(&at);
        person.expires_at = text(row, "expires_at").and_then(rfc3339);
        let caller = Caller { email, team };
        let bound = text(row, "server_id");
        let only: Option<BTreeSet<&str>> = (bound.is_some() || reach == Reach::VirtualServers)
            .then(|| {
                let open: BTreeSet<&str> = rows(tables, "servers")
                    .filter(|s| on(s) && caller.sees(s))
                    .filter_map(|s| text(s, "id"))
                    .filter(|id| bound.is_none_or(|b| b == *id))
                    .collect();
                rows(tables, "server_tool_association")
                    .filter(|a| text(a, "server_id").is_some_and(|s| open.contains(s)))
                    .filter_map(|a| text(a, "tool_id"))
                    .collect()
            });
        for (id, gateway) in &gateways {
            let mine: Vec<&Tool<'_>> = tools.iter().filter(|t| t.server == *id).collect();
            let seen = |t: &&&Tool<'_>| on(t.row) && caller.sees(t.row);
            let rule = if let Some(only) = &only {
                Expr::names(
                    mine.iter()
                        .filter(seen)
                        .filter(|t| only.contains(t.id))
                        .map(|t| t.name),
                )
            } else {
                // A tool found tomorrow takes the visibility of its server.
                let later = if caller.sees(gateway) {
                    Expr::names(mine.iter().filter(|t| !seen(t)).map(|t| t.name)).negate()
                } else {
                    Expr::Never
                };
                Expr::any([later, Expr::names(mine.iter().filter(seen).map(|t| t.name))])
            };
            if !rule.is_never() {
                person.grant(id, rule);
            }
        }
        old.people.push(person);
    }
    if rows(tables, "email_users").next().is_some() {
        old.note(
            Fate::NeedsYou,
            "people who sign in with a password or single sign-on",
            "their accounts stand in ContextForge",
            "give them API keys, or set up key_server with your identity provider",
        );
    }
    Ok(())
}

/// Where a token may run tools at all.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Nothing,
    /// Only at the address of a virtual server.
    VirtualServers,
    Everything,
}

/// What the roles of `email` let a token of `team` do.
///
/// `email_users.is_admin` does not count. A token without a team passes as an
/// administrator only if its owner was one when it was made: the flag is
/// inside the token (`token_catalog_service.py`, `normalize_token_teams` in
/// `auth_context.py`), and the database says only what the owner is today.
fn reach(
    source: &Source<'_>,
    tables: &Tables,
    email: &str,
    team: Option<&str>,
) -> Result<Reach, String> {
    // A role in the team everybody has for themselves never counts.
    let personal = |id: &str| {
        rows(tables, "email_teams").any(|t| {
            text(t, "id") == Some(id) && t.get("is_personal").and_then(truth) != Some(false)
        })
    };
    let mut most = Reach::Nothing;
    for link in rows(tables, "user_roles") {
        let here = match (text(link, "scope"), text(link, "scope_id")) {
            (Some("global" | "personal"), _) => Reach::Everything,
            (Some("team"), None) if team.is_some() => Reach::Everything,
            (Some("team"), Some(id)) if Some(id) == team && !personal(id) => Reach::VirtualServers,
            _ => Reach::Nothing,
        };
        if text(link, "user_email") != Some(email)
            || here == Reach::Nothing
            || !on(link)
            || text(link, "expires_at").is_some_and(|e| source.ended(e))
        {
            continue;
        }
        for role in
            rows(tables, "roles").filter(|r| text(r, "id") == text(link, "role_id") && on(r))
        {
            if dump::list(role.get("permissions"))?
                .iter()
                .any(|p| p == "*" || p == "tools.execute")
            {
                if here == Reach::Everything {
                    return Ok(here);
                }
                most = here;
            }
        }
    }
    Ok(most)
}
