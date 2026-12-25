// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `LiteLLM` proxy, its MCP part.
//!
//! Follows `github.com/BerriAI/litellm` at `1b0d5912` (MIT outside
//! `enterprise/`): `litellm/proxy/mcp_server/mcp_server_manager.py`
//! (`load_servers_from_config`, `get_allowed_mcp_servers`, the tool checks),
//! `litellm/types/mcp_server/mcp_server_manager.py`,
//! `litellm/proxy/schema.prisma`.
//!
//! - `mcp_servers:` in `config.yaml`, and the table `LiteLLM_MCPServerTable`.
//! - A server's `disallowed_tools` win over its `allowed_tools`; an empty
//!   `allowed_tools` restricts nothing. Both hold for every caller.
//! - Keys, teams and their object permissions stand in the database; see
//!   `litellm_keys`.
//! - The model list, routers and model budgets are model routing, which
//!   mcp-gateway does not do.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::dump::{self, Tables};
use super::{Source, litellm_keys};
use crate::expr::Expr;
use crate::model::{Fate, OAuth, OldGateway, Person, Product, Server, Transport};
use crate::obj::{Obj, texts};
use crate::values::{Piece, Refs, Secret, Template, read as value};

const TABLES: &[&str] = &[
    "LiteLLM_MCPServerTable",
    "LiteLLM_VerificationToken",
    "LiteLLM_TeamTable",
    "LiteLLM_ObjectPermissionTable",
    "LiteLLM_AccessGroupTable",
    "LiteLLM_BudgetTable",
];

/// Settings of a server that change neither who may call it nor how it is
/// reached.
const QUIET: &[&str] = &[
    "mcp_info",
    "description",
    "instructions",
    "tool_name_to_display_name",
    "tool_name_to_description",
    "pinned_tools",
    "health_check_error",
    "last_health_check",
    "status",
    "created_at",
    "created_by",
    "updated_at",
    "updated_by",
    "source_url",
    "submitted_at",
    "submitted_by",
    "reviewed_at",
    "review_notes",
    "approval_status",
    "byok_description",
    "byok_api_key_help_url",
    "guardrails",
    "events",
    "allow_sampling",
    "allow_elicitation",
    "max_concurrent_requests",
    "resource_metadata_cache_ttl_seconds",
    "authorization_url",
    "token_url",
    "registration_url",
    "issuer",
    "available_on_public_internet",
    "per_server_oauth_discovery",
    "forward_client_meta",
    "use_litellm_resource_url",
    "dcr_bridge",
    "client_name",
    "teams",
];

/// Ways a server gets the caller's own sign-in, which are set up anew here.
const OWN_SIGN_IN: &[&str] = &[
    "oauth2",
    "oauth2_token_exchange",
    "oauth2_id_jag",
    "true_passthrough",
    "oauth_delegate",
    "aws_sigv4",
];

/// What the key rules need to know of the servers.
#[derive(Default)]
pub(super) struct Known {
    /// Server ids by every name a permission may use.
    pub names: BTreeMap<String, BTreeSet<String>>,
    /// Server ids by access group.
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Servers open to every key.
    pub every_key: BTreeSet<String>,
    /// Every server.
    pub all: BTreeSet<String>,
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
pub fn read(source: &Source<'_>) -> Result<OldGateway, String> {
    let mut old = OldGateway::new(Product::LiteLlm);
    let mut known = Known::default();
    let docs = source.docs()?;
    let tables = dump::tables(source, &docs, TABLES)?;
    let mut general = Value::Null;
    let mut master = None;
    let mut database = !tables.is_empty();
    for doc in &docs {
        let Some(root) = Obj::new(&doc.tree) else {
            if doc.tree.is_null() {
                continue;
            }
            return Err(format!(
                "{}: the top level should be a mapping of settings",
                doc.name
            ));
        };
        let settings = root.get("litellm_settings").cloned().unwrap_or(Value::Null);
        if let Some(g) = root.get("general_settings") {
            general = g.clone();
            database |= g.get("database_url").is_some();
            master = g
                .get("master_key")
                .and_then(Value::as_str)
                .map(|m| (m.to_owned(), doc.name.to_owned()));
        }
        for part in [
            "model_list",
            "router_settings",
            "litellm_settings",
            "guardrails",
            "search_tools",
            "vector_store_registry",
        ] {
            if root.get(part).is_some_and(|v| !crate::obj::empty(v)) {
                old.note(
                    Fate::ByDesign,
                    format!("{part} ({})", doc.name),
                    "model routing and its settings; mcp-gateway routes tools, and the client calls its model itself",
                    "keep LiteLLM for the models, and point only the MCP clients here",
                );
            }
        }
        if let Some(servers) = root.get("mcp_servers") {
            let servers = servers.as_object().ok_or_else(|| {
                format!(
                    "{}: mcp_servers should be a mapping of server names",
                    doc.name
                )
            })?;
            for (name, entry) in servers {
                let alias = settings
                    .get("mcp_aliases")
                    .and_then(Value::as_object)
                    .and_then(|m| m.iter().find(|(_, v)| v.as_str() == Some(name)))
                    .map(|(k, _)| k.clone());
                server(
                    &mut old,
                    &mut known,
                    name,
                    alias,
                    entry,
                    &format!("{}, mcp_servers.{name}", doc.name),
                )?;
            }
        }
        if root.get("mcp_tools").is_some() {
            old.note(
                Fate::NotCarried,
                format!("mcp_tools ({})", doc.name),
                "tools written as Python functions inside LiteLLM",
                "serve them from an MCP server of their own and add that",
            );
        }
    }
    for (i, row) in tables
        .get("LiteLLM_MCPServerTable")
        .into_iter()
        .flatten()
        .enumerate()
    {
        let name = ["alias", "server_name", "server_id"]
            .iter()
            .find_map(|k| {
                row.get(*k)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map_or_else(|| format!("server-{i}"), str::to_owned);
        let row = undump(row)?;
        server(
            &mut old,
            &mut known,
            &name,
            None,
            &row,
            &format!("LiteLLM_MCPServerTable, {name}"),
        )?;
    }
    people(
        source, &mut old, &known, &tables, &general, master, database,
    )?;
    Ok(old)
}

/// A database row with its list and JSON columns as trees.
fn undump(row: &Value) -> Result<Value, String> {
    let mut row = row.clone();
    for key in [
        "mcp_access_groups",
        "allowed_tools",
        "disallowed_tools",
        "extra_headers",
        "args",
        "scopes",
    ] {
        if let Some(v) = row.get(key).filter(|v| v.is_string()).cloned() {
            row[key] = Value::from(dump::list(Some(&v))?);
        }
    }
    for key in [
        "mcp_info",
        "static_headers",
        "env",
        "credentials",
        "env_vars",
        "allowed_params",
        "pinned_tools",
        "tool_name_to_description",
        "tool_name_to_display_name",
        "oauth_identity_binding",
        "token_validation",
    ] {
        if let Some(v) = row.get(key).filter(|v| v.is_string()).cloned() {
            row[key] = dump::json(Some(&v))?;
        }
    }
    Ok(row)
}

#[allow(
    clippy::too_many_lines,
    reason = "one entry of the old file, field by field"
)]
fn server(
    old: &mut OldGateway,
    known: &mut Known,
    name: &str,
    alias: Option<String>,
    entry: &Value,
    at: &str,
) -> Result<(), String> {
    let o = Obj::need(entry, at)?;
    let id = o
        .str("server_id")
        .map_or_else(|| name.to_owned(), str::to_owned);
    o.skip(QUIET);
    let mut names = vec![name.to_owned(), id.clone()];
    names.extend(
        ["alias", "server_name"]
            .iter()
            .filter_map(|k| o.str(k))
            .map(str::to_owned),
    );
    names.extend(alias);
    let leave = |old: &mut OldGateway, why: &str, todo: &str| {
        old.servers_left += 1;
        old.note(
            Fate::NotCarried,
            format!("server {name:?} ({at})"),
            why,
            todo,
        );
    };
    if o.str("spec_path").is_some_and(|s| !s.is_empty()) {
        leave(
            old,
            "LiteLLM makes its tools from an OpenAPI file; there is no MCP server behind it",
            "bring the same file in with `mcp-gateway cap import`, which makes the tools here",
        );
        return Ok(());
    }
    let transport = o.str("transport").unwrap_or("sse");
    let command = o.str("command").filter(|c| !c.is_empty());
    let url = o.str("url").filter(|u| !u.is_empty());
    let mut s = if let Some(command) = command.filter(|_| transport == "stdio" || url.is_none()) {
        let mut argv = vec![value("command", command, Refs::OsEnviron)];
        argv.extend(args(o.list("args")?.unwrap_or_default(), Refs::OsEnviron));
        Server::new(&id, name, Transport::Stdio { argv, cwd: None })
    } else if let Some(url) = url {
        Server::new(
            &id,
            name,
            Transport::Http {
                url: value("url", url, Refs::OsEnviron),
                streamable: Some(transport == "http"),
            },
        )
    } else {
        leave(
            old,
            "its entry has neither a command nor an address",
            "add it with `mcp-gateway add`",
        );
        return Ok(());
    };
    at.clone_into(&mut s.at);
    o.str("description")
        .unwrap_or_default()
        .clone_into(&mut s.description);
    s.timeout_secs = o
        .num("timeout")
        .map(|t| u64::from(super::floor_u32(t.ceil())));
    for (key, v) in o
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        s.env.insert(
            key.clone(),
            value(key, v.as_str().unwrap_or_default(), Refs::OsEnviron),
        );
    }
    headers(&o, &mut s);
    rules(&o, &mut s, old, name, at)?;
    prices(entry, &id, old);
    for group in o
        .list("mcp_access_groups")?
        .or(o.list("access_groups")?)
        .unwrap_or_default()
    {
        known.groups.entry(group).or_default().insert(id.clone());
    }
    if o.bool("allow_all_keys") == Some(true) {
        known.every_key.insert(id.clone());
    }
    let unread = o.unread();
    if !unread.is_empty() {
        s.keep_off.push(format!(
            "its entry has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    if old.server(&id).is_some() {
        return Err(format!("{at}: two servers have the id {id:?}"));
    }
    for name in names {
        known.names.entry(name).or_default().insert(id.clone());
    }
    known.all.insert(id);
    old.servers.push(s);
    Ok(())
}

/// Arguments, the one after a flag like `--token` taken for a secret.
pub(super) fn args(words: Vec<String>, refs: Refs) -> Vec<Template> {
    let mut out = Vec::with_capacity(words.len());
    let mut before = String::new();
    for word in words {
        let flag = word.starts_with('-');
        let t = if let Some((name, v)) = word.split_once('=').filter(|(n, _)| {
            !n.is_empty()
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        }) {
            value(name, v, refs).after(&format!("{name}="))
        } else if flag {
            Template::text(word.clone())
        } else {
            // `--header "Authorization: Bearer x"`: the name before the colon
            // says what the value is.
            match word.split_once(": ").filter(|(n, _)| !n.contains(' ')) {
                Some((name, v)) => value(name, v, refs).after(&format!("{name}: ")),
                None => value(
                    if before.is_empty() {
                        "argument"
                    } else {
                        &before
                    },
                    &word,
                    refs,
                ),
            }
        };
        before = if flag { word } else { String::new() };
        out.push(t);
    }
    out
}

fn headers(o: &Obj<'_>, s: &mut Server) {
    for (key, v) in o
        .get("static_headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        s.headers.insert(
            key.clone(),
            value(key, v.as_str().unwrap_or_default(), Refs::OsEnviron),
        );
    }
    let kind = o.str("auth_type").unwrap_or("none").to_owned();
    let held = o.get("credentials").and_then(|c| c.get("auth_value"));
    let token = o
        .first(&["auth_value", "authentication_token"])
        .or(held)
        .and_then(Value::as_str);
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        let token = value("token", token, Refs::OsEnviron);
        let (header, scheme) = match kind.as_str() {
            "api_key" => ("X-API-Key", ""),
            "bearer_token" => ("Authorization", "Bearer "),
            "token" => ("Authorization", "Token "),
            "basic" => ("Authorization", "Basic "),
            _ => ("Authorization", ""),
        };
        let token = match token.0.first() {
            _ if scheme.is_empty() => token,
            Some(Piece::Text(t)) if t.eq_ignore_ascii_case(scheme) => token,
            _ => token.after(scheme),
        };
        if kind == "basic" {
            s.keep_off.push("LiteLLM encodes its user and password itself; put the finished Basic value (base64) in the variable".to_owned());
        }
        s.headers.insert(header.to_owned(), token);
    }
    if held.is_some_and(serde_json::Value::is_string) {
        s.keep_off.push(
            "LiteLLM keeps its credential encrypted in the database, so the value must be set anew"
                .to_owned(),
        );
    }
    if kind == "oauth2" {
        let text = |k: &str| o.str(k).map(|v| value(k, v, Refs::OsEnviron));
        s.oauth = Some(OAuth {
            scopes: o.get("scopes").and_then(texts).unwrap_or_default(),
            client_id: o.str("client_id").map(|v| value("id", v, Refs::OsEnviron)),
            client_secret: text("client_secret"),
        });
    } else if OWN_SIGN_IN.contains(&kind.as_str()) {
        s.keep_off.push(format!("its sign-in {kind:?} has no direct counterpart; see docs on identity propagation and set it up here"));
    }
    if o.get("extra_headers")
        .is_some_and(|v| !crate::obj::empty(v))
    {
        s.keep_off.push("it is sent headers of each caller (extra_headers), which this gateway does not pass on by itself".to_owned());
    }
    if o.get("env_vars").is_some_and(|v| !crate::obj::empty(v)) {
        s.keep_off.push(
            "its headers use values of LiteLLM's own env_vars table; set them as variables"
                .to_owned(),
        );
    }
}

fn rules(
    o: &Obj<'_>,
    s: &mut Server,
    old: &mut OldGateway,
    name: &str,
    at: &str,
) -> Result<(), String> {
    let allowed = o.list("allowed_tools")?.unwrap_or_default();
    let denied = o.list("disallowed_tools")?.unwrap_or_default();
    let enforced = o
        .get("mcp_info")
        .and_then(|i| i.get("tool_allowlist_enforced"))
        .and_then(crate::obj::truth)
        == Some(true);
    // A tool may be written with the server's name in front.
    let own = |t: &String| -> Vec<String> {
        let mut out = vec![t.clone()];
        out.extend(t.strip_prefix(&format!("{name}-")).map(str::to_owned));
        out
    };
    let mut parts = vec![Expr::names(denied.iter().flat_map(own)).negate()];
    if !allowed.is_empty() || enforced {
        parts.push(Expr::names(allowed.iter().flat_map(own)));
    }
    if let Some(Value::Object(params)) = o.get("allowed_params")
        && !params.is_empty()
    {
        let tools: Vec<String> = params.keys().flat_map(own).collect();
        parts.push(Expr::names(tools.iter()).negate());
        old.note(
            Fate::Stricter,
            format!("server {name:?} ({at}), allowed_params"),
            format!("the old gateway limited the arguments of {}; rules here cannot, so these tools stay off", params.keys().cloned().collect::<Vec<_>>().join(", ")),
            "allow the tool yourself if any argument is acceptable",
        );
    }
    s.rule = Expr::all(parts);
    if o.num("rpm").is_some() {
        s.keep_off.push("the old gateway limited calls a minute to this server over all callers; here the limit is per key".to_owned());
    }
    if o.bool("is_byok") == Some(true)
        || o.bool("delegate_auth_to_upstream") == Some(true)
        || o.bool("oauth_passthrough") == Some(true)
    {
        s.keep_off.push(
            "each caller brought their own credential for it; set that up under accounts: here"
                .to_owned(),
        );
    }
    Ok(())
}

fn prices(entry: &Value, id: &str, old: &mut OldGateway) {
    let info = entry.pointer("/mcp_info/mcp_server_cost_info");
    let Some(info) = info else { return };
    for (tool, cost) in info
        .get("tool_name_to_cost_per_query")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(cost) = crate::obj::number(cost) {
            old.prices.insert((id.to_owned(), tool.clone()), cost);
        }
    }
    if info
        .get("default_cost_per_query")
        .and_then(crate::obj::number)
        .is_some()
    {
        old.note(
            Fate::NotCarried,
            format!("default_cost_per_query of server {id:?}"),
            "prices here are per tool, with one default for the whole gateway",
            "set cost_governance.default_cost, or a price for each tool",
        );
    }
}

fn people(
    source: &Source<'_>,
    old: &mut OldGateway,
    known: &Known,
    tables: &Tables,
    general: &Value,
    master: Option<(String, String)>,
    database: bool,
) -> Result<(), String> {
    let has_master = master.is_some();
    if let Some((raw, at)) = master {
        let proof = match value("master_key", &raw, Refs::OsEnviron).0.as_slice() {
            [Piece::Var(var)] => source.proof_of_var(var),
            _ => Source::proof_of(&Secret::new(raw)),
        };
        let mut person = Person::new("litellm-master-key", proof);
        person.at = format!("{at}, general_settings.master_key");
        for id in &known.all {
            person.grant(id, Expr::Always);
        }
        old.people.push(person);
        old.note(
            Fate::Stricter,
            "the master key",
            "it administers LiteLLM; here it only calls tools",
            "make an administrator key with `mcp-gateway hash-key` and `admin: true`",
        );
    }
    let had_keys = litellm_keys::read(source, old, known, tables, general)?;
    if !had_keys {
        if database {
            old.note(
                Fate::NeedsYou,
                "keys and teams",
                "they stand in LiteLLM's database, which is not among the files",
                "add a dump: pg_dump --format=plain of the LiteLLM database, saved as a .sql file",
            );
        }
        if !has_master {
            // With no master key LiteLLM asks nobody for a key.
            old.open
                .extend(known.all.iter().map(|id| (id.clone(), Expr::Always)));
        }
    }
    Ok(())
}
