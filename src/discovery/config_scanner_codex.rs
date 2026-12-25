// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Codex's `config.toml`: one `[mcp_servers.<name>]` table per server, read
//! into the shared `mcpServers` entry shape and converted by
//! [`super::super::client_entry`], the one conversion every client uses.
//!
//! A server is marked for import only when everything that decides what it
//! runs, who it signs in as and what it may do carries exactly; otherwise
//! `import_skip` names the fields. Values are never named, only keys.
//!
//! The Continue reader (`config_scanner_continue.rs`) shares this file's
//! `Reading`, `same_env_name` and `read_as_reference`.

use std::path::Path;

use serde_json::{Map, Value};
use tracing::warn;

use super::super::{DiscoveredServer, DiscoverySource};
use crate::cli_support::shown;
use crate::{Error, Result};

/// Names Codex keeps out of every server it starts, compared without case
/// (`codex-rs/protocol/src/shell_environment.rs`, `NON_INHERITABLE_ENV_VARS`).
const NOT_INHERITED: &[&str] = &[
    "CODEX_EXEC_SERVER_NOISE_AUTH_TOKEN",
    "NODE_REPL_AUTH_TOKEN",
    "CODEX_GUARDIAN_DECISIONS_API_KEY",
    "OPENAI_FEDERATION_RULE_ID",
    "OPENAI_IDENTITY_TOKEN_FILE",
    "OPENAI_IDENTITY_TOKEN_SOURCE",
    "OPENAI_SPIFFE_AUDIENCE",
    "OPENAI_SPIFFE_ID",
    "OPENAI_WORKLOAD_IDENTITY_CONTEXT",
];

/// Keys that change when or how patiently Codex starts a server, not what it
/// runs or may do: imported without them, and named.
const NAMED_ONLY: &[&str] = &[
    "startup_timeout_sec",
    "tool_timeout_sec",
    "required",
    "startup_readiness",
];

/// Read `path` and convert each server table. The parser's message is never
/// kept: it quotes the offending line, which can hold a secret.
pub(super) async fn parse_codex_config(path: &Path) -> Result<Vec<DiscoveredServer>> {
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|_| Error::Config("Failed to read Codex config".to_string()))?;
    let config: Value = toml::from_str(&text)
        .map_err(|_| Error::Config("Codex config did not parse".to_string()))?;
    let servers = match config.get("mcp_servers") {
        None => return Ok(Vec::new()),
        Some(Value::Object(servers)) => servers,
        // Not the shape Codex reads: the file is named as one that did not parse.
        Some(_) => return Err(Error::Config("Codex config did not parse".to_string())),
    };
    Ok(servers
        .iter()
        .filter_map(|(name, table)| {
            let found = server(name, table, path);
            if found.is_none() {
                warn!("Codex: {} is not a server; skipped", shown(name));
            }
            found
        })
        .collect())
}

/// A name the gateway's `${NAME}` can hold: an uppercase letter or `_`, then
/// uppercase letters, digits or `_`.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Whether the variable is set and not blank where the import runs: Codex
/// reads its own environment the same way. ponytail: the setup shell only,
/// not the gateway config's env files; read those too if a user reports a
/// skip for a variable only an env file sets.
fn set_here(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.to_string_lossy().trim().is_empty())
}

/// Insert `key` into `map`, replacing any key `same` calls equal to it.
fn put(map: &mut Map<String, Value>, key: &str, value: String, same: fn(&str, &str) -> bool) {
    map.retain(|k, _| !same(k, key));
    map.insert(key.to_string(), Value::String(value));
}

/// Header names: one header in any case, everywhere.
fn same_header(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Environment names: one variable for the same text on Unix, for the same
/// letters in any case on Windows, as each system keeps them.
pub(super) fn same_env_name(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// A literal the gateway would not pass on as written: a whole-value
/// reference, or a `${` it would expand. Codex sends both as written.
pub(super) fn read_as_reference(value: &str) -> bool {
    crate::config::secret_ref::is_reference(value) || value.contains("${")
}

/// What the table says, gathered before the shared conversion. Names only:
/// a variable's name is a value too (a pasted key can look like one), so
/// lines name the field that names it, never the name itself.
#[derive(Default)]
pub(super) struct Reading {
    /// Reasons that skip the server outright, in the words of its line.
    reasons: Vec<String>,
    /// Fields that cannot carry; any one skips the server.
    needs: Vec<String>,
    /// Fields behind `reasons` and `needs`: each becomes uncarried, so no
    /// other import route (`cap discover`, the web UI's adopt) takes the
    /// server either.
    refused: Vec<String>,
    pub(super) notes: Vec<String>,
}

impl Reading {
    /// Skip the server for `why`, a reason about `field`.
    pub(super) fn skip(&mut self, field: &str, why: String) {
        if !self.reasons.contains(&why) {
            self.reasons.push(why);
        }
        self.refused.push(field.to_string());
    }

    /// A field that cannot carry.
    pub(super) fn need(&mut self, field: String) {
        self.refused.push(field.clone());
        self.needs.push(field);
    }

    /// The tail every reader ends an entry with, once the shared conversion
    /// has made `server`: what it could not carry joins the needs (the
    /// on/off switch apart, which the wizard reports itself); every reason
    /// goes into one skip line; each refused field becomes uncarried, so
    /// adopt (`cap discover`, the web UI) refuses the server as well.
    pub(super) fn finish(mut self, server: &mut DiscoveredServer) {
        let not_carried: Vec<String> = server
            .uncarried
            .iter()
            .filter(|field| !matches!(field.as_str(), "enabled" | "disabled"))
            .filter(|field| !self.needs.contains(field))
            .cloned()
            .collect();
        for field in not_carried {
            self.need(field);
        }
        if !self.needs.is_empty() {
            self.reasons
                .push(format!("needs {}", self.needs.join(", ")));
        }
        for field in self.refused {
            if !server.uncarried.contains(&field) {
                server.uncarried.push(field);
            }
        }
        server.import_skip = (!self.reasons.is_empty()).then(|| self.reasons.join("; "));
        server.import_notes = self.notes;
    }

    /// A variable named by `field`; `false` (and a skip) when its name
    /// cannot be written as `${NAME}`.
    fn usable_name(&mut self, field: &str, name: &str) -> bool {
        if valid_name(name) {
            return true;
        }
        self.skip(
            field,
            format!("the variable named in {field} is not a valid name"),
        );
        false
    }
}

/// The literals of `table[key]` into `out`, refusing what would not carry.
fn literals(reading: &mut Reading, key: &str, value: &Value, out: &mut Map<String, Value>) {
    let Some(object) = value.as_object() else {
        reading.need(key.to_string());
        return;
    };
    let same = if key == "env" {
        same_env_name
    } else {
        same_header
    };
    for (k, v) in object {
        // Codex compares these without case on every system.
        if key == "env" && NOT_INHERITED.iter().any(|n| n.eq_ignore_ascii_case(k)) {
            continue;
        }
        match v.as_str() {
            Some(text) if !read_as_reference(text) => put(out, k, text.to_string(), same),
            _ => reading.need(format!("{key}.{k}")),
        }
    }
}

/// `env_vars`: each local name forwarded as `${NAME:-}`, so a variable missing
/// later where the gateway runs empties the value instead of stopping the
/// gateway. One unset here is left out, as Codex leaves it out.
fn forwarded(reading: &mut Reading, value: &Value, env: &mut Map<String, Value>) {
    let Some(list) = value.as_array() else {
        reading.need("env_vars".to_string());
        return;
    };
    for (i, item) in list.iter().enumerate() {
        let (name, local) = match item {
            Value::String(name) => (name.as_str(), true),
            Value::Object(o) => (
                o.get("name").and_then(Value::as_str).unwrap_or_default(),
                o.get("source").is_none_or(|s| *s == "local"),
            ),
            _ => ("", false),
        };
        if !local {
            reading.need(format!("env_vars[{i}]"));
        } else if NOT_INHERITED.iter().any(|n| n.eq_ignore_ascii_case(name))
            || env.keys().any(|k| same_env_name(k, name))
        {
            // Codex withholds it, or `env` sets it and wins.
        } else if reading.usable_name(&format!("env_vars[{i}]"), name) {
            if set_here(name) {
                env.insert(name.to_string(), Value::String(format!("${{{name}:-}}")));
            } else {
                reading.notes.push(format!(
                    "env_vars[{i}] left out: its variable is not set here"
                ));
            }
        }
    }
}

/// `env_http_headers` (over the static headers, as Codex applies them) and
/// `bearer_token_env_var` (over both).
fn sourced_headers(
    reading: &mut Reading,
    table: &Map<String, Value>,
    headers: &mut Map<String, Value>,
) {
    if let Some(value) = table.get("env_http_headers") {
        let Some(object) = value.as_object() else {
            reading.need("env_http_headers".to_string());
            return;
        };
        for (header, var) in object {
            let field = format!("env_http_headers.{header}");
            let Some(var) = var.as_str() else {
                reading.need(field);
                continue;
            };
            if !reading.usable_name(&field, var) {
                continue;
            }
            if set_here(var) {
                put(headers, header, format!("${{{var}:-}}"), same_header);
            } else {
                reading
                    .notes
                    .push(format!("{field} left out: its variable is not set here"));
            }
        }
    }
    let field = "bearer_token_env_var";
    if let Some(value) = table.get(field) {
        match value.as_str() {
            Some(var) if !reading.usable_name(field, var) => {}
            Some(var) if set_here(var) => {
                put(
                    headers,
                    "Authorization",
                    format!("Bearer ${{{var}}}"),
                    same_header,
                );
            }
            Some(_) => reading.skip(field, format!("the variable named in {field} is not set")),
            None => reading.need(field.to_string()),
        }
    }
}

/// `enabled_tools` minus `disabled_tools`, as the gateway's `allowed_tools`.
/// An empty `disabled_tools` denies nothing, so it counts as absent.
fn tool_list(reading: &mut Reading, table: &Map<String, Value>) -> Option<Vec<String>> {
    let needed = reading.needs.len();
    let mut names = |key: &str| -> Option<Vec<String>> {
        let value = table.get(key)?;
        let list = value.as_array().and_then(|list| {
            list.iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
        });
        if list.is_none() {
            reading.need(key.to_string());
        }
        list
    };
    let enabled = names("enabled_tools");
    let disabled = names("disabled_tools");
    if reading.needs.len() > needed {
        // A list of the wrong shape: named, nothing carried.
        return None;
    }
    let disabled = disabled.filter(|list| !list.is_empty());
    let Some(enabled) = enabled else {
        if disabled.is_some() {
            reading.need("disabled_tools".to_string());
        }
        return None;
    };
    if enabled.iter().any(|t| t.contains('*')) {
        reading.skip("enabled_tools", "tool name with '*'".to_string());
        return None;
    }
    let disabled = disabled.unwrap_or_default();
    let allowed: Vec<String> = enabled
        .into_iter()
        .filter(|t| !disabled.contains(t))
        .collect();
    if allowed.is_empty() {
        reading.skip("enabled_tools", "allows no tools".to_string());
        return None;
    }
    Some(allowed)
}

/// One server table as a find, with what the wizard must say or refuse.
/// `None` for a table that is neither a command nor a URL server.
fn server(name: &str, table: &Value, path: &Path) -> Option<DiscoveredServer> {
    let table = table.as_object()?;
    let mut reading = Reading::default();
    let mut entry = Map::new();
    let mut env = Map::new();
    let mut headers = Map::new();
    for (key, value) in table {
        match key.as_str() {
            "command" | "args" | "url" | "enabled" => {
                entry.insert(key.clone(), value.clone());
            }
            // A relative one names a folder under Codex's working directory.
            "cwd" => match value.as_str() {
                Some(cwd) if Path::new(cwd).is_absolute() => {
                    entry.insert(key.clone(), value.clone());
                }
                _ => reading.need("cwd".to_string()),
            },
            "env" => literals(&mut reading, key, value, &mut env),
            "http_headers" => literals(&mut reading, key, value, &mut headers),
            "env_vars"
            | "env_http_headers"
            | "bearer_token_env_var"
            | "enabled_tools"
            | "disabled_tools" => {}
            "environment_id" if *value == "local" => {}
            other if NAMED_ONLY.contains(&other) => {
                reading.notes.push(format!("imported without {other}"));
            }
            other => reading.need(other.to_string()),
        }
    }
    if let Some(value) = table.get("env_vars") {
        forwarded(&mut reading, value, &mut env);
    }
    sourced_headers(&mut reading, table, &mut headers);
    let allowed_tools = tool_list(&mut reading, table);
    if table.contains_key("url") && !headers.keys().any(|k| same_header(k, "Authorization")) {
        reading
            .notes
            .push("if you signed in through Codex, sign in again in the gateway".to_string());
    }
    // The fields whose variables the written entry reads, from the entry
    // itself: a literal with `${` was refused above, so each one is ours.
    let mut reads: Vec<String> = Vec::new();
    if env
        .values()
        .any(|v| v.as_str().is_some_and(|v| v.contains("${")))
    {
        reads.push("env_vars".to_string());
    }
    for (header, value) in &headers {
        match value.as_str() {
            Some(v) if v.starts_with("Bearer ${") => reads.push("bearer_token_env_var".to_string()),
            Some(v) if v.contains("${") => reads.push(format!("env_http_headers.{header}")),
            _ => {}
        }
    }
    if !reads.is_empty() {
        reading.notes.push(format!(
            "needs the variables named in {} set where the gateway runs",
            reads.join(", ")
        ));
    }
    if !env.is_empty() {
        entry.insert("env".to_string(), Value::Object(env));
    }
    if !headers.is_empty() {
        entry.insert("headers".to_string(), Value::Object(headers));
    }

    let mut server = super::super::client_entry::parse(
        name,
        &Value::Object(entry),
        &DiscoverySource::Codex,
        path,
    )?;
    server.allowed_tools = allowed_tools;
    reading.finish(&mut server);
    Some(server)
}
