// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reusable backend management operations for both CLI and HTTP handlers.
//!
//! This module extracts the core add/remove/update/list logic from the CLI
//! commands into pure functions that operate on `&mut Config` and return
//! `Result<T, String>` instead of `ExitCode`.  The CLI commands delegate here;
//! future HTTP handlers can call the same functions directly.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::secret_values::{Syntax, credential_name};
use crate::{
    config::{BackendConfig, Config, TransportConfig},
    registry::server_registry,
};

#[path = "backend_ops_transport.rs"]
mod transport_merge;
use transport_merge::merged_transport;

// ── Public data types ─────────────────────────────────────────────────────────

/// Structured summary of a single backend, safe to serialise as JSON.
///
/// "Safe" is the point of this type, not a description of it. Every field is a
/// name, a count or a scrubbed URL — with ONE deliberate exception: `description`
/// is operator-authored display text and is reproduced verbatim, because a list
/// of backends without it is unusable. An operator who puts a credential in a
/// description defeats this type, and no code here can tell that text apart from
/// the label it is meant to be. Everything else is redacted. Before
/// 2026-08-22 this carried `command: Option<String>`, `url: Option<String>` and
/// `env: HashMap<String, String>` verbatim from the config, so `get` and
/// `list --json` printed API keys in the clear — reproduced on `0373dca0` with
/// five canary secrets, all five visible (MIK-7221).
///
/// Adding a field that holds a configured value re-opens that. If a caller needs
/// one, it should read the config directly and take responsibility, rather than
/// widening a type whose contract is that it can be pasted into a bug report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendInfo {
    /// Backend key in the config map.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Transport kind: `"stdio"` or `"http"`.
    pub transport: String,
    /// Whether the backend is enabled.
    pub enabled: bool,
    /// Presence-only command summary (stdio only); arguments are never exposed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<BackendCommandInfo>,
    /// URL (http only), reduced to its ORIGIN. The path goes too — a webhook URL
    /// carries its whole secret there. See `redact_url_for_diagnostics`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Sorted environment-variable names; values are never exposed.
    pub env: Vec<String>,
    /// Sorted configured-header names; values are never exposed.
    pub headers: Vec<String>,
    /// Seconds of idleness after which the gateway stops this backend, or
    /// `None` when it is never stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_when_idle_for_secs: Option<u64>,
    /// Whether this backend can be stopped when idle at all. False for a backend
    /// reached over a URL the gateway did not start: it can close the connection
    /// but cannot stop the server. The panel should hide or disable the control
    /// rather than let an operator set something that will be refused.
    pub can_stop_when_idle: bool,
}

/// Secret-safe summary of a configured stdio command.
///
/// A command line is a common hiding place for a credential
/// (`some-server --api-key sk-…`), so the executable is reported and the
/// arguments are counted, never shown.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendCommandInfo {
    /// Parsed executable token.
    pub executable: String,
    /// Number of configured arguments, whose values are redacted.
    pub argument_count: usize,
}

/// Partial update applied by [`update_backend`].
///
/// `None` fields are left unchanged.
#[derive(Debug, Clone, Default)]
pub struct BackendUpdate {
    /// New description (replaces existing when `Some`).
    pub description: Option<String>,
    /// Replace the entire env map (merged when `Some`).
    pub env: Option<HashMap<String, String>>,
    /// Enable or disable the backend.
    pub enabled: Option<bool>,
    /// A new command or address: of the stored transport's kind, only that
    /// value is taken and any folder, protocol version, HTTP mode or card path
    /// it carries is ignored; an HTTP address on an A2A server keeps it A2A.
    /// Another kind replaces the transport whole. An A2A address on another
    /// origin is refused while the stored card path is not the default one.
    pub transport: Option<TransportConfig>,
    /// Stop this backend when it has been idle this long, or clear the setting.
    ///
    /// Double `Option` on purpose: the outer layer distinguishes "the panel did
    /// not send this field" (leave it alone) from "the panel sent it" (apply),
    /// and the inner one carries `None` to mean "never stop". Collapsing them
    /// would make the setting impossible to turn off once enabled.
    pub stop_when_idle_for: Option<Option<Duration>>,
}

// ── Core operations ───────────────────────────────────────────────────────────

/// Add a resolved backend to the in-memory config.
///
/// Returns what the caller should tell the user (why it was added disabled),
/// one line each; empty when there is nothing to say.
///
/// # Errors
///
/// `Err(String)` when `name` already exists in `config.backends`, or when a
/// secret reference in its `env` or `headers` does not resolve (the message
/// then carries [`UNRESOLVED_SECRETS`]).
pub fn add_backend(
    config: &mut Config,
    name: &str,
    resolved: ResolvedBackend,
) -> Result<Vec<String>, String> {
    if config.backends.contains_key(name) {
        return Err(format!("Backend '{name}' already exists. Remove it first."));
    }
    refuse_literal_beside_template(&resolved.backend, name)?;
    let mut backend = resolved.backend;
    let mut notes = Vec::new();
    if let Some(entry) = resolved.entry {
        if let server_registry::Reach::Arbitrary { reason } = entry.reach
            && !entry.reach_allows_on()
        {
            notes.push(format!("Added disabled. {reason}"));
        }
        // The registry path takes no arguments, and the command does not
        // start without them (MIK-7816).
        if let server_registry::Setup::NeedsArgs { hint } = entry.setup {
            backend.enabled = false;
            notes.push(format!(
                "Added disabled. Append {hint} to its command, then set `enabled: true`."
            ));
        }
        match entry.auth {
            server_registry::Auth::OAuth | server_registry::Auth::OAuthScopes(_) => notes.push(
                "Logs in through your browser on first use. On a multi-user gateway the \
                 stored token is refused to other users unless oauth.shared_account is true."
                    .to_string(),
            ),
            server_registry::Auth::OAuthClient { note, .. } => notes.push(note.to_string()),
            _ => {}
        }
    }
    if let Some(entry) = resolved.entry {
        // The child environment is cleared, so an optional variable the gateway
        // itself holds (process env or env_files) reaches the server only when
        // named. Forward it when set and non-empty; leave it out otherwise, so
        // an unset one neither blocks enabling nor reaches the child empty.
        let overlay = config.env_overlay();
        for var in entry.optional_env {
            if overlay.resolve(var).is_some_and(|v| !v.is_empty()) {
                backend
                    .env
                    .entry((*var).to_string())
                    .or_insert_with(|| format!("${{{var}}}"));
            }
        }
    }
    // The loader refuses an enabled backend whose reference resolves to
    // nothing (C4); writing one would break the next start. One that is off
    // for another reason is told as well: enabling it needs these too.
    let unresolved = backend.unresolved_references(name, &config.env_overlay());
    if !unresolved.is_empty() {
        backend.enabled = false;
        notes.push(
            "Added disabled until these resolve; set them in the environment or an \
             env_files entry, then set `enabled: true`:"
                .to_string(),
        );
        notes.extend(unresolved);
    }
    // Enabled or not: a secret reference that does not resolve would break
    // the start after it is enabled (ADR-028).
    refuse_unresolved_secrets(&backend, name, &config.env_overlay())?;
    config.backends.insert(name.to_string(), backend);
    Ok(notes)
}

/// The phrase every unresolved-secret refusal carries, so a caller can tell
/// it from a duplicate or a missing backend.
pub(crate) const UNRESOLVED_SECRETS: &str = "has secret references that do not resolve";

/// The phrase every literal-beside-a-template refusal carries, so a caller
/// can tell it from a duplicate (a 422, never a 409).
pub(crate) const LITERAL_IN_VALUE: &str = "holds literal text a template would write as text";

/// The phrase every credential-in-a-command-or-URL refusal carries, so the
/// CLI can answer it as a usage error (exit 2).
pub(crate) const CREDENTIAL_IN_ARGV: &str = "would write a credential into gateway.yaml as text";

/// The phrase the refusal of an A2A address on another origin carries (a 422).
pub(crate) const CARD_TO_OTHER_ORIGIN: &str =
    "has its own agent card path, which this address would send to another origin";

/// Each credential the saved field would carry as text, as `(code, field)`,
/// never a value: `command` when given (it takes precedence), else `url`.
pub(crate) fn credential_refusals(
    command: Option<&str>,
    url: Option<&str>,
) -> Vec<(&'static str, String)> {
    if let Some(command) = command {
        return if command_carries_credential(command) {
            vec![("secret_in_command", "command".to_string())]
        } else {
            Vec::new()
        };
    }
    match url {
        Some(url) if url_carries_credential(url) => vec![("secret_in_url", "url".to_string())],
        _ => Vec::new(),
    }
}

/// Whether `value` would be written as text holding a secret: any value but
/// an empty one, a whole `${VAR}` template or a whole secret reference (a
/// literal default or literal text beside a template counts as text).
fn literal_value(value: &str) -> bool {
    !value.is_empty() && classify(value, &Syntax::Dollar) != Ok(ValueClass::Kept)
}

/// A URL holding userinfo, or a credential-named query parameter with a
/// literal value. One that does not parse holds no checkable credential and
/// is left to the transport's own validation.
fn url_carries_credential(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    // The userinfo as the parser reads it (the reading the gateway connects
    // with): the password, or the username when the password is absent or
    // empty. Only a whole `${NAME}` placeholder may stay.
    let secret = match url.password() {
        Some(password) if !password.is_empty() => password,
        _ => url.username(),
    };
    if !secret.is_empty() && !is_placeholder(&secret.replace("%7B", "{").replace("%7D", "}")) {
        return true;
    }
    url.query_pairs()
        .any(|(name, value)| credential_name(&name) && literal_value(&value))
}

/// Whether `value` is exactly one `${NAME}` placeholder. Fed the parser's
/// userinfo with only its brace escapes decoded: any other escape leaves the
/// value refused.
fn is_placeholder(value: &str) -> bool {
    value
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// A command (split as the stdio start splits it) with a credential-named
/// `--flag=value`, `--flag value`, `NAME=value` or `Name: value` argument, or
/// an argument value that is a URL carrying a credential.
fn command_carries_credential(command: &str) -> bool {
    let words = crate::transport::split_command(command)
        .unwrap_or_else(|| command.split_whitespace().map(str::to_string).collect());
    words.iter().enumerate().any(|(i, word)| {
        // A whole URL first: its query holds `=` signs of its own.
        if url_carries_credential(word) {
            return true;
        }
        // A header argument, with or without a space after the colon.
        if let Some((name, value)) = word.split_once(':')
            && credential_name(name.trim())
            && literal_value(value.trim_start())
        {
            return true;
        }
        if let Some((name, value)) = word.split_once('=') {
            return (credential_name(name) && literal_value(value))
                || url_carries_credential(value);
        }
        if word.starts_with("--") && credential_name(word) {
            return words
                .get(i + 1)
                // A token may start with one dash; the next long flag is no value.
                .is_some_and(|next| !next.starts_with("--") && literal_value(next));
        }
        false
    })
}

pub(crate) use crate::config::secret_values::{ValueClass, classify, literal_refusals};

/// The add's refusal for a refused value: names each field and code, never
/// a value, and carries [`LITERAL_IN_VALUE`].
fn refuse_literal_beside_template(
    backend: &crate::config::BackendConfig,
    name: &str,
) -> Result<(), String> {
    let refused = literal_refusals(backend);
    if refused.is_empty() {
        return Ok(());
    }
    let fields: Vec<String> = refused
        .iter()
        .map(|(code, field)| format!("backends.{name}.{field} ({code})"))
        .collect();
    Err(format!(
        "Backend '{name}' {LITERAL_IN_VALUE}: {}; give the whole value as a template \
         (`${{NAME}}`, optionally after one scheme word such as `Bearer `) or as a \
         secret reference (`env:`, `file:`, `keychain:`)",
        fields.join(", ")
    ))
}

fn refuse_unresolved_secrets(
    backend: &crate::config::BackendConfig,
    name: &str,
    overlay: &crate::config::EnvOverlay,
) -> Result<(), String> {
    backend
        .check_secret_references(name, overlay)
        .map_err(|refused| {
            format!(
                "Backend '{name}' {UNRESOLVED_SECRETS}: {}",
                refused.join("; ")
            )
        })
}

/// Remove a backend from the in-memory config.
///
/// # Errors
///
/// `Err(String)` when no backend with `name` exists.
pub fn remove_backend(config: &mut Config, name: &str) -> Result<(), String> {
    if config.backends.remove(name).is_none() {
        return Err(format!("Backend '{name}' not found."));
    }
    Ok(())
}

/// Apply a partial update to an existing backend.
///
/// Only fields set to `Some` in `update` are written; others are untouched.
///
/// # Errors
///
/// `Err(String)` when no backend with `name` exists, or when a secret
/// reference in the updated backend does not resolve (the message then
/// carries [`UNRESOLVED_SECRETS`]), or when it would move an A2A server with
/// its own card path to another origin ([`CARD_TO_OTHER_ORIGIN`]).
pub fn update_backend(
    config: &mut Config,
    name: &str,
    update: BackendUpdate,
) -> Result<(), String> {
    let overlay = config.env_overlay();
    let slot = config
        .backends
        .get_mut(name)
        .ok_or_else(|| format!("Backend '{name}' not found."))?;
    // Applied to a copy: a refused update leaves the config untouched.
    let mut backend = slot.clone();

    if let Some(desc) = update.description {
        backend.description = desc;
    }
    if let Some(env) = update.env {
        backend.env = env;
    }
    if let Some(enabled) = update.enabled {
        backend.enabled = enabled;
    }
    if let Some(transport) = update.transport {
        let merged = merged_transport(backend.transport.clone(), transport);
        #[cfg(feature = "a2a")]
        if transport_merge::card_leaves_origin(&backend.transport, &merged) {
            return Err(format!(
                "Backend '{name}' {CARD_TO_OTHER_ORIGIN}; change the address and the card \
                 path together in gateway.yaml."
            ));
        }
        backend.transport = merged;
    }
    if let Some(idle) = update.stop_when_idle_for {
        // Refuse rather than silently drop. The panel is a place operators trust
        // to tell them what is in effect; accepting a setting the gateway cannot
        // honour is how `idle_timeout` came to sit on 24 backends doing nothing.
        if idle.is_some() && !matches!(backend.transport, TransportConfig::Stdio { .. }) {
            return Err(format!(
                "Backend '{name}' is reached over a URL the gateway did not start, so the \
                 gateway cannot stop it. 'Stop when idle' is available only for backends the \
                 gateway launches itself (those with a command)."
            ));
        }
        backend.stop_when_idle_for = idle;
    }

    // Same rule as `add_backend`, after every field is applied: an enabled
    // backend with an unresolved reference makes the next load fail (C4), so
    // the update is refused and the caller writes nothing.
    if backend.enabled {
        let unresolved = backend.unresolved_references(name, &overlay);
        if !unresolved.is_empty() {
            return Err(format!(
                "Backend '{name}' cannot be enabled with unresolved references: {}",
                unresolved.join("; ")
            ));
        }
    }

    refuse_unresolved_secrets(&backend, name, &overlay)?;
    *slot = backend;
    Ok(())
}

/// Return structured info for all backends in alphabetical order.
pub fn list_backends(config: &Config) -> Vec<BackendInfo> {
    let mut names: Vec<&String> = config.backends.keys().collect();
    names.sort();
    names
        .into_iter()
        .map(|n| backend_to_info(n, &config.backends[n]))
        .collect()
}

/// Return structured info for a single backend.
///
/// # Errors
///
/// `Err(String)` when no backend with `name` exists.
pub fn get_backend(config: &Config, name: &str) -> Result<BackendInfo, String> {
    config
        .backends
        .get(name)
        .map(|b| backend_to_info(name, b))
        .ok_or_else(|| format!("Backend '{name}' not found."))
}

// ── Transport resolution ──────────────────────────────────────────────────────

/// A backend ready to insert, and the registry entry it came from, if any.
#[derive(Clone)]
pub struct ResolvedBackend {
    /// The whole backend `add` writes.
    pub backend: BackendConfig,
    /// The registry entry it was built from; `None` for `--command`/`--url`.
    pub entry: Option<&'static server_registry::ServerCatalogEntry>,
}

/// Build the backend `add` writes, from explicit flags or the built-in registry.
///
/// Priority: explicit `cmd` > explicit `url` > registry lookup by `name`.
/// `env` holds the user's `KEY=VALUE` pairs.
///
/// # Errors
///
/// Returns `Err` when none of the sources can satisfy the request (a name the
/// registry does not know, with no explicit `cmd` or `url`).
pub fn resolve_backend<S: std::hash::BuildHasher>(
    name: &str,
    cmd: Option<&str>,
    url: Option<&str>,
    desc: Option<&str>,
    env: HashMap<String, String, S>,
) -> Result<ResolvedBackend, String> {
    // A credential in the field that is saved would land in gateway.yaml as
    // text: refused before anything is resolved.
    let refused = credential_refusals(cmd, url);
    if !refused.is_empty() {
        let fields: Vec<String> = refused
            .iter()
            .map(|(code, field)| format!("{field} ({code})"))
            .collect();
        return Err(format!(
            "'{name}' {CREDENTIAL_IN_ARGV}: {}. Give the credential as an env value (-e NAME or --env-file), which goes to the secret store",
            fields.join(", ")
        ));
    }
    // Collect into a standard HashMap so it matches BackendConfig.env's field type.
    let env: HashMap<String, String> = env.into_iter().collect();
    let plain = |transport, description: &str| ResolvedBackend {
        backend: BackendConfig {
            description: description.to_string(),
            enabled: true,
            transport,
            env: env.clone(),
            ..Default::default()
        },
        entry: None,
    };

    // Explicit command takes priority.
    if let Some(command) = cmd {
        let transport = TransportConfig::Stdio {
            command: command.to_string(),
            cwd: None,
            protocol_version: None,
        };
        return Ok(plain(transport, desc.unwrap_or("")));
    }

    // Explicit URL.
    if let Some(url) = url {
        return Ok(plain(TransportConfig::for_url(url), desc.unwrap_or("")));
    }

    // Registry lookup.
    if let Some(entry) = server_registry::lookup(name) {
        return Ok(ResolvedBackend {
            backend: registry_backend(entry, desc, env)?,
            entry: Some(entry),
        });
    }

    Err(format!(
        "'{name}' is not in the built-in registry. Provide --command or --url."
    ))
}

/// The backend a registry entry describes, with the user's `-e` values.
///
/// Stdio: each required variable becomes `${NAME}` in `env` (the child
/// environment is cleared, so nothing else would reach it) unless `-e` gave a
/// value. HTTP: an OAuth entry gets an enabled `oauth:` stanza, so the existing
/// backend OAuth flow runs; a header entry gets its template, with a `-e`
/// value substituted in place because `headers` expand from the overlay, never
/// from `backend.env`. Enabled unless its reach is arbitrary; readiness of the
/// references is decided later, in [`add_backend`], against the target config.
fn registry_backend(
    entry: &server_registry::ServerCatalogEntry,
    desc: Option<&str>,
    mut env: HashMap<String, String>,
) -> Result<BackendConfig, String> {
    use server_registry::{Auth, CatalogTransport, HttpFlavor};

    // An empty `-e VAR=` for a required variable is no value: the reference
    // stays, so the unresolved check in `add_backend` sees it (MIK-7816).
    env.retain(|key, value| !(value.is_empty() && entry.required_env.contains(&key.as_str())));

    let mut backend = BackendConfig {
        description: desc.unwrap_or(entry.description).to_string(),
        enabled: entry.reach_allows_on(),
        ..Default::default()
    };
    match entry.transport {
        CatalogTransport::Stdio => {
            backend.transport = TransportConfig::Stdio {
                command: entry.command.to_string(),
                cwd: None,
                protocol_version: None,
            };
            for var in entry.required_env {
                env.entry((*var).to_string())
                    .or_insert_with(|| format!("${{{var}}}"));
            }
            for (_, var, value) in server_registry::FIXED_ENV
                .iter()
                .filter(|(name, ..)| *name == entry.name)
            {
                env.entry((*var).to_string())
                    .or_insert_with(|| (*value).to_string());
            }
            backend.env = env;
        }
        CatalogTransport::Http {
            default_url,
            flavor,
        } => {
            backend.transport = TransportConfig::Http {
                http_url: default_url.to_string(),
                streamable_http: Some(flavor == HttpFlavor::Streamable),
                protocol_version: None,
            };
            match entry.auth {
                Auth::OAuth => backend.oauth = Some(crate::config::OAuthConfig::default()),
                Auth::OAuthScopes(scopes) => {
                    backend.oauth = Some(crate::config::OAuthConfig {
                        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
                        ..crate::config::OAuthConfig::default()
                    });
                }
                Auth::OAuthClient {
                    client_id,
                    client_secret,
                    scopes,
                    ..
                } => {
                    if let Some(var) = entry.required_env.iter().find(|v| env.contains_key(**v)) {
                        return Err(format!(
                            "{var} cannot be given with -e: '{}' reads it from the gateway's \
                             environment or an env_files entry; set it there",
                            entry.name
                        ));
                    }
                    backend.oauth = Some(crate::config::OAuthConfig {
                        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
                        client_id: Some(format!("${{{client_id}}}")),
                        client_secret: Some(format!("${{{client_secret}}}")),
                        ..crate::config::OAuthConfig::default()
                    });
                }
                Auth::Header { name, value } => {
                    let mut value = value.to_string();
                    for var in entry.required_env {
                        if let Some(given) = env.remove(*var) {
                            let placeholder = format!("${{{var}}}");
                            // A reference is a whole-value secret slot: spliced
                            // into text it would never resolve (ADR-028).
                            if crate::config::is_reference(&given) && value != placeholder {
                                return Err(format!(
                                    "{var} is a secret reference, which cannot go inside the \
                                     '{name}' header; give the whole header value as one \
                                     reference instead, holding the full header text"
                                ));
                            }
                            value = value.replace(&placeholder, &given);
                        }
                    }
                    backend.headers.insert(name.to_string(), value);
                }
                Auth::None | Auth::EnvVars => {}
            }
            backend.env = env;
        }
    }
    Ok(backend)
}

/// Transport and description only, for tests that check routing.
#[cfg(test)]
pub(crate) fn resolve_parts(
    name: &str,
    cmd: Option<&str>,
    url: Option<&str>,
    desc: Option<&str>,
) -> Result<(TransportConfig, String), String> {
    resolve_backend(name, cmd, url, desc, HashMap::new())
        .map(|resolved| (resolved.backend.transport, resolved.backend.description))
}

// ── Env-var parsing ───────────────────────────────────────────────────────────

/// Parse a slice of `KEY=VALUE` strings into a `HashMap`.
///
/// The split uses the *first* `=` so values may contain `=` characters.
///
/// # Errors
///
/// Returns `Err` when any element does not contain `=`.
pub fn parse_env_vars(env_vars: &[String]) -> Result<HashMap<String, String>, String> {
    env_vars
        .iter()
        .map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| format!("Invalid env value '{kv}': expected KEY=VALUE"))
        })
        .collect()
}

// ── OpenAPI import ────────────────────────────────────────────────────────────

/// Import an `OpenAPI` spec from a file path and return the generated capability YAML strings.
///
/// Each returned tuple is `(capability_name, yaml_content)`.
///
/// # Errors
///
/// Returns `Err` when the spec cannot be parsed or converted.
pub fn import_openapi_from_file(
    spec_path: &str,
    prefix: Option<&str>,
    auth_key: Option<String>,
) -> Result<Vec<(String, String)>, String> {
    use crate::capability::{AuthTemplate, OpenApiConverter};

    let mut converter = OpenApiConverter::new();
    if let Some(p) = prefix {
        converter = converter.with_prefix(p);
    }
    if let Some(key) = auth_key {
        converter = converter.with_default_auth(AuthTemplate {
            auth_type: "bearer".to_string(),
            key,
            description: "API authentication".to_string(),
        });
    }

    let caps = converter
        .convert_file(spec_path)
        .map_err(|e| format!("Failed to convert OpenAPI spec: {e}"))?;

    caps.into_iter()
        .map(|cap| {
            crate::yaml::to_string(&cap)
                .map(|yaml| (cap.name.clone(), yaml))
                .map_err(|e| format!("Failed to serialize capability '{}': {e}", cap.name))
        })
        .collect()
}

// ── Private helpers ───────────────────────────────────────────────────────────

fn backend_to_info(name: &str, backend: &BackendConfig) -> BackendInfo {
    let (transport_kind, command, url) = match &backend.transport {
        TransportConfig::Stdio { command, .. } => {
            ("stdio".to_string(), Some(summarize_command(command)), None)
        }
        TransportConfig::Http { http_url, .. } => (
            "http".to_string(),
            None,
            Some(sanitize_backend_url(http_url)),
        ),
        TransportConfig::WebSocket { ws_url, .. } => (
            "websocket".to_string(),
            None,
            Some(sanitize_backend_url(ws_url)),
        ),
        #[cfg(feature = "a2a")]
        TransportConfig::A2a { a2a_url, .. } => {
            ("a2a".to_string(), None, Some(sanitize_backend_url(a2a_url)))
        }
    };

    let can_stop_when_idle = matches!(backend.transport, TransportConfig::Stdio { .. });

    // Names only, sorted. Sorting is not cosmetic: it makes the output stable
    // between runs, so a diff of two `list --json` runs shows a configuration
    // change rather than HashMap iteration order.
    let mut env: Vec<String> = backend.env.keys().cloned().collect();
    env.sort();
    let mut headers: Vec<String> = backend.headers.keys().cloned().collect();
    headers.sort();

    BackendInfo {
        name: name.to_string(),
        description: backend.description.clone(),
        transport: transport_kind,
        enabled: backend.enabled,
        stop_when_idle_for_secs: backend.stop_when_idle_for.map(|d| d.as_secs()),
        can_stop_when_idle,
        command,
        url,
        env,
        headers,
    }
}

/// Executable plus argument count. Argument values are never returned.
fn summarize_command(command: &str) -> BackendCommandInfo {
    match crate::transport::split_command(command) {
        Some(parts) if !parts.is_empty() => BackendCommandInfo {
            executable: parts[0].clone(),
            argument_count: parts.len().saturating_sub(1),
        },
        // Unparseable input is reported as such rather than echoed. Echoing the
        // raw string on the error path is the classic way a redaction is undone:
        // an attacker-shaped command that fails to lex would print in full.
        _ => BackendCommandInfo {
            executable: "<invalid-command>".to_string(),
            argument_count: 0,
        },
    }
}

/// Reduce a URL to its origin before it is printed or serialised.
///
/// One line, because the rule and its reasoning live in
/// [`crate::security::sanitize::redact_url_for_diagnostics`]. The operator loses
/// the endpoint path for a backend they configured themselves; that cost is
/// accepted there, once, rather than argued in two places.
fn sanitize_backend_url(raw: &str) -> String {
    crate::security::sanitize::redact_url_for_diagnostics(raw)
}

// ── Tests ─────────────────────────────────────────────────────────────────────
#[cfg(tp3)]
#[cfg(test)]
#[path = "backend_ops_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "backend_add_tests.rs"]
mod backend_add_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "backend_add_google_tests.rs"]
mod backend_add_google_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "backend_ops_credential_tests.rs"]
mod credential_tests;
