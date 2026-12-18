// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The typed administration commands' remote form: each command becomes the
//! one UI API request the web UI sends for it, sent once through the api
//! command's own send, so the request, its rendering, its redaction and its
//! exits (8 for a change whose answer was lost) are api's, never a copy.

use std::future::Future;
use std::process::ExitCode;

use mcp_gateway::cli::api::{ApiArgs, ApiMethod};
use mcp_gateway::cli::dashboard_link::GatewayArg;
use mcp_gateway::cli::remote_admin::{
    BackendsCommand, CapRemoteCommand, ConfigCommand, DiscoveryCommand, RegistryCommand,
    RemoteArgs, UnsetField,
};
use serde_json::{Value, json};

use super::add_remove::{EnvRefusal, env_values, read_env_file};
use super::api::{ApiRequest, NonJsonBody, run_api_redacting};
use super::cli_exit::{CliError, CliExit, CliOutcome};
use super::dashboard_link::{
    AdminCallError, AdminResponse, LinkTls, TOKEN_ENV, admin_call_url, dashboard_link_base,
};
use crate::cli::{CapCommand, Command};
use crate::gateway::routes;

/// What a command checks in a success the gateway sent, beyond api's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum After {
    /// Nothing: api's rendering is the answer.
    Plain,
    /// `backends revive`: a 200 that did not rebuild the transport exits 6.
    Revive,
    /// `config show`: stderr says the body is a sanitized snapshot.
    Snapshot,
    /// A `PASSTHROUGH` leaf (`cap remote show`): stdout is the gateway's body
    /// as sent, so a non-JSON body gets no note.
    Passthrough,
    /// `cap import`: a 200 with errors inside exits nonzero, body unchanged.
    Import,
    /// `backends preview`: describe, ask, then confirm (two requests).
    Describe,
}

/// The one request a command sends.
#[derive(Debug)]
pub(crate) struct Call {
    pub(crate) method: ApiMethod,
    pub(crate) path: String,
    pub(crate) body: Option<Value>,
    pub(crate) after: After,
    /// Errors as one JSON document on stderr (`list --json`).
    pub(crate) json: bool,
    /// The question `remove` asks before sending, as it does locally.
    pub(crate) ask: Option<String>,
    /// `add`'s env inputs, resolved into the body's `env` just before the send.
    pub(crate) env: Option<EnvInputs>,
    /// `cap remote`'s YAML input, read just before the send.
    pub(crate) yaml: Option<Yaml>,
    /// `cap import --file`: the spec text, read just before the send.
    pub(crate) spec_file: Option<String>,
    /// The revision a conditional write is sent against, as given: never
    /// fetched here, so a stale one is the gateway's refusal to show.
    pub(crate) if_match: Option<String>,
    /// Whether the command changes something (or is not shown to be a read):
    /// to the saved login's gateway it then asks first. Only the five reads
    /// clear it (`registry search`, `config show`, `cap remote list`, `show`
    /// and `validate`): the handler persists nothing, starts no process and
    /// reaches no destination the command's arguments name.
    pub(crate) change: bool,
    /// `--yes`: the question to the saved login's gateway is answered.
    pub(crate) yes: bool,
    /// A form that needs a gateway (`cap import --preview`, `--file`,
    /// `--digest`, `--select`) given none: with no saved login either, this
    /// is the refusal, sent before anything is read or sent.
    pub(crate) without_destination: Option<String>,
    /// The command and its target, as the question to the saved login's
    /// gateway names them (set by [`route`] for every typed command).
    pub(crate) what: String,
}

/// `cap remote`'s YAML: where it is read from, and how it is sent.
#[derive(Debug)]
pub(crate) struct Yaml {
    /// `--file`: a path, or `-` for standard input.
    pub(crate) file: String,
    /// Create's capability name: the text goes as `{name,yaml}`. `None`
    /// sends the bytes raw (update and validate).
    pub(crate) wrap_as: Option<String>,
}

/// `add`'s `-e NAME`s and `--env-file` path, as given: their values are read
/// only when the command runs ([`super::add_remove::env_values`]), never
/// while routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvInputs {
    pub(crate) names: Vec<String>,
    pub(crate) file: Option<std::path::PathBuf>,
}

/// The values `inputs` name, as the local add resolves them.
pub(crate) type EnvValues = Result<std::collections::BTreeMap<String, String>, EnvRefusal>;

/// Where a parsed command runs.
#[derive(Debug)]
pub(crate) enum Route<'a> {
    /// Today's local behaviour, unchanged.
    Local,
    /// One request to the gateway `remote` names.
    Remote(Box<Call>, &'a RemoteArgs),
    /// Refused before any read, write or request: the command's leaf path
    /// (for its `--help` remedy) and the message.
    Refused(&'static str, String),
}

/// Where `command` runs: remote when a gateway destination is set (always for
/// the gateway-only commands), local otherwise. Decides from the arguments
/// alone: nothing is read, written or sent.
pub(crate) fn route(command: Option<&Command>) -> Route<'_> {
    match (route_of(command), command) {
        (Route::Remote(mut call, remote), Some(command)) => {
            call.what = what(command);
            Route::Remote(call, remote)
        }
        (routed, _) => routed,
    }
}

/// A URL or path as the question shows it: a URL with its path but without
/// credentials, query or fragment; anything else as given.
fn shown(text: &str) -> String {
    match url::Url::parse(text) {
        Ok(mut url) if url.has_host() => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        _ => text.to_owned(),
    }
}

/// The command and its target, in words the question can name: only names,
/// URLs (without credentials) and file paths, never a value or a key.
fn what(command: &Command) -> String {
    match command {
        Command::Backends(BackendsCommand::Update { name, .. }) => {
            format!("backends update {name}")
        }
        Command::Backends(BackendsCommand::Revive { name, .. }) => {
            format!("backends revive {name}")
        }
        Command::Backends(BackendsCommand::Preview { name, url, .. }) => match url {
            Some(url) => format!("backends preview {name} {}", shown(url)),
            None => format!("backends preview {name}"),
        },
        Command::Discovery(DiscoveryCommand::List { .. }) => "discovery list".to_owned(),
        Command::Discovery(DiscoveryCommand::Adopt { find_id, .. }) => {
            format!("discovery adopt {find_id}")
        }
        Command::Config(ConfigCommand::Reload { .. }) => "config reload".to_owned(),
        Command::Cap(CapCommand::Remote(cap)) => match cap {
            CapRemoteCommand::Create { name, .. } => format!("cap remote create {name}"),
            CapRemoteCommand::Update { name, .. } => format!("cap remote update {name}"),
            CapRemoteCommand::Remove { name, .. } => format!("cap remote remove {name}"),
            CapRemoteCommand::Validate { name, .. } => format!("cap remote validate {name}"),
            CapRemoteCommand::Show { name, .. } => format!("cap remote show {name}"),
            CapRemoteCommand::List { .. } => "cap remote list".to_owned(),
        },
        Command::Cap(CapCommand::Import {
            spec,
            file,
            preview,
            ..
        }) => {
            let source = match (spec, file) {
                (Some(spec), _) => shown(&spec.to_string_lossy()),
                (None, Some(file)) => file.clone(),
                (None, None) => String::new(),
            };
            let flag = if *preview { " --preview" } else { "" };
            format!("cap import{flag} {source}")
        }
        Command::Registry(_) => "registry search".to_owned(),
        Command::Config(ConfigCommand::Show { .. }) => "config show".to_owned(),
        _ => String::new(),
    }
}

/// [`route`] without the words the question uses.
fn route_of(command: Option<&Command>) -> Route<'_> {
    let Some(command) = command else {
        return Route::Local;
    };
    match command {
        Command::Add { .. } => add_route(command),
        Command::Remove { .. } | Command::List { .. } | Command::Get { .. } => local_route(command),
        Command::Backends(preview @ BackendsCommand::Preview { .. }) => {
            super::remote_import::preview_route(preview)
        }
        Command::Backends(backends) => backends_route(backends),
        Command::Registry(_) | Command::Discovery(_) | Command::Config(_) => read_route(command),
        Command::Cap(CapCommand::Remote(cap)) => cap_route(cap),
        Command::Cap(import @ CapCommand::Import { .. }) => {
            super::remote_import::import_route(import)
        }
        _ => Route::Local,
    }
}

/// `cap remote`: always the gateway, the UI's capability requests (design
/// rows A20-A25). Update and remove carry the revision given; nothing here
/// fetches one.
fn cap_route(cmd: &CapRemoteCommand) -> Route<'_> {
    let one = |route: &str, name: &str| {
        named(route, name)
            .ok_or_else(|| format!("{name:?} is not a capability name that can be sent"))
    };
    let raw = |file: &String| {
        Some(Yaml {
            file: file.clone(),
            wrap_as: None,
        })
    };
    let built = match cmd {
        CapRemoteCommand::List { remote } => Ok((
            read(call(
                ApiMethod::Get,
                routes::UI_CAPABILITIES.to_owned(),
                None,
            )),
            remote,
        )),
        CapRemoteCommand::Show { name, remote } => one(routes::UI_CAPABILITY, name).map(|path| {
            let mut call = read(call(ApiMethod::Get, path, None));
            call.after = After::Passthrough;
            (call, remote)
        }),
        CapRemoteCommand::Create {
            name,
            file,
            yes,
            remote,
        } => {
            let mut call = call(ApiMethod::Post, routes::UI_CAPABILITIES.to_owned(), None);
            call.yaml = Some(Yaml {
                file: file.clone(),
                wrap_as: Some(name.clone()),
            });
            call.yes = *yes;
            Ok((call, remote))
        }
        CapRemoteCommand::Update {
            name,
            file,
            if_match,
            yes,
            remote,
        } => one(routes::UI_CAPABILITY, name).map(|path| {
            let mut call = call(ApiMethod::Put, path, None);
            call.yaml = raw(file);
            call.if_match = Some(if_match.clone());
            call.yes = *yes;
            (call, remote)
        }),
        CapRemoteCommand::Remove {
            name,
            if_match,
            yes,
            remote,
        } => one(routes::UI_CAPABILITY, name).map(|path| {
            let mut call = call(ApiMethod::Delete, path, None);
            call.if_match = Some(if_match.clone());
            call.yes = *yes;
            (call, remote)
        }),
        CapRemoteCommand::Validate { name, file, remote } => {
            one(routes::UI_CAPABILITY_VALIDATE, name).map(|path| {
                let mut call = read(call(ApiMethod::Post, path, None));
                call.yaml = raw(file);
                (call, remote)
            })
        }
    };
    match built {
        Ok((call, remote)) => Route::Remote(Box::new(call), remote),
        Err(message) => Route::Refused("cap remote", message),
    }
}

/// Whether `arg` is a plain word: non-empty, and only `A-Z a-z 0-9 . _ / : =
/// @ + -`, so the unix and Windows splitters both read it back unchanged.
fn plain_word(arg: &str) -> bool {
    !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:=@+-".contains(&b))
}

/// Whether a command with a local form goes to the gateway.
pub(super) fn remote_of(remote: &RemoteArgs, local: bool) -> bool {
    !local && remote.gateway.is_some()
}

/// `add`: the web UI's backend add, or the local path.
fn add_route(cmd: &Command) -> Route<'_> {
    let Command::Add {
        name,
        command,
        url,
        description,
        env_vars,
        env_file,
        keep_as_text,
        force,
        dry_run,
        trailing_command,
        remote,
        local,
    } = cmd
    else {
        return Route::Local;
    };
    if !remote_of(remote, *local) {
        return Route::Local;
    }
    // A preview the gateway cannot make: sending would make the change. Refused before anything is sent.
    if *dry_run {
        return Route::Refused(
            "add",
            "with a gateway destination, add takes no --dry-run; pass --local to preview the local config"
                .to_owned(),
        );
    }
    if !keep_as_text.is_empty() || *force {
        return Route::Refused(
            "add",
            "with a gateway destination, add takes no --keep-as-text and no --force".to_owned(),
        );
    }
    let command = if trailing_command.is_empty() {
        command.clone()
    } else {
        // The gateway splits `command` back into argv with its own host's
        // rules. Plain words join to the same string under every splitter, so
        // only they are sent; anything that needs quoting is refused, since a
        // gateway on another OS could split it differently. Cross-OS argv
        // needs an `args` array on the route (not in this API).
        if !trailing_command.iter().all(|arg| plain_word(arg)) {
            return Route::Refused(
                "add",
                "a command argument needs quoting, which the gateway may split differently; \
                 pass the command with --command, quoted the way the gateway's argument \
                 parser splits it"
                    .to_owned(),
            );
        }
        Some(trailing_command.join(" "))
    };
    let mut body = json!({ "name": name });
    put(&mut body, "command", command.map(Value::from));
    put(&mut body, "url", url.clone().map(Value::from));
    put(
        &mut body,
        "description",
        description.clone().map(Value::from),
    );
    let mut call = call(ApiMethod::Post, routes::UI_BACKENDS.to_owned(), Some(body));
    // The values are read when the command runs: routing reads nothing.
    call.env = (!env_vars.is_empty() || env_file.is_some()).then(|| EnvInputs {
        names: env_vars.clone(),
        file: env_file.clone(),
    });
    Route::Remote(Box::new(call), remote)
}

/// `remove`, `list` and `get`: the UI's request, a refusal, or the local path.
fn local_route(cmd: &Command) -> Route<'_> {
    let (call, remote) = match cmd {
        Command::Remove {
            name,
            force,
            yes,
            dry_run,
            remote,
            local,
        } => {
            if !remote_of(remote, *local) {
                return Route::Local;
            }
            // As for add: a preview the gateway cannot make, refused before anything is sent.
            if *dry_run {
                return Route::Refused(
                    "remove",
                    "with a gateway destination, remove takes no --dry-run; pass --local to preview the local config"
                        .to_owned(),
                );
            }
            if *force {
                return Route::Refused(
                    "remove",
                    "with a gateway destination, remove takes no --force".to_owned(),
                );
            }
            let Some(path) = named(routes::UI_BACKEND, name) else {
                return Route::Refused("remove", unnamed(name));
            };
            let mut call = call(ApiMethod::Delete, path, None);
            call.ask = (!yes).then(|| format!("Remove backend '{name}'?"));
            (call, remote)
        }
        Command::List {
            json,
            available,
            remote,
            local,
        } => {
            if !remote_of(remote, *local) {
                return Route::Local;
            }
            if !available {
                return Route::Refused("list", LOCAL_READ_ONLY.replace("{}", "list"));
            }
            let mut call = call(ApiMethod::Get, routes::UI_REGISTRY.to_owned(), None);
            call.json = *json;
            (call, remote)
        }
        Command::Get { remote, local, .. } => {
            if !remote_of(remote, *local) {
                return Route::Local;
            }
            return Route::Refused("get", LOCAL_READ_ONLY.replace("{}", "get"));
        }
        _ => return Route::Local,
    };
    Route::Remote(Box::new(call), remote)
}

/// `backends update` and `backends revive`: always the gateway.
fn backends_route(cmd: &BackendsCommand) -> Route<'_> {
    let (call, remote) = match cmd {
        BackendsCommand::Update {
            name,
            command,
            url,
            description,
            enabled,
            stop_when_idle_for_secs,
            allowed_tools,
            unset,
            yes,
            remote,
        } => {
            let Some(path) = named(routes::UI_BACKEND, name) else {
                return Route::Refused("backends update", unnamed(name));
            };
            let mut body = json!({});
            put(&mut body, "command", command.clone().map(Value::from));
            put(&mut body, "url", url.clone().map(Value::from));
            put(
                &mut body,
                "description",
                description.clone().map(Value::from),
            );
            put(&mut body, "enabled", enabled.map(Value::from));
            put(
                &mut body,
                "stop_when_idle_for_secs",
                stop_when_idle_for_secs.map(Value::from),
            );
            // An explicitly empty `--allowed-tools ""` is the empty list: no tool.
            let allowed_tools = allowed_tools.as_ref().map(|tools| {
                tools
                    .iter()
                    .filter(|tool| !tool.is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
            });
            put(&mut body, "allowed_tools", allowed_tools.map(Value::from));
            // Each field `--unset` names goes as null: the route's "clear it".
            for field in unset {
                let UnsetField::AllowedTools = field;
                put(&mut body, "allowed_tools", Some(Value::Null));
            }
            let mut call = call(ApiMethod::Patch, path, Some(body));
            call.yes = *yes;
            (call, remote)
        }
        BackendsCommand::Preview { .. } => return Route::Local,
        BackendsCommand::Revive { name, yes, remote } => {
            let Some(path) = named(routes::UI_BACKEND_REVIVE, name) else {
                return Route::Refused("backends revive", unnamed(name));
            };
            let mut call = call(ApiMethod::Post, path, None);
            call.after = After::Revive;
            call.yes = *yes;
            (call, remote)
        }
    };
    Route::Remote(Box::new(call), remote)
}

/// `registry`, `discovery` and `config`: always the gateway.
fn read_route(cmd: &Command) -> Route<'_> {
    let (call, remote) = match cmd {
        Command::Registry(RegistryCommand::Search { query, remote }) => {
            let mut path = routes::UI_REGISTRY_SEARCH.to_owned();
            if let Some(query) = query {
                path.push('?');
                path.push_str(
                    &url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("q", query)
                        .finish(),
                );
            }
            (read(call(ApiMethod::Get, path, None)), remote)
        }
        // A change, not a read: the scan can start a process-listing child.
        Command::Discovery(DiscoveryCommand::List { remote, .. }) => (
            call(ApiMethod::Get, routes::UI_DISCOVERY.to_owned(), None),
            remote,
        ),
        // The revision goes as given: a stale one is the gateway's refusal to
        // show, never a reason to list again and resend.
        Command::Discovery(DiscoveryCommand::Adopt {
            find_id,
            revision,
            yes,
            remote,
            ..
        }) => {
            let mut call = call(
                ApiMethod::Post,
                routes::UI_DISCOVERY_ADOPT.to_owned(),
                Some(json!({ "find_id": find_id, "revision": revision })),
            );
            call.yes = *yes;
            (call, remote)
        }
        Command::Config(ConfigCommand::Show { remote }) => {
            let mut call = read(call(ApiMethod::Get, routes::UI_CONFIG.to_owned(), None));
            call.after = After::Snapshot;
            (call, remote)
        }
        Command::Config(ConfigCommand::Reload { yes, remote }) => {
            let mut call = call(ApiMethod::Post, routes::UI_RELOAD.to_owned(), None);
            call.yes = *yes;
            (call, remote)
        }
        _ => return Route::Local,
    };
    Route::Remote(Box::new(call), remote)
}

/// The refusal of a local-only read given a gateway destination.
const LOCAL_READ_ONLY: &str = "{} reads the local config file and takes no gateway destination; \
     send `mcp-gateway api GET /ui/api/backends` to read the gateway's backends";

/// `call`, marked as a read: it never asks.
fn read(mut call: Call) -> Call {
    call.change = false;
    call
}

pub(super) fn call(method: ApiMethod, path: String, body: Option<Value>) -> Call {
    Call {
        method,
        path,
        body,
        after: After::Plain,
        json: false,
        ask: None,
        env: None,
        yaml: None,
        spec_file: None,
        if_match: None,
        change: true,
        yes: false,
        without_destination: None,
        what: String::new(),
    }
}

/// Set `key` on the JSON object `body` when `value` is given; an absent flag
/// leaves the field out, so the route keeps what is there.
pub(super) fn put(body: &mut Value, key: &str, value: Option<Value>) {
    if let (Some(value), Some(object)) = (value, body.as_object_mut()) {
        object.insert(key.to_owned(), value);
    }
}

/// `route` with its `{name}` segment set to `name`, percent-encoded as one
/// path segment: a `/` or `?` in a name cannot move the request elsewhere
/// (api refuses an encoded separator before sending). `None` for an empty,
/// `.` or `..` name, which URL rules drop or resolve instead of sending.
fn named(route: &str, name: &str) -> Option<String> {
    if matches!(name, "" | "." | "..") {
        return None;
    }
    let mut url = reqwest::Url::parse("http://segment.invalid/").ok()?;
    url.path_segments_mut().ok()?.push(name);
    Some(route.replace("{name}", url.path().trim_start_matches('/')))
}

/// The refusal of a backend name that cannot be one path segment.
fn unnamed(name: &str) -> String {
    format!("{name:?} is not a backend name that can be sent")
}

/// The stderr line `config show` adds: the body is not gateway.yaml text.
pub(crate) const SNAPSHOT_NOTE: &str =
    "config show: a sanitized snapshot of the running gateway's config, not gateway.yaml text.\n";

/// Send `call` through api's validation and `send`, once, and apply its check.
/// `values` resolves the call's env inputs, if any, before anything is sent;
/// each resolved value is then redacted from what api prints of the answer.
/// `stdin` is standard input, read only for a `--file -`.
pub(crate) async fn run_with<F, Fut>(
    call: &Call,
    base: &str,
    tls: &LinkTls,
    lookup: impl Fn(&str) -> Option<String>,
    values: impl FnOnce(&EnvInputs) -> EnvValues,
    stdin: impl FnOnce() -> Result<Vec<u8>, String>,
    send: F,
) -> CliOutcome
where
    F: FnOnce(ApiRequest) -> Fut,
    Fut: Future<Output = Result<AdminResponse, AdminCallError>>,
{
    let mut body = call.body.clone();
    let mut submitted = Vec::new();
    if let Some(inputs) = &call.env {
        // Before api runs: a refused input sends nothing, and its message
        // names the problem, never a value.
        match values(inputs) {
            Ok(env) => {
                submitted = env.values().cloned().collect();
                put(
                    body.get_or_insert_with(|| json!({})),
                    "env",
                    Some(json!(env)),
                );
            }
            Err(refusal) => {
                return CliError::new(
                    CliExit::Usage,
                    refusal.message(),
                    "Run 'mcp-gateway add --help' for how env values are given.",
                )
                .outcome(call.json, &[]);
            }
        }
    }
    let also: Vec<&str> = submitted.iter().map(String::as_str).collect();
    // The YAML is read before api runs: an unreadable file sends nothing. Its
    // bytes then reach api as its `--data -`, so api's own body rules apply
    // (raw on the YAML routes, JSON elsewhere).
    let (data, piped) = match (&call.yaml, &call.spec_file) {
        (None, None) => (body.as_ref().map(Value::to_string), None),
        (Some(yaml), _) => match yaml_bytes(yaml, stdin) {
            Ok(bytes) => (Some("-".to_owned()), Some(bytes)),
            Err(error) => return error.outcome(call.json, &[]),
        },
        (None, Some(file)) => match super::remote_import::with_spec(body.clone(), file, stdin) {
            Ok(full) => (Some(full.to_string()), None),
            Err(error) => return error.outcome(call.json, &[]),
        },
    };
    let args = ApiArgs {
        method: call.method.clone(),
        path: call.path.clone(),
        data,
        if_match: call.if_match.clone(),
        limit: None,
        gateway: GatewayArg::default(),
        json: call.json,
        tls: mcp_gateway::cli::dashboard_link::DashboardLinkTls::default(),
    };
    let seen = std::sync::Mutex::new(None);
    let seen_ref = &seen;
    // Only the revive check reads the body; api renders it either way.
    let keep_body = matches!(call.after, After::Revive | After::Import);
    let outcome = run_api_redacting(
        &args,
        base,
        tls,
        lookup,
        move || piped.ok_or_else(|| "no stdin".to_owned()),
        &also,
        if call.after == After::Passthrough {
            NonJsonBody::Expected
        } else {
            NonJsonBody::Noted
        },
        |request| {
            let reply = send(request);
            async move {
                let reply = reply.await;
                if let (true, Ok(response)) = (keep_body, &reply) {
                    *seen_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        serde_json::from_slice::<Value>(&response.body).ok();
                }
                reply
            }
        },
    )
    .await;
    let body = seen
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    checked(outcome, call.after, body.as_ref())
}

/// `yaml`'s request bytes: read from its file or standard input under api's
/// 16 MiB bound, then sent raw or wrapped as create's `{name,yaml}`.
fn yaml_bytes(
    yaml: &Yaml,
    stdin: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, CliError> {
    // api's `--data` spelling: `-` is stdin, `@path` a file.
    let spec = if yaml.file == "-" {
        "-".to_owned()
    } else {
        format!("@{}", yaml.file)
    };
    let bytes = super::api::read_data(Some(&spec), stdin)?.unwrap_or_default();
    let Some(name) = &yaml.wrap_as else {
        return Ok(bytes);
    };
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::new(
            CliExit::Usage,
            "The capability YAML is not UTF-8 text.",
            "Save the file as UTF-8, then retry.",
        )
    })?;
    // The create route answers an empty capability with its template, as a
    // success that creates nothing: refused here, before any send.
    if text.trim().is_empty() {
        return Err(CliError::new(
            CliExit::Usage,
            "The capability YAML is empty.",
            "Give --file a capability definition, then retry.",
        ));
    }
    Ok(json!({ "name": name, "yaml": text })
        .to_string()
        .into_bytes())
}

/// `outcome` with `after`'s check applied to the body of a success.
fn checked(outcome: CliOutcome, after: After, body: Option<&Value>) -> CliOutcome {
    match after {
        After::Revive
            if body.is_some_and(|body| {
                body["status"] == "not_revived" || body["transport_rebuilt"] == false
            }) =>
        {
            outcome.amend_success(NOT_REVIVED_NOTE, CliExit::Gateway)
        }
        After::Import if body.is_some_and(super::remote_import::has_errors) => {
            outcome.amend_success(super::remote_import::IMPORT_ERRORS_NOTE, CliExit::Gateway)
        }
        After::Snapshot => outcome.amend_success(SNAPSHOT_NOTE, CliExit::Ok),
        After::Plain | After::Revive | After::Passthrough | After::Import | After::Describe => {
            outcome
        }
    }
}

/// The stderr line of a revive the gateway answered without rebuilding.
const NOT_REVIVED_NOTE: &str =
    "backends revive: the gateway did not rebuild the backend's transport.\n";

/// A typed command on its production resolution and send, for the router's
/// parity rows that drive it against a served router: `argv` after
/// `mcp-gateway`, its `--gateway` included, with `bearer` as the credential.
/// Asks nothing. With the outcome, the raw status and body the gateway sent.
#[cfg(test)]
pub(crate) async fn run_for_tests(
    argv: &[&str],
    bearer: &str,
) -> (CliOutcome, Option<(u16, Vec<u8>)>) {
    use clap::Parser as _;
    let words = std::iter::once("mcp-gateway").chain(argv.iter().copied());
    let cli = crate::cli::Cli::try_parse_from(words)
        .unwrap_or_else(|e| panic!("{argv:?}: does not parse: {e}"));
    let Route::Remote(call, remote) = route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to the gateway");
    };
    // The destination and TLS exactly as production resolves them from the
    // parsed arguments; a row never reads a config file.
    let (base, tls) = dashboard_link_base(
        remote.gateway.clone(),
        remote.tls.clone(),
        || Err("a parity row reads no config".to_owned()),
        None,
        None,
    )
    .unwrap_or_else(|e| panic!("{argv:?}: no destination: {e}"));
    let raw = std::sync::Mutex::new(None);
    let raw_ref = &raw;
    let outcome = run_with(
        &call,
        &base,
        &tls,
        |name| (name == TOKEN_ENV).then(|| bearer.to_owned()),
        // A row's env values come from its --env-file only.
        |inputs| {
            env_values(
                &inputs.names,
                inputs.file.as_deref(),
                |_| None,
                read_env_file,
            )
        },
        || Err("a parity row has no stdin".to_owned()),
        |request| async move {
            let reply = admin_call_url(
                request.method,
                request.url,
                &request.token,
                &request.tls,
                request.body.as_ref(),
                request.if_match.as_ref(),
            )
            .await;
            if let Ok(response) = &reply {
                *raw_ref.lock().expect("raw") =
                    Some((response.status.as_u16(), response.body.clone()));
            }
            reply
        },
    )
    .await;
    (outcome, raw.into_inner().expect("raw"))
}

/// Where a typed command's gateway came from, in the order it is chosen:
/// `--gateway`, `MCP_GATEWAY_URL`, the saved login, the config listener.
enum Destination {
    Flag,
    Environment,
    /// The saved login's gateway origin.
    Login(String),
    Listener,
}

impl Destination {
    fn source(&self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Environment => "environment",
            Self::Login(_) => "saved login",
            Self::Listener => "config listener",
        }
    }
}

/// The destination of `call`, or the refusal that ends the command before
/// anything is sent: `MCP_GATEWAY_URL` set but not a usable URL never falls
/// through to the saved login, and a saved login that cannot be read never
/// falls through to the config listener.
fn destination_of(call: &Call, remote: &RemoteArgs) -> Result<Destination, CliError> {
    let env_url = std::env::var_os("MCP_GATEWAY_URL");
    let destination = match (&remote.gateway, env_url) {
        (Some(named), Some(env)) if env == std::ffi::OsStr::new(named) => Destination::Environment,
        (Some(_), _) => Destination::Flag,
        (None, Some(_)) => {
            return Err(CliError::new(
                CliExit::Usage,
                "MCP_GATEWAY_URL is set but is empty or not a gateway URL.",
                "Unset it or set it to a gateway URL, or name one with --gateway; nothing was sent.",
            ));
        }
        (None, None) => match super::cli_exit::saved_login::login_destination()? {
            Some(origin) => Destination::Login(origin),
            None => Destination::Listener,
        },
    };
    if let (Destination::Listener, Some(message)) = (&destination, &call.without_destination) {
        return Err(CliError::new(
            CliExit::Usage,
            message.clone(),
            "Name a gateway with --gateway, or run `mcp-gateway login --gateway URL`; nothing was sent.",
        ));
    }
    Ok(destination)
}

/// The question before a change goes to the saved login's gateway: `None` to
/// go ahead (a read, a named gateway, or `--yes` or a yes), else the exit that
/// ends the command having sent nothing.
fn ask_before_change(call: &mut Call, destination: &Destination) -> Option<ExitCode> {
    let Destination::Login(origin) = destination else {
        return None;
    };
    if !call.change || call.yes {
        return None;
    }
    let question = format!("Send `{}` to {origin}?", call.what);
    let stop = super::confirm::confirm(&question, super::confirm::Consent::Ask);
    // One question: a preview's own question after its describe step is this
    // one, already answered.
    call.ask = None;
    stop
}

/// The production send: choose the destination, ask when a change goes to
/// the saved login's gateway, then [`run_with`] on the shared transport.
pub(crate) async fn run(
    mut call: Call,
    remote: &RemoteArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
) -> ExitCode {
    let token = match super::cli_exit::saved_login::env_token() {
        Ok(token) => token,
        Err(refused) => {
            return super::cli_exit::emit(&refused.outcome(call.json, &[]), call.json, &[]);
        }
    };
    let redaction = token.clone().unwrap_or_default();
    let destination = match destination_of(&call, remote) {
        Ok(destination) => destination,
        Err(refused) => {
            return super::cli_exit::emit(
                &refused.outcome(call.json, &[redaction.as_str()]),
                call.json,
                &[redaction.as_str()],
            );
        }
    };
    // The environment token is for the gateway it was given for: the saved
    // login's gateway gets the saved key, and a blank token still refuses.
    let token = match &destination {
        Destination::Login(_) => token.filter(|token| token.trim().is_empty()),
        _ => token,
    };
    let base_url = match &destination {
        Destination::Login(origin) => Some(origin.clone()),
        _ => remote.gateway.clone(),
    };
    if let Some(stop) = ask_before_change(&mut call, &destination) {
        return stop;
    }
    if let Some(question) = &call.ask
        && call.after != After::Describe
        && let Some(stop) = super::confirm::confirm(question, super::confirm::Consent::Ask)
    {
        return stop;
    }
    let outcome = match dashboard_link_base(
        base_url,
        remote.tls.clone(),
        load,
        port_override,
        host_override,
    ) {
        Ok((base, tls)) if call.after == After::Describe => {
            eprintln!("Sending to {base} ({}).", destination.source());
            match super::remote_import::run_preview(&call, &base, &tls, token.as_deref()).await {
                Ok(outcome) => outcome,
                Err(stop) => return stop,
            }
        }
        Ok((base, tls)) => {
            eprintln!("Sending to {base} ({}).", destination.source());
            run_with(
                &call,
                &base,
                &tls,
                |name| (name == TOKEN_ENV).then(|| token.clone()).flatten(),
                |inputs| {
                    env_values(
                        &inputs.names,
                        inputs.file.as_deref(),
                        |name| std::env::var(name).ok(),
                        read_env_file,
                    )
                },
                super::api::read_stdin,
                |request| async move {
                    admin_call_url(
                        request.method,
                        request.url,
                        &request.token,
                        &request.tls,
                        request.body.as_ref(),
                        request.if_match.as_ref(),
                    )
                    .await
                },
            )
            .await
        }
        Err(message) => CliError::new(
            CliExit::Usage,
            message,
            "Check the gateway settings, then retry.",
        )
        .outcome(call.json, &[redaction.as_str()]),
    };
    super::cli_exit::emit(&outcome, call.json, &[redaction.as_str()])
}
