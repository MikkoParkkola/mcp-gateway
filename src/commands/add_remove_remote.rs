// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The config commands with a gateway destination. add, remove and list
//! --available send the request the web UI sends, through `api`'s own
//! validation, transport and exit table, so a lost reply, a refusal and a bad
//! destination are answered exactly as `api` answers them; nothing is written
//! on this machine. list and get refuse a destination. The typed commands
//! exist only remotely.

use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::cli::api::{ApiArgs, ApiMethod};
use crate::cli::dashboard_link::{DashboardLinkTls, GatewayArg};
use crate::cli::remote_config::{BackendsCommand, ConfigDestination, DiscoveryCommand};
use crate::commands::api::{ApiRequest, run_api_command, run_api_with, send_admin};
use crate::commands::cli_exit::{CliError, CliExit, emit};
use crate::commands::dashboard_link::{TOKEN_ENV, dashboard_link_base};
use crate::gateway::ui::backend_ops::{CREDENTIAL_IN_ARGV, credential_refusals};

/// What the remote form refuses, each before any request is made.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    /// `--force` or `--keep-as-text` with a destination.
    LocalWriterFlag,
    /// `--command` with `--url` on a remote add.
    CommandAndUrl,
    /// `--config` or `MCP_GATEWAY_CONFIG` with a destination.
    ExplicitConfig,
    /// `list` or `get` with a destination.
    ReadsLocalOnly,
    /// `--local` with a typed `--gateway`.
    LocalAndGateway,
    /// Both `--env-file -` and `--allowed-tools-file -`.
    StdinTwice,
    /// `backends update` with no field.
    NothingToChange,
    /// A typed command without a destination.
    NeedsGateway,
}

/// The one sentence each refusal prints, naming what to do instead.
fn sentence(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::LocalWriterFlag => {
            "A gateway writes its own config: --force and --keep-as-text only shape a local write, so drop them or add --local"
        }
        Refusal::CommandAndUrl => "A backend has one transport: use --command or --url, not both",
        Refusal::ExplicitConfig => {
            "A command sent to a gateway takes no local --config or MCP_GATEWAY_CONFIG; drop it, or add --local to change that file"
        }
        Refusal::ReadsLocalOnly => {
            "list and get read the local config file only: to read it anyway, add --local, or run mcp-gateway api GET /ui/api/config for the gateway's"
        }
        Refusal::LocalAndGateway => {
            "--local and --gateway cannot be used together: --local works on this machine's file, --gateway on a running gateway"
        }
        Refusal::StdinTwice => {
            "Only one of --env-file and --allowed-tools-file can read standard input; give the other a file"
        }
        Refusal::NothingToChange => {
            "backends update sends only the fields you name: give at least one field to update"
        }
        Refusal::NeedsGateway => {
            "backends and discovery act on a running gateway: give --gateway URL or set MCP_GATEWAY_URL"
        }
    }
}

/// Whether a config command works on the local file or on a gateway.
pub(crate) enum Mode {
    Local,
    Remote(String),
}

/// The mode, from the destination's presence alone and before any file is
/// read: never from a resolver whose answer without a destination is the
/// config's own address. `--local` wins over `MCP_GATEWAY_URL` but not over a
/// `--gateway` typed on the command line.
pub(crate) fn mode(destination: &ConfigDestination) -> Result<Mode, ExitCode> {
    if destination.local {
        if destination.gateway.is_some() && gateway_typed() {
            return Err(refuse(Refusal::LocalAndGateway));
        }
        return Ok(Mode::Local);
    }
    Ok(destination
        .gateway
        .clone()
        .map_or(Mode::Local, Mode::Remote))
}

/// Whether `--gateway` was typed, rather than filled in from
/// `MCP_GATEWAY_URL`: the parsed struct cannot tell, so the arguments are
/// matched once more for that value's source.
fn gateway_typed() -> bool {
    use clap::CommandFactory as _;
    let Ok(matches) = crate::cli::Cli::command().try_get_matches_from(std::env::args_os()) else {
        return false;
    };
    let mut level = &matches;
    loop {
        if level.try_contains_id("config_gateway").unwrap_or(false) {
            return level.value_source("config_gateway")
                == Some(clap::parser::ValueSource::CommandLine);
        }
        match level.subcommand() {
            Some((_, sub)) => level = sub,
            None => return false,
        }
    }
}

/// A usage refusal before any request: exit 2.
fn refuse(refusal: Refusal) -> ExitCode {
    usage_error(sentence(refusal))
}

fn usage_error(message: &str) -> ExitCode {
    let remedy = "Correct the command as the message says, then run it again.";
    emit(
        &CliError::new(CliExit::Usage, message, remedy).outcome(false, &[]),
        false,
        &[],
    )
}

/// `list` or `get` with a destination: they read only the local file.
pub(crate) fn read_local() -> ExitCode {
    refuse(Refusal::ReadsLocalOnly)
}

/// An explicit local config given with a destination.
pub(crate) fn explicit_config() -> ExitCode {
    refuse(Refusal::ExplicitConfig)
}

/// For add, remove and list --available: `Ok(None)` runs locally,
/// `Ok(Some(gateway))` remotely. An explicit `--config` (on the command line
/// or in `MCP_GATEWAY_CONFIG`) with a destination is refused, so a gateway is
/// never changed while a named file is silently ignored.
pub(crate) fn gateway_for(
    destination: &ConfigDestination,
    config_given: bool,
) -> Result<Option<String>, ExitCode> {
    match mode(destination)? {
        Mode::Local => Ok(None),
        Mode::Remote(_) if config_given => Err(explicit_config()),
        Mode::Remote(gateway) => Ok(Some(gateway)),
    }
}

/// The parts of `add` its remote form uses.
pub(crate) struct RemoteAdd<'a> {
    pub(crate) name: &'a str,
    /// `--command`, or the trailing `-- cmd args` already joined.
    pub(crate) command: Option<&'a str>,
    pub(crate) url: Option<&'a str>,
    pub(crate) description: Option<&'a str>,
    pub(crate) env_vars: &'a [String],
    pub(crate) env_file: Option<&'a std::path::Path>,
    /// `--force` or `--keep-as-text` was given.
    pub(crate) local_writer_flags: bool,
}

/// `add` with a destination: the UI's add request, with the UI's two body
/// shapes (a command or URL, else the gateway's own registry entry by name).
pub(crate) async fn add(add: RemoteAdd<'_>, gateway: String) -> ExitCode {
    if add.local_writer_flags {
        return refuse(Refusal::LocalWriterFlag);
    }
    if add.command.is_some() && add.url.is_some() {
        return refuse(Refusal::CommandAndUrl);
    }
    let env_file = match add.env_file.map(super::read_env_file).transpose() {
        Ok(bytes) => bytes,
        Err(message) => return usage_error(&message),
    };
    let env = match super::env_inputs(add.env_vars, env_file.as_deref(), |name| {
        std::env::var(name).ok()
    }) {
        Ok(env) => env,
        Err(message) => return usage_error(&message),
    };
    // The detector local add and the UI use, before any connection.
    if let Some((_, field)) = credential_refusals(add.command, add.url).first() {
        return usage_error(&format!(
            "--{field} {CREDENTIAL_IN_ARGV}; pass the secret by name with -e or --env-file instead"
        ));
    }
    let mut body = serde_json::Map::new();
    body.insert("name".into(), json!(add.name));
    match (add.command, add.url) {
        (Some(command), _) => body.insert("command".into(), json!(command)),
        (None, Some(url)) => body.insert("url".into(), json!(url)),
        (None, None) => body.insert("registry".into(), json!(add.name)),
    };
    if !env.is_empty() {
        body.insert("env".into(), json!(env));
    }
    if let Some(description) = add.description {
        body.insert("description".into(), json!(description));
    }
    send(
        ApiMethod::Post,
        "/ui/api/backends".into(),
        Some(Value::Object(body)),
        gateway,
    )
    .await
}

/// `remove` with a destination: the UI's delete; a 200 note prints as given.
pub(crate) async fn remove(name: &str, force: bool, gateway: String) -> ExitCode {
    if force {
        return refuse(Refusal::LocalWriterFlag);
    }
    send(
        ApiMethod::Delete,
        format!("/ui/api/backends/{name}"),
        None,
        gateway,
    )
    .await
}

/// `list --available` with a destination: the gateway's registry, not ours.
pub(crate) async fn list_available(gateway: String) -> ExitCode {
    send(ApiMethod::Get, "/ui/api/registry".into(), None, gateway).await
}

/// One request through `api`'s own path, its answer printed as `api` prints it.
async fn send(method: ApiMethod, path: String, body: Option<Value>, gateway: String) -> ExitCode {
    run_api_command(api_args(method, path, body, gateway), no_config, None, None).await
}

fn api_args(method: ApiMethod, path: String, body: Option<Value>, gateway: String) -> ApiArgs {
    ApiArgs {
        method,
        path,
        data: body.map(|body| body.to_string()),
        if_match: None,
        limit: None,
        gateway: GatewayArg { url: Some(gateway) },
        json: false,
        tls: DashboardLinkTls::default(),
    }
}

/// A destination is always given here, so no config is ever asked for.
fn no_config() -> Result<crate::config::Config, String> {
    Err("a remote config command reads no local config".to_string())
}

/// A typed command's gateway: these commands have no local form.
fn typed_gateway(destination: &ConfigDestination) -> Result<String, ExitCode> {
    match (&destination.gateway, destination.local) {
        (Some(url), false) => Ok(url.clone()),
        _ => Err(refuse(Refusal::NeedsGateway)),
    }
}

/// `mcp-gateway backends update|revive`.
pub(crate) async fn backends(command: BackendsCommand) -> ExitCode {
    match command {
        BackendsCommand::Update {
            name,
            command,
            url,
            description,
            env_vars,
            env_file,
            enabled,
            stop_when_idle_for_secs,
            allowed_tools_file,
            clear_allowed_tools,
            destination,
        } => {
            let gateway = match typed_gateway(&destination) {
                Ok(gateway) => gateway,
                Err(code) => return code,
            };
            let stdin = std::path::Path::new("-");
            if env_file.as_deref() == Some(stdin) && allowed_tools_file.as_deref() == Some(stdin) {
                return refuse(Refusal::StdinTwice);
            }
            // Only the fields given: an absent one keeps the gateway's value.
            let mut body = serde_json::Map::new();
            for (field, value) in [
                ("command", command),
                ("url", url),
                ("description", description),
            ] {
                if let Some(value) = value {
                    body.insert(field.into(), json!(value));
                }
            }
            if !env_vars.is_empty() || env_file.is_some() {
                let bytes = match env_file.as_deref().map(super::read_env_file).transpose() {
                    Ok(bytes) => bytes,
                    Err(message) => return usage_error(&message),
                };
                match super::env_inputs(&env_vars, bytes.as_deref(), |n| std::env::var(n).ok()) {
                    Ok(env) => body.insert("env".into(), json!(env)),
                    Err(message) => return usage_error(&message),
                };
            }
            if let Some(enabled) = enabled {
                body.insert("enabled".into(), json!(enabled));
            }
            if let Some(secs) = stop_when_idle_for_secs {
                body.insert("stop_when_idle_for_secs".into(), json!(secs));
            }
            if clear_allowed_tools {
                body.insert("allowed_tools".into(), Value::Null);
            } else if let Some(path) = allowed_tools_file {
                match tool_list(&path) {
                    Ok(list) => body.insert("allowed_tools".into(), list),
                    Err(message) => return usage_error(&message),
                };
            }
            if body.is_empty() {
                return refuse(Refusal::NothingToChange);
            }
            let path = format!("/ui/api/backends/{name}");
            send(ApiMethod::Patch, path, Some(Value::Object(body)), gateway).await
        }
        BackendsCommand::Revive { name, destination } => match typed_gateway(&destination) {
            Ok(gateway) => {
                let path = format!("/ui/api/backends/{name}/revive");
                judged(
                    api_args(ApiMethod::Post, path, None, gateway),
                    Judge::Revive,
                )
                .await
            }
            Err(code) => code,
        },
    }
}

/// `--allowed-tools-file`: a JSON array of tool names, from FILE or stdin.
fn tool_list(path: &std::path::Path) -> Result<Value, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let read = if path == std::path::Path::new("-") {
        std::io::stdin().take(64 * 1024 + 1).read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(64 * 1024 + 1).read_to_end(&mut bytes))
    };
    read.map_err(|e| format!("--allowed-tools-file {}: {e}", path.display()))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(list @ Value::Array(_)) if bytes.len() <= 64 * 1024 => Ok(list),
        _ => {
            Err("--allowed-tools-file must hold a JSON array of tool names (at most 64 KiB)".into())
        }
    }
}

/// `mcp-gateway discovery adopt`: the find and the listing's revision, as given.
pub(crate) async fn discovery(command: DiscoveryCommand) -> ExitCode {
    let DiscoveryCommand::Adopt {
        find_id,
        revision,
        destination,
    } = command;
    match typed_gateway(&destination) {
        Ok(gateway) => {
            let body = json!({ "find_id": find_id, "revision": revision });
            let args = api_args(
                ApiMethod::Post,
                "/ui/api/discovery/adopt".into(),
                Some(body),
                gateway,
            );
            judged(args, Judge::Adopt).await
        }
        Err(code) => code,
    }
}

/// What a typed command checks in the answer beyond `api`'s own reading.
#[derive(Clone, Copy)]
enum Judge {
    /// A 200 that did not revive, or did not rebuild the transport, exits 6.
    Revive,
    /// A stale revision names the current one and says what to do instead.
    Adopt,
}

/// `api`'s request and outcome, with the answer kept so the typed command can
/// judge it; otherwise the outcome prints exactly as `api` prints it.
async fn judged(args: ApiArgs, judge: Judge) -> ExitCode {
    let resolved = dashboard_link_base(
        args.gateway.url.clone(),
        args.tls.clone(),
        no_config,
        None,
        None,
    );
    let (base, tls) = match resolved {
        Ok(resolved) => resolved,
        Err(message) => return usage_error(&message),
    };
    let token = std::env::var(TOKEN_ENV).ok();
    let seen: Arc<Mutex<Option<(reqwest::StatusCode, Vec<u8>)>>> = Arc::default();
    let kept = Arc::clone(&seen);
    let lookup = |name: &str| {
        if name == TOKEN_ENV {
            token.clone()
        } else {
            None
        }
    };
    let keep_answer = |request: ApiRequest| async move {
        let answer = send_admin(request).await;
        if let Ok(response) = &answer {
            *kept.lock().expect("the kept answer") = Some((response.status, response.body.clone()));
        }
        answer
    };
    let outcome = run_api_with(&args, &base, &tls, lookup, || Ok(Vec::new()), keep_answer).await;
    let answer = seen.lock().expect("the kept answer").take();
    let outcome = match (judge, answer) {
        (Judge::Revive, Some((status, body))) if status.is_success() && !revived(&body) => {
            outcome.judged_gateway_failure()
        }
        (Judge::Adopt, Some((status, body))) if status == reqwest::StatusCode::CONFLICT => {
            match stale_revision(&body) {
                Some(current) => CliError::new(
                    CliExit::Gateway,
                    format!("the find's revision is stale; the current revision is {current}"),
                    adopt_remedy(),
                )
                .outcome(false, &[]),
                None => outcome,
            }
        }
        _ => outcome,
    };
    let secret = token.unwrap_or_default();
    emit(&outcome, false, &[secret.as_str()])
}

/// A revive counts only when the backend came back with its transport rebuilt.
fn revived(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|answer| {
        answer["status"] == "revived" && answer["transport_rebuilt"] == Value::Bool(true)
    })
}

/// The current revision a stale adopt answer names.
fn stale_revision(body: &[u8]) -> Option<String> {
    let answer: Value = serde_json::from_slice(body).ok()?;
    if answer["error"] != "stale" {
        return None;
    }
    answer["current"].as_str().map(str::to_owned)
}

/// What a stale adopt says to do: fetch a fresh listing, never a silent refresh.
fn adopt_remedy() -> String {
    "The listing has moved on: list the finds again (mcp-gateway api GET /ui/api/discovery) and adopt by its current revision.".to_string()
}
