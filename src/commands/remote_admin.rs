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
use mcp_gateway::cli::remote_admin::RemoteArgs;
use serde_json::{Value, json};

use super::api::{ApiRequest, run_api_with};
use super::cli_exit::{CliError, CliExit, CliOutcome};
use super::dashboard_link::{
    AdminCallError, AdminResponse, LinkTls, TOKEN_ENV, admin_call_url, dashboard_link_base,
};
use crate::cli::Command;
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
}

/// Where a parsed command runs.
#[derive(Debug)]
pub(crate) enum Route<'a> {
    /// Today's local behaviour, unchanged.
    Local,
    /// One request to the gateway `remote` names.
    Remote(Call, &'a RemoteArgs),
    /// Refused before any read, write or request: the command's leaf path
    /// (for its `--help` remedy) and the message.
    Refused(&'static str, String),
}

/// Where `command` runs: remote when a gateway destination is set (always for
/// the gateway-only commands), local otherwise. Decides from the arguments
/// alone: nothing is read, written or sent.
pub(crate) fn route(command: Option<&Command>) -> Route<'_> {
    use mcp_gateway::cli::remote_admin::{
        BackendsCommand, ConfigCommand, DiscoveryCommand, RegistryCommand,
    };
    let remote_of = |remote: &RemoteArgs, local: bool| !local && remote.gateway.is_some();
    let Some(command) = command else {
        return Route::Local;
    };
    let (call, remote) = match command {
        Command::Add {
            name,
            command,
            url,
            description,
            env_vars,
            env_file,
            keep_as_text,
            force,
            trailing_command,
            remote,
            local,
        } => {
            if !remote_of(remote, *local) {
                return Route::Local;
            }
            if !env_vars.is_empty() || env_file.is_some() || !keep_as_text.is_empty() || *force {
                return Route::Refused(
                    "add",
                    "with a gateway destination, add takes no -e, --env-file, --keep-as-text \
                     and no --force"
                        .to_owned(),
                );
            }
            let command = if trailing_command.is_empty() {
                command.clone()
            } else {
                Some(trailing_command.join(" "))
            };
            let mut body = json!({ "name": name });
            put(&mut body, "command", command.map(Value::from));
            put(&mut body, "url", url.clone().map(Value::from));
            put(&mut body, "description", description.clone().map(Value::from));
            (call(ApiMethod::Post, routes::UI_BACKENDS.to_owned(), Some(body)), remote)
        }
        Command::Remove {
            name,
            force,
            yes,
            remote,
            local,
        } => {
            if !remote_of(remote, *local) {
                return Route::Local;
            }
            if *force {
                return Route::Refused(
                    "remove",
                    "with a gateway destination, remove takes no --force".to_owned(),
                );
            }
            let mut call = call(ApiMethod::Delete, named(routes::UI_BACKEND, name), None);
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
        Command::Backends(BackendsCommand::Update {
            name,
            command,
            url,
            description,
            enabled,
            stop_when_idle_for_secs,
            allowed_tools,
            unset,
            remote,
        }) => {
            let mut body = json!({});
            put(&mut body, "command", command.clone().map(Value::from));
            put(&mut body, "url", url.clone().map(Value::from));
            put(&mut body, "description", description.clone().map(Value::from));
            put(&mut body, "enabled", enabled.map(Value::from));
            put(
                &mut body,
                "stop_when_idle_for_secs",
                stop_when_idle_for_secs.map(Value::from),
            );
            put(&mut body, "allowed_tools", allowed_tools.clone().map(Value::from));
            // Each field `--unset` names goes as null: the route's "clear it".
            for field in unset {
                let mcp_gateway::cli::remote_admin::UnsetField::AllowedTools = field;
                put(&mut body, "allowed_tools", Some(Value::Null));
            }
            (
                call(ApiMethod::Patch, named(routes::UI_BACKEND, name), Some(body)),
                remote,
            )
        }
        Command::Backends(BackendsCommand::Revive { name, remote }) => {
            let mut call = call(ApiMethod::Post, named(routes::UI_BACKEND_REVIVE, name), None);
            call.after = After::Revive;
            (call, remote)
        }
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
            (call(ApiMethod::Get, path, None), remote)
        }
        Command::Discovery(DiscoveryCommand::List { remote, .. }) => (
            call(ApiMethod::Get, routes::UI_DISCOVERY.to_owned(), None),
            remote,
        ),
        // The revision goes as given: a stale one is the gateway's refusal to
        // show, never a reason to list again and resend.
        Command::Discovery(DiscoveryCommand::Adopt {
            find_id,
            revision,
            remote,
            ..
        }) => (
            call(
                ApiMethod::Post,
                routes::UI_DISCOVERY_ADOPT.to_owned(),
                Some(json!({ "find_id": find_id, "revision": revision })),
            ),
            remote,
        ),
        Command::Config(ConfigCommand::Show { remote }) => {
            let mut call = call(ApiMethod::Get, routes::UI_CONFIG.to_owned(), None);
            call.after = After::Snapshot;
            (call, remote)
        }
        Command::Config(ConfigCommand::Reload { remote }) => (
            call(ApiMethod::Post, routes::UI_RELOAD.to_owned(), None),
            remote,
        ),
        _ => return Route::Local,
    };
    Route::Remote(call, remote)
}

/// The refusal of a local-only read given a gateway destination.
const LOCAL_READ_ONLY: &str = "{} reads the local config file and takes no gateway destination; \
     send `mcp-gateway api GET /ui/api/backends` to read the gateway's backends";

fn call(method: ApiMethod, path: String, body: Option<Value>) -> Call {
    Call {
        method,
        path,
        body,
        after: After::Plain,
        json: false,
        ask: None,
    }
}

/// Set `key` on the JSON object `body` when `value` is given; an absent flag
/// leaves the field out, so the route keeps what is there.
fn put(body: &mut Value, key: &str, value: Option<Value>) {
    if let (Some(value), Some(object)) = (value, body.as_object_mut()) {
        object.insert(key.to_owned(), value);
    }
}

/// `route` with its `{name}` segment set to `name`, percent-encoded as one
/// path segment: a `/` or `?` in a name cannot move the request elsewhere
/// (api refuses an encoded separator before sending).
fn named(route: &str, name: &str) -> String {
    let mut url = reqwest::Url::parse("http://segment.invalid/").expect("a fixed URL parses");
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.push(name);
    }
    route.replace("{name}", url.path().trim_start_matches('/'))
}

/// The stderr line `config show` adds: the body is not gateway.yaml text.
pub(crate) const SNAPSHOT_NOTE: &str =
    "config show: a sanitized snapshot of the running gateway's config, not gateway.yaml text.\n";

/// Send `call` through api's validation and `send`, once, and apply its check.
pub(crate) async fn run_with<F, Fut>(
    call: &Call,
    base: &str,
    tls: &LinkTls,
    lookup: impl Fn(&str) -> Option<String>,
    send: F,
) -> CliOutcome
where
    F: FnOnce(ApiRequest) -> Fut,
    Fut: Future<Output = Result<AdminResponse, AdminCallError>>,
{
    let args = ApiArgs {
        method: call.method.clone(),
        path: call.path.clone(),
        data: call.body.as_ref().map(Value::to_string),
        if_match: None,
        limit: None,
        gateway: GatewayArg::default(),
        json: call.json,
        tls: mcp_gateway::cli::dashboard_link::DashboardLinkTls::default(),
    };
    let seen = std::sync::Mutex::new(None);
    let seen_ref = &seen;
    let outcome = run_api_with(
        &args,
        base,
        tls,
        lookup,
        || Err("no stdin".to_owned()),
        |request| {
            let reply = send(request);
            async move {
                let reply = reply.await;
                if let Ok(response) = &reply {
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
        After::Snapshot => outcome.amend_success(SNAPSHOT_NOTE, CliExit::Ok),
        After::Plain | After::Revive => outcome,
    }
}

/// The stderr line of a revive the gateway answered without rebuilding.
const NOT_REVIVED_NOTE: &str =
    "backends revive: the gateway did not rebuild the backend's transport.\n";

/// The production send: resolve the destination as api does, then
/// [`run_with`] on the shared transport.
pub(crate) async fn run(
    call: Call,
    remote: &RemoteArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
) -> ExitCode {
    let token = std::env::var(TOKEN_ENV).ok();
    let redaction = token.clone().unwrap_or_default();
    if let Some(question) = &call.ask
        && let Some(stop) = super::confirm::confirm(question, super::confirm::Consent::Ask)
    {
        return stop;
    }
    let outcome = match dashboard_link_base(
        remote.gateway.clone(),
        remote.tls.clone(),
        load,
        port_override,
        host_override,
    ) {
        Ok((base, tls)) => {
            run_with(
                &call,
                &base,
                &tls,
                |name| (name == TOKEN_ENV).then(|| token.clone()).flatten(),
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
