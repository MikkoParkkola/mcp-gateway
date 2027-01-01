// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The shared send of the typed administration commands: one request through
//! api's validation and transport, its env and YAML inputs, and the check
//! each command applies to a success.

use std::future::Future;

use mcp_gateway::cli::api::ApiArgs;
use mcp_gateway::cli::dashboard_link::GatewayArg;
use serde_json::{Value, json};

use super::api::{ApiRequest, NonJsonBody, run_api_redacting};
use super::cli_exit::{CliError, CliExit, CliOutcome};
use super::dashboard_link::{AdminCallError, AdminResponse, LinkTls};
use super::remote_admin::{After, Call, EnvInputs, EnvValues, SNAPSHOT_NOTE, Yaml, put};
// Only the parity-row helper below resolves a destination and sends for itself.
#[cfg(test)]
use super::{
    add_remove::{env_values, read_env_file},
    dashboard_link::{TOKEN_ENV, admin_call_url, dashboard_link_base},
    remote_admin::{Route, route},
};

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
                    let body = serde_json::from_slice::<Value>(&response.body).ok();
                    *seen_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some((response.status, body));
                }
                reply
            }
        },
    )
    .await;
    let (status, body) = seen
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unzip();
    if call.after == After::Import && status == Some(reqwest::StatusCode::NOT_FOUND) {
        return outcome.with_remedy(super::remote_import::TOO_OLD, &[]);
    }
    checked(outcome, call.after, body.flatten().as_ref())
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
        After::Import if body.is_some_and(super::remote_import::gave_no_tool) => {
            outcome.amend_success(super::remote_import::NO_TOOL_NOTE, CliExit::LocalFailure)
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
