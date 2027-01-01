// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap import` and `backends preview` against a gateway: the web UI's own
//! requests, each sent once. An import by URL carries the digest its preview
//! returned, exactly as given; nothing is ever written on this host.

use std::future::Future;

use serde_json::{Value, json};

use mcp_gateway::cli::api::{ApiArgs, ApiMethod};
use mcp_gateway::cli::dashboard_link::GatewayArg;
use mcp_gateway::cli::remote_admin::BackendsCommand;

use super::api::{ApiRequest, NonJsonBody, run_api_redacting};
use super::cli_exit::{CliError, CliExit, CliOutcome};
use super::confirm::Answer;
use super::dashboard_link::{AdminCallError, AdminResponse, LinkTls};
use super::remote_admin::{After, Call, Route, call, put, remote_of};
use crate::cli::CapCommand;
use crate::gateway::routes;

/// The refusal of a remote import by URL that names no digest.
const DIGEST_NEEDED: &str =
    "a remote import by URL needs --digest from a prior cap import --preview";

/// The stderr line of an import the gateway answered 200 with errors inside.
pub(crate) const IMPORT_ERRORS_NOTE: &str =
    "cap import: the gateway reported errors for some tools; see the body.\n";

/// What a 404 means here. The older address is never tried instead: such a
/// gateway would switch every tool on.
pub(crate) const TOO_OLD: &str = "This gateway is too old for --access, or its address is wrong. \
     Nothing was imported.";

/// `cap import`: the gateway's import or its preview, or the local path.
/// Decides from the arguments alone: nothing is read, written or sent.
pub(crate) fn import_route(cmd: &CapCommand) -> Route<'_> {
    let CapCommand::Import {
        spec,
        output,
        prefix,
        auth_key,
        preview,
        digest,
        file,
        select,
        yes,
        remote,
        local,
        access,
    } = cmd
    else {
        return Route::Local;
    };
    // A form that needs a gateway, given none: it may still go to the saved
    // login's gateway, which only the send can see; this is its refusal when
    // there is none.
    let mut without_destination = None;
    if !remote_of(remote, *local) {
        let flag = if digest.is_some() {
            "--digest"
        } else if *preview {
            "--preview"
        } else if file.is_some() {
            "--file"
        } else if select.is_some() {
            "--select"
        } else {
            return Route::Local;
        };
        let message = format!("{flag} needs a gateway destination; a local import takes none");
        if *local {
            return Route::Refused("cap import", message);
        }
        without_destination = Some(message);
    }
    if prefix.is_some() || auth_key.is_some() {
        return Route::Refused(
            "cap import",
            "with a gateway destination, cap import takes no --prefix and no --auth-key".to_owned(),
        );
    }
    if digest.is_some() && (*preview || file.is_some()) {
        return Route::Refused(
            "cap import",
            "--digest goes only with a remote import by URL, not with --preview or --file"
                .to_owned(),
        );
    }
    if *preview && select.is_some() {
        return Route::Refused(
            "cap import",
            "--select applies to the import, not to --preview".to_owned(),
        );
    }
    if output.as_path() != std::path::Path::new("capabilities") {
        return Route::Refused(
            "cap import",
            "with a gateway destination, cap import writes nothing here and takes no --output"
                .to_owned(),
        );
    }
    let mut body = json!({});
    if let Some(spec) = spec {
        put(&mut body, "url", Some(Value::from(spec.to_string_lossy())));
    }
    if *preview {
        let mut call = call(
            ApiMethod::Post,
            routes::UI_IMPORT_PREVIEW.to_owned(),
            Some(body),
        );
        call.spec_file.clone_from(file);
        call.yes = *yes;
        call.without_destination = without_destination;
        return Route::Remote(Box::new(call), remote);
    }
    if spec.is_some() {
        let Some(digest) = digest else {
            return Route::Refused("cap import", DIGEST_NEEDED.to_owned());
        };
        put(&mut body, "digest", Some(Value::from(digest.as_str())));
    }
    put(&mut body, "selected_tools", select.clone().map(Value::from));
    // Always said, and at an address a gateway without the setting lacks.
    put(&mut body, "access", Some(Value::from(access.value())));
    let mut call = call(ApiMethod::Post, routes::UI_IMPORTS.to_owned(), Some(body));
    call.spec_file.clone_from(file);
    call.after = After::Import;
    call.yes = *yes;
    call.without_destination = without_destination;
    Route::Remote(Box::new(call), remote)
}

/// `body` with the spec text of `file` (`-` reads standard input) as `spec`.
pub(crate) fn with_spec(
    body: Option<Value>,
    file: &str,
    stdin: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Value, CliError> {
    let source = if file == "-" {
        "-".to_owned()
    } else {
        format!("@{file}")
    };
    let bytes = super::api::read_data(Some(&source), stdin)?.unwrap_or_default();
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::new(
            CliExit::Usage,
            "The spec is not UTF-8 text.",
            "Save the file as UTF-8, then retry.",
        )
    })?;
    let mut body = body.unwrap_or_else(|| json!({}));
    put(&mut body, "spec", Some(Value::from(text)));
    Ok(body)
}

/// Whether a 200 import answer holds errors: its status and body stay as sent,
/// and the command exits nonzero.
pub(crate) fn has_errors(body: &Value) -> bool {
    body["errors"]
        .as_array()
        .is_some_and(|errors| !errors.is_empty())
}

/// The stderr line of an import that left every operation out.
pub(crate) const NO_TOOL_NOTE: &str =
    "cap import: no operation of this document gave a tool; see not_imported in the body.\n";

/// Whether an import gave no tool and says what it left out, which fails on
/// this machine too. A choice of tools that were not there is none of that.
pub(crate) fn gave_no_tool(body: &Value) -> bool {
    let none = |field: &str| body[field].as_array().is_some_and(Vec::is_empty);
    none("imported") && none("skipped") && body.get("not_imported").is_some()
}

/// `backends preview`: the describe request, whose answer says what a run
/// would do and carries the confirmation that admits it.
pub(crate) fn preview_route(cmd: &BackendsCommand) -> Route<'_> {
    let BackendsCommand::Preview {
        name,
        command,
        url,
        description,
        yes,
        remote,
    } = cmd
    else {
        return Route::Local;
    };
    let mut body = json!({ "name": name });
    put(&mut body, "command", command.clone().map(Value::from));
    put(&mut body, "url", url.clone().map(Value::from));
    put(
        &mut body,
        "description",
        description.clone().map(Value::from),
    );
    let mut call = call(ApiMethod::Post, routes::UI_PREVIEWS.to_owned(), Some(body));
    call.after = After::Describe;
    call.ask = (!yes).then(|| "Run this preview?".to_owned());
    call.yes = *yes;
    Route::Remote(Box::new(call), remote)
}

/// One request through api's validation and `send`; with the status and body
/// of the answer, if one came.
async fn step<F, Fut>(
    call: &Call,
    base: &str,
    tls: &LinkTls,
    lookup: &impl Fn(&str) -> Option<String>,
    body: &Value,
    send: &mut F,
) -> (CliOutcome, Option<(bool, Value)>)
where
    F: FnMut(ApiRequest) -> Fut,
    Fut: Future<Output = Result<AdminResponse, AdminCallError>>,
{
    let args = ApiArgs {
        method: call.method.clone(),
        path: call.path.clone(),
        data: Some(body.to_string()),
        if_match: None,
        limit: None,
        gateway: GatewayArg::default(),
        json: call.json,
        tls: mcp_gateway::cli::dashboard_link::DashboardLinkTls::default(),
    };
    let seen = std::sync::Mutex::new(None);
    let seen_ref = &seen;
    let outcome = run_api_redacting(
        &args,
        base,
        tls,
        lookup,
        || Err("backends preview takes no standard input".to_owned()),
        &[],
        NonJsonBody::Noted,
        |request| {
            let reply = send(request);
            async move {
                let reply = reply.await;
                if let Ok(response) = &reply {
                    *seen_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
                        response.status.is_success(),
                        serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null),
                    ));
                }
                reply
            }
        },
    )
    .await;
    let answered = seen
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (outcome, answered)
}

/// The two steps of a server preview, each sent once: describe, then, once
/// `ask` says go, the same body with the confirmation the describe returned.
/// A refused describe, a declined question and a lost answer all stop here.
pub(crate) async fn run_preview_with<F, Fut>(
    call: &Call,
    base: &str,
    tls: &LinkTls,
    lookup: impl Fn(&str) -> Option<String>,
    ask: impl FnOnce(&str) -> Answer,
    mut send: F,
) -> CliOutcome
where
    F: FnMut(ApiRequest) -> Fut,
    Fut: Future<Output = Result<AdminResponse, AdminCallError>>,
{
    let body = call.body.clone().unwrap_or_else(|| json!({}));
    let (first, answered) = step(call, base, tls, &lookup, &body, &mut send).await;
    let Some((true, described)) = answered else {
        return first;
    };
    let (Some(confirm), false) = (
        described["confirm"].as_str(),
        described["preview"].is_null(),
    ) else {
        return CliError::new(
            CliExit::Gateway,
            "the gateway's answer to the preview names no confirmation or no description of the run",
            "Nothing was run; this command will not ask about a preview it cannot show.",
        )
        .outcome(call.json, &[]);
    };
    let question = format!("{}\nRun this preview?", described["preview"]);
    match ask(&question) {
        Answer::Proceed => {}
        Answer::Declined => {
            return CliError::new(
                CliExit::Declined,
                "The preview was not run.",
                "Nothing was changed.",
            )
            .outcome(call.json, &[]);
        }
        Answer::NoTerminal => {
            return CliError::new(
                CliExit::Usage,
                "this command asks \"Run this preview?\" and stdin is not a terminal",
                "Pass --yes to proceed.",
            )
            .outcome(call.json, &[]);
        }
    }
    let mut confirmed = body;
    put(&mut confirmed, "confirm", Some(Value::from(confirm)));
    step(call, base, tls, &lookup, &confirmed, &mut send)
        .await
        .0
}

/// [`run_preview_with`] on the production send. The question is asked between
/// the two requests; a stop it causes (declined, or no terminal) is that exit,
/// as `remove`'s is. `--yes` is a call without a question.
pub(crate) async fn run_preview(
    call: &Call,
    base: &str,
    tls: &LinkTls,
    token: Option<&str>,
) -> Result<CliOutcome, std::process::ExitCode> {
    let stop = std::cell::Cell::new(None);
    let outcome = run_preview_with(
        call,
        base,
        tls,
        |name| {
            (name == super::dashboard_link::TOKEN_ENV)
                .then(|| token.map(str::to_owned))
                .flatten()
        },
        |question| {
            let stopped = call
                .ask
                .is_some()
                .then(|| super::confirm::confirm(question, super::confirm::Consent::Ask))
                .flatten();
            stopped.map_or(Answer::Proceed, |code| {
                stop.set(Some(code));
                Answer::Declined
            })
        },
        |request| async move {
            super::dashboard_link::admin_call_url(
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
    .await;
    stop.take().map_or(Ok(outcome), Err)
}

/// `backends preview` as the router's parity rows run it: `argv` after
/// `mcp-gateway` (its `--gateway` included), the production send, the
/// question answered yes, `bearer` as the credential. With the outcome, the
/// raw status and body of the LAST answer the gateway sent: the confirmed
/// run's, or the describe's when the command stopped there.
#[cfg(test)]
pub(crate) async fn run_preview_for_tests(
    argv: &[&str],
    bearer: &str,
) -> (CliOutcome, Option<(u16, Vec<u8>)>) {
    use clap::Parser as _;
    let words = std::iter::once("mcp-gateway").chain(argv.iter().copied());
    let cli = crate::cli::Cli::try_parse_from(words)
        .unwrap_or_else(|e| panic!("{argv:?}: does not parse: {e}"));
    let Route::Remote(call, remote) = super::remote_admin::route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to the gateway");
    };
    let (base, tls) = super::dashboard_link::dashboard_link_base(
        remote.gateway.clone(),
        remote.tls.clone(),
        || Err("a parity row reads no config".to_owned()),
        None,
        None,
    )
    .unwrap_or_else(|e| panic!("{argv:?}: no destination: {e}"));
    let last = std::sync::Mutex::new(None);
    let last_ref = &last;
    let outcome = run_preview_with(
        &call,
        &base,
        &tls,
        |name| (name == super::dashboard_link::TOKEN_ENV).then(|| bearer.to_owned()),
        |_| Answer::Proceed,
        |request| async move {
            let reply = super::dashboard_link::admin_call_url(
                request.method,
                request.url,
                &request.token,
                &request.tls,
                request.body.as_ref(),
                request.if_match.as_ref(),
            )
            .await;
            if let Ok(response) = &reply {
                *last_ref.lock().expect("last") =
                    Some((response.status.as_u16(), response.body.clone()));
            }
            reply
        },
    )
    .await;
    (outcome, last.into_inner().expect("last"))
}
