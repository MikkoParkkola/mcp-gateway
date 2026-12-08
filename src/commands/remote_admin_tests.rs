// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Each typed administration command, given a gateway destination, sends the
//! one request the web UI sends for it, once; a lost answer to a change is
//! exit 8 with no second send; root list and get refuse a destination.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use clap::Parser;
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use super::add_remove::{EnvRefusal, env_values};
use super::cli_exit::{CliExit, CliOutcome};
use super::dashboard_link::{AdminBody, AdminCallError, AdminFailureKind, AdminResponse, LinkTls};
use super::remote_admin::{EnvInputs, Route, run_with};
use crate::cli::Cli;

const GW: &str = "http://127.0.0.1:9";

type Sent = Vec<(String, String, Option<Value>)>;

fn parse(argv: &[&str]) -> Cli {
    let mut full = vec!["mcp-gateway"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: does not parse: {e}"))
}

/// Run `argv` through the router and a scripted send answering `reply`.
async fn drive(
    argv: &[&str],
    reply: impl Fn() -> Result<AdminResponse, AdminCallError>,
) -> (Sent, CliOutcome) {
    drive_with(argv, GW, no_env, reply).await
}

/// What a resolver gives: the values, or why not.
type Values = Result<BTreeMap<String, String>, EnvRefusal>;

/// The env values of a command given none: a row that reaches this fails.
fn no_env(inputs: &EnvInputs) -> Values {
    panic!("no env inputs were given, yet {inputs:?} was resolved")
}

/// [`drive`] against `base`, resolving env inputs with `values`.
async fn drive_with(
    argv: &[&str],
    base: &str,
    values: impl FnOnce(&EnvInputs) -> Values,
    reply: impl Fn() -> Result<AdminResponse, AdminCallError>,
) -> (Sent, CliOutcome) {
    let cli = parse(argv);
    let Route::Remote(call, _) = super::remote_admin::route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to the gateway");
    };
    let sent = Mutex::new(Vec::new());
    let outcome = run_with(
        &call,
        base,
        &LinkTls::default(),
        |name| (name == super::dashboard_link::TOKEN_ENV).then(|| "row-credential".to_owned()),
        values,
        |request| {
            let body = request.body.as_ref().map(|body| match body {
                AdminBody::Json(value) => value.clone(),
                AdminBody::Yaml(_) => panic!("{argv:?}: sent YAML"),
            });
            let path = match request.url.query() {
                Some(query) => format!("{}?{query}", request.url.path()),
                None => request.url.path().to_owned(),
            };
            sent.lock()
                .expect("sent")
                .push((request.method.to_string(), path, body));
            let answer = reply();
            async move { answer }
        },
    )
    .await;
    (sent.into_inner().expect("sent"), outcome)
}

fn answer(status: StatusCode, body: &Value) -> AdminResponse {
    AdminResponse {
        status,
        headers: HeaderMap::new(),
        body: body.to_string().into_bytes(),
    }
}

fn lost() -> Result<AdminResponse, AdminCallError> {
    Err(AdminCallError {
        kind: AdminFailureKind::ResponseLost,
        detail: "connection reset".to_owned(),
        status: None,
        request_id: None,
    })
}

/// One command's argv and the request it must send: method, path, body.
type Row = (Vec<&'static str>, &'static str, &'static str, Option<Value>);

/// (argv, method, path, body) for every command in the acceptance list.
fn rows() -> Vec<Row> {
    let mut rows = backend_rows();
    rows.extend(update_rows());
    rows.extend(read_rows());
    rows
}

/// The rows of `add` and `remove`.
fn backend_rows() -> Vec<Row> {
    vec![
        (
            vec!["add", "tavily", "--gateway", GW],
            "POST",
            "/ui/api/backends",
            Some(json!({"name": "tavily"})),
        ),
        (
            vec![
                "add",
                "web",
                "--url",
                "https://mcp.example/mcp",
                "--description",
                "d",
                "--gateway",
                GW,
            ],
            "POST",
            "/ui/api/backends",
            Some(json!({"name": "web", "url": "https://mcp.example/mcp", "description": "d"})),
        ),
        (
            vec!["add", "local", "--gateway", GW, "--", "npx", "-y", "srv"],
            "POST",
            "/ui/api/backends",
            Some(json!({"name": "local", "command": "npx -y srv"})),
        ),
        (
            vec!["remove", "tavily", "--yes", "--gateway", GW],
            "DELETE",
            "/ui/api/backends/tavily",
            None,
        ),
    ]
}

/// The rows of `backends update` and `backends revive`.
fn update_rows() -> Vec<Row> {
    vec![
        (
            vec![
                "backends",
                "update",
                "tavily",
                "--enabled",
                "false",
                "--stop-when-idle-for-secs",
                "0",
                "--unset",
                "allowed-tools",
                "--gateway",
                GW,
            ],
            "PATCH",
            "/ui/api/backends/tavily",
            Some(json!({"enabled": false, "stop_when_idle_for_secs": 0, "allowed_tools": null})),
        ),
        (
            vec![
                "backends",
                "update",
                "tavily",
                "--command",
                "npx tavily",
                "--url",
                "https://t.example/mcp",
                "--description",
                "d",
                "--allowed-tools",
                "search,extract",
                "--gateway",
                GW,
            ],
            "PATCH",
            "/ui/api/backends/tavily",
            Some(json!({
                "command": "npx tavily",
                "url": "https://t.example/mcp",
                "description": "d",
                "allowed_tools": ["search", "extract"],
            })),
        ),
        (
            vec!["backends", "update", "tavily", "--gateway", GW],
            "PATCH",
            "/ui/api/backends/tavily",
            Some(json!({})),
        ),
        (
            vec![
                "backends",
                "update",
                "tavily",
                "--allowed-tools",
                "",
                "--gateway",
                GW,
            ],
            "PATCH",
            "/ui/api/backends/tavily",
            Some(json!({"allowed_tools": []})),
        ),
        (
            vec!["backends", "revive", "tavily", "--gateway", GW],
            "POST",
            "/ui/api/backends/tavily/revive",
            None,
        ),
    ]
}

/// The rows of the registry, discovery and config commands.
fn read_rows() -> Vec<Row> {
    vec![
        (
            vec!["list", "--available", "--gateway", GW],
            "GET",
            "/ui/api/registry",
            None,
        ),
        (
            vec!["registry", "search", "web search", "--gateway", GW],
            "GET",
            "/ui/api/registry/search?q=web+search",
            None,
        ),
        (
            vec!["registry", "search", "--gateway", GW],
            "GET",
            "/ui/api/registry/search",
            None,
        ),
        (
            vec!["discovery", "list", "--source", "gateway", "--gateway", GW],
            "GET",
            "/ui/api/discovery",
            None,
        ),
        (
            vec![
                "discovery",
                "adopt",
                "find-1",
                "--source",
                "gateway",
                "--revision",
                "rev-7",
                "--gateway",
                GW,
            ],
            "POST",
            "/ui/api/discovery/adopt",
            Some(json!({"find_id": "find-1", "revision": "rev-7"})),
        ),
        (
            vec!["config", "show", "--gateway", GW],
            "GET",
            "/ui/api/config",
            None,
        ),
        (
            vec!["config", "reload", "--gateway", GW],
            "POST",
            "/ui/api/reload",
            None,
        ),
    ]
}

#[tokio::test]
async fn each_command_sends_the_ui_request_once() {
    let rows = rows();
    for (argv, method, path, body) in &rows {
        let (sent, outcome) = drive(argv, || Ok(answer(StatusCode::OK, &json!({})))).await;
        assert_eq!(
            sent,
            [((*method).to_owned(), (*path).to_owned(), body.clone())],
            "{argv:?}: must send that request once"
        );
        assert_eq!(outcome.exit(), CliExit::Ok, "{argv:?}: a 200 exits 0");
    }
    assert!(rows.len() >= 14, "premise: every command has a row");
}

#[tokio::test]
async fn a_lost_answer_to_a_change_is_uncertain_and_never_resent() {
    let mut changes = 0;
    for (argv, method, ..) in rows() {
        if method == "GET" {
            continue;
        }
        changes += 1;
        let (sent, outcome) = drive(&argv, lost).await;
        assert_eq!(sent.len(), 1, "{argv:?}: one send, no retry");
        assert_eq!(
            outcome.exit(),
            CliExit::UncertainOutcome,
            "{argv:?}: a lost answer is exit 8"
        );
    }
    assert!(
        changes >= 8,
        "premise: the changes were driven, saw {changes}"
    );
}

#[tokio::test]
async fn the_gateway_refusal_is_kept() {
    let refusal = json!({"error": "Backend 'nope' not found"});
    let (sent, outcome) = drive(&["remove", "nope", "--yes", "--gateway", GW], || {
        Ok(answer(StatusCode::NOT_FOUND, &refusal))
    })
    .await;
    assert_eq!(sent.len(), 1);
    assert_eq!(outcome.exit(), CliExit::NotFound);
    assert!(outcome.stderr().contains("Backend 'nope' not found"));
}

#[tokio::test]
async fn remove_keeps_the_204_and_the_200_note() {
    let (_, empty) = drive(&["remove", "a", "--yes", "--gateway", GW], || {
        Ok(AdminResponse {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: Vec::new(),
        })
    })
    .await;
    assert_eq!(empty.exit(), CliExit::Ok);
    assert!(empty.stdout().is_empty(), "a 204 prints nothing");
    assert_eq!(empty.stderr(), "", "a 204 notes nothing");
    let note = json!({"note": "comment lines kept"});
    let (_, noted) = drive(&["remove", "a", "--yes", "--gateway", GW], || {
        Ok(answer(StatusCode::OK, &note))
    })
    .await;
    assert_eq!(noted.exit(), CliExit::Ok);
    let printed: Value = serde_json::from_slice(noted.stdout()).expect("json stdout");
    assert_eq!(printed, note, "the 200's note is printed as sent");
}

#[tokio::test]
async fn a_revive_that_did_not_rebuild_exits_6_with_its_body() {
    // Each failure signal on its own, then both.
    for body in [
        json!({"backend": "a", "status": "not_revived", "breaker_was_open": true, "transport_rebuilt": true}),
        json!({"backend": "a", "status": "revived", "breaker_was_open": false, "transport_rebuilt": false}),
        json!({"backend": "a", "status": "not_revived", "breaker_was_open": true, "transport_rebuilt": false}),
    ] {
        let (sent, outcome) = drive(&["backends", "revive", "a", "--gateway", GW], || {
            Ok(answer(StatusCode::OK, &body))
        })
        .await;
        assert_eq!(sent.len(), 1);
        assert_eq!(outcome.exit(), CliExit::Gateway, "{body}: exit 6");
        let printed: Value = serde_json::from_slice(outcome.stdout()).expect("json stdout");
        assert_eq!(printed, body, "the body is kept");
    }
    let revived = json!({"backend": "a", "status": "revived", "breaker_was_open": true, "transport_rebuilt": true});
    let (_, outcome) = drive(&["backends", "revive", "a", "--gateway", GW], || {
        Ok(answer(StatusCode::OK, &revived))
    })
    .await;
    assert_eq!(outcome.exit(), CliExit::Ok);
}

#[tokio::test]
async fn config_show_says_it_is_a_snapshot() {
    let (_, outcome) = drive(&["config", "show", "--gateway", GW], || {
        Ok(answer(StatusCode::OK, &json!({"backends": {}})))
    })
    .await;
    assert_eq!(outcome.exit(), CliExit::Ok);
    assert!(
        outcome.stderr().contains("sanitized snapshot")
            && outcome.stderr().contains("not gateway.yaml"),
        "stderr: {}",
        outcome.stderr()
    );
}

#[tokio::test]
async fn a_name_stays_one_path_segment() {
    // Unencoded, `?` and `#` would end the path: the request would go to
    // another backend's route with the rest as a query or fragment.
    for (name, path) in [
        ("a?x=1", "/ui/api/backends/a%3Fx=1/revive"),
        ("a#b", "/ui/api/backends/a%23b/revive"),
        ("a b", "/ui/api/backends/a%20b/revive"),
    ] {
        let revived = json!({"status": "revived", "transport_rebuilt": true});
        let (sent, outcome) = drive(&["backends", "revive", name, "--gateway", GW], || {
            Ok(answer(StatusCode::OK, &revived))
        })
        .await;
        assert_eq!(
            sent,
            [("POST".to_owned(), path.to_owned(), None)],
            "{name:?}: one request, its name one segment"
        );
        assert_eq!(outcome.exit(), CliExit::Ok);
    }
}

#[tokio::test]
async fn a_name_that_would_leave_its_segment_is_refused_unsent() {
    let (sent, outcome) = drive(
        &["backends", "revive", "a/../../keys", "--gateway", GW],
        || Ok(answer(StatusCode::OK, &json!({}))),
    )
    .await;
    assert!(sent.is_empty(), "nothing is sent: {sent:?}");
    assert_eq!(outcome.exit(), CliExit::Usage);
}

/// An empty, `.` or `..` name would be dropped or resolved by URL rules, so
/// the request would reach the collection or its parent: refused unsent.
#[test]
fn a_name_that_is_no_segment_is_refused() {
    for name in ["", ".", ".."] {
        for argv in [
            vec!["remove", name, "--yes", "--gateway", GW],
            vec![
                "backends",
                "update",
                name,
                "--enabled",
                "true",
                "--gateway",
                GW,
            ],
            vec!["backends", "revive", name, "--gateway", GW],
        ] {
            let cli = parse(&argv);
            assert!(
                matches!(
                    super::remote_admin::route(cli.command.as_ref()),
                    Route::Refused(..)
                ),
                "{argv:?}: must be refused"
            );
        }
    }
}

/// Plain-word arguments go through, and the gateway's splitter reads them
/// back exactly as given.
#[tokio::test]
async fn a_remote_add_keeps_each_command_argument() {
    let argv = ["npx", "-y", "@scope/pkg@1.2", "--port=8080", "./a_b:c+d"];
    let mut line = vec!["add", "split", "--gateway", GW, "--"];
    line.extend(argv);
    let (sent, _) = drive(&line, || Ok(answer(StatusCode::OK, &json!({})))).await;
    let [(_, _, Some(body))] = sent.as_slice() else {
        panic!("one request with a body: {sent:?}");
    };
    let command = body["command"].as_str().expect("a command string");
    for split in [
        crate::transport::split_command_unix(command),
        crate::transport::split_command_windows(command),
    ] {
        assert_eq!(
            split,
            Some(argv.map(str::to_owned).to_vec()),
            "{command:?} splits back into the arguments given"
        );
    }
}

/// An argument that needs quoting is refused before any request: a gateway
/// on another OS could split it differently.
#[test]
fn a_remote_add_refuses_an_argument_that_needs_quoting() {
    for odd in ["two words", "", "it's", "a\"b", "$HOME", "a;b"] {
        let cli = parse(&["add", "x", "--gateway", GW, "--", "npx", odd]);
        assert!(
            matches!(
                super::remote_admin::route(cli.command.as_ref()),
                Route::Refused("add", _)
            ),
            "{odd:?}: must be refused, with no request built"
        );
    }
}

/// Every variable a parse or a send reads from the runner's shell.
const SHELL: &[&str] = &[
    "MCP_GATEWAY_URL",
    "MCP_GATEWAY_TOKEN",
    "MCP_GATEWAY_CLIENT_CERT",
    "MCP_GATEWAY_CLIENT_KEY",
    "MCP_GATEWAY_CA_CERT",
];

/// Run in a child process with none of [`SHELL`] set, so "no destination"
/// is the runner's state too.
#[test]
fn without_a_destination_add_remove_and_list_stay_local() {
    if crate::test_home::isolate(
        "commands::remote_admin_tests::without_a_destination_add_remove_and_list_stay_local",
        SHELL,
        &[],
    )
    .is_some()
    {
        return;
    }
    for argv in [
        vec!["add", "tavily"],
        vec!["remove", "tavily", "--yes"],
        vec!["list"],
        vec!["list", "--available"],
        vec!["get", "tavily"],
        vec!["add", "tavily", "--gateway", GW, "--local"],
        vec!["remove", "tavily", "--gateway", GW, "--local"],
        vec!["list", "--gateway", GW, "--local"],
        vec!["get", "tavily", "--gateway", GW, "--local"],
    ] {
        let cli = parse(&argv);
        assert!(
            matches!(
                super::remote_admin::route(cli.command.as_ref()),
                Route::Local
            ),
            "{argv:?}: must stay local"
        );
    }
}

/// An exported `MCP_GATEWAY_URL` is a destination: `add` goes remote, `list`
/// refuses it, and `--local` keeps both on the local file.
#[test]
fn an_exported_destination_is_remote_unless_local() {
    if crate::test_home::isolate(
        "commands::remote_admin_tests::an_exported_destination_is_remote_unless_local",
        SHELL,
        &[("MCP_GATEWAY_URL", GW)],
    )
    .is_some()
    {
        return;
    }
    let route = |argv: &[&str]| {
        let cli = parse(argv);
        match super::remote_admin::route(cli.command.as_ref()) {
            Route::Local => "local",
            Route::Remote(..) => "remote",
            Route::Refused(..) => "refused",
        }
    };
    assert_eq!(route(&["add", "tavily"]), "remote");
    assert_eq!(route(&["list"]), "refused");
    assert_eq!(route(&["add", "tavily", "--local"]), "local");
    assert_eq!(route(&["list", "--local"]), "local");
}

#[test]
fn refusals_come_before_any_read_or_request() {
    for argv in [
        vec!["list", "--gateway", GW],
        vec!["list", "--json", "--gateway", GW],
        vec!["get", "tavily", "--gateway", GW],
        vec!["add", "a", "--keep-as-text", "K", "--gateway", GW],
        vec!["add", "a", "--force", "--gateway", GW],
        vec!["remove", "a", "--force", "--gateway", GW],
    ] {
        let cli = parse(&argv);
        assert!(
            matches!(
                super::remote_admin::route(cli.command.as_ref()),
                Route::Refused(..)
            ),
            "{argv:?}: must be refused"
        );
    }
}

#[test]
fn remote_remove_asks_unless_yes() {
    let cli = parse(&["remove", "a", "--gateway", GW]);
    let Route::Remote(call, _) = super::remote_admin::route(cli.command.as_ref()) else {
        panic!("remote");
    };
    assert_eq!(call.ask.as_deref(), Some("Remove backend 'a'?"));
}

#[test]
fn local_is_hidden_from_help() {
    use clap::CommandFactory;
    let mut cli = Cli::command();
    for leaf in ["add", "remove", "list", "get"] {
        let help = cli
            .find_subcommand_mut(leaf)
            .expect(leaf)
            .render_long_help()
            .to_string();
        assert!(!help.contains("--local"), "{leaf}: --local shows in help");
        assert!(help.contains("--gateway"), "premise: {leaf} help renders");
    }
}

/// A value only the env rows hold: it must reach the request body and
/// nothing a person sees.
const VALUE: &str = "remote-env-row-value-5d1a";

/// A fake file system: the bytes at a path (`-` is stdin), or why not.
type Read = Box<dyn Fn(&Path) -> Result<Vec<u8>, String>>;

/// `inputs` resolved as production resolves them, over a fake environment
/// holding `API_TOKEN` and the fake file system `read`.
fn values_from(read: Read) -> impl FnOnce(&EnvInputs) -> Values {
    move |inputs| {
        env_values(
            &inputs.names,
            inputs.file.as_deref(),
            |name| (name == "API_TOKEN").then(|| VALUE.to_owned()),
            read,
        )
    }
}

/// A file system with one JSON env file at `at` (`-` is stdin).
fn one_file(at: &'static str) -> Read {
    Box::new(move |path| {
        assert_eq!(path, Path::new(at), "the file read");
        Ok(json!({ "API_TOKEN": VALUE }).to_string().into_bytes())
    })
}

/// A file system that holds no file.
fn no_file() -> Read {
    Box::new(|path| panic!("no file is given, yet {} was read", path.display()))
}

/// The value appears in neither stream of `outcome`.
fn assert_unshown(outcome: &CliOutcome, argv: &[&str]) {
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(outcome.stdout()),
        outcome.stderr()
    );
    assert!(
        !shown.contains(VALUE),
        "{argv:?}: the value is shown: {shown}"
    );
}

/// CLIREMOTE.16: `-e NAME`, `--env-file FILE` and `--env-file -` each put the
/// value in the add request's `env`, the field the UI sends it in.
#[tokio::test]
async fn a_remote_add_sends_env_values_by_name_or_file() {
    let url = "https://upstream.invalid/mcp";
    let want = json!({"name": "a", "url": url, "env": {"API_TOKEN": VALUE}});
    let rows: [(Vec<&str>, Read); 3] = [
        (vec!["-e", "API_TOKEN"], no_file()),
        (vec!["--env-file", "vals.json"], one_file("vals.json")),
        (vec!["--env-file", "-"], one_file("-")),
    ];
    for (given, read) in rows {
        let mut argv = vec!["add", "a", "--url", url];
        argv.extend(given);
        argv.extend(["--gateway", GW]);
        let created = || Ok(answer(StatusCode::CREATED, &json!({"name": "a"})));
        let (sent, outcome) = drive_with(&argv, GW, values_from(read), created).await;
        assert_eq!(
            sent,
            vec![(
                "POST".to_owned(),
                "/ui/api/backends".to_owned(),
                Some(want.clone())
            )],
            "{argv:?}: the one request"
        );
        assert_eq!(
            outcome.exit(),
            CliExit::Ok,
            "{argv:?}: {}",
            outcome.stderr()
        );
    }
}

/// CLIREMOTE.16: a value on the command line, a name the environment lacks,
/// or an env file that cannot be read or is not a JSON object is a usage
/// error before any request, and no output shows the value.
#[tokio::test]
async fn a_bad_env_input_is_refused_before_any_send() {
    let on_argv = format!("API_TOKEN={VALUE}");
    let unreadable: Read = Box::new(|_| Err("--env-file vals.json: permission denied".to_owned()));
    let not_json: Read = Box::new(|_| Ok(format!("API_TOKEN={VALUE}").into_bytes()));
    let rows: [(Vec<&str>, Read); 4] = [
        (vec!["-e", on_argv.as_str()], no_file()),
        (vec!["-e", "UNSET_NAME"], no_file()),
        (vec!["--env-file", "vals.json"], unreadable),
        (vec!["--env-file", "vals.json"], not_json),
    ];
    for (given, read) in rows {
        let mut argv = vec!["add", "a"];
        argv.extend(given);
        argv.extend(["--gateway", GW]);
        let (sent, outcome) = drive_with(&argv, GW, values_from(read), || {
            panic!("a refused env input sends nothing")
        })
        .await;
        assert!(sent.is_empty(), "{argv:?}: sent {sent:?}");
        assert_eq!(
            outcome.exit(),
            CliExit::Usage,
            "{argv:?}: {}",
            outcome.stderr()
        );
        assert!(
            !outcome.stderr().is_empty(),
            "{argv:?}: the refusal says why"
        );
        assert_unshown(&outcome, &argv);
    }
}

/// A value on the command line is refused before `--env-file -` is read: a
/// refused command never waits on stdin.
#[tokio::test]
async fn a_value_on_the_command_line_is_refused_before_stdin_is_read() {
    let on_argv = format!("API_TOKEN={VALUE}");
    let argv = [
        "add",
        "a",
        "-e",
        on_argv.as_str(),
        "--env-file",
        "-",
        "--gateway",
        GW,
    ];
    let (sent, outcome) = drive_with(&argv, GW, values_from(no_file()), || {
        panic!("a refused env input sends nothing")
    })
    .await;
    assert!(sent.is_empty(), "sent {sent:?}");
    assert_eq!(outcome.exit(), CliExit::Usage, "{}", outcome.stderr());
    assert_unshown(&outcome, &argv);
}

/// A gateway refusal that echoes a submitted env value prints its reason
/// with the value redacted.
#[tokio::test]
async fn a_refusal_echoing_an_env_value_does_not_show_it() {
    let argv = ["add", "a", "-e", "API_TOKEN", "--gateway", GW];
    let echo = || {
        Ok(answer(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": format!("env.API_TOKEN: {VALUE} is refused") }),
        ))
    };
    let (sent, outcome) = drive_with(&argv, GW, values_from(no_file()), echo).await;
    assert_eq!(sent.len(), 1, "premise: the request went out once");
    assert_ne!(outcome.exit(), CliExit::Ok, "{}", outcome.stderr());
    assert!(
        outcome.stderr().contains("is refused"),
        "the gateway's reason is kept: {}",
        outcome.stderr()
    );
    assert_unshown(&outcome, &argv);
}

/// Env values never go to a gateway over plain http on another host: the
/// check that keeps the bearer off the network refuses the send.
#[tokio::test]
async fn env_values_never_reach_a_cleartext_gateway() {
    let cleartext = "http://10.0.0.9:9";
    let argv = ["add", "a", "-e", "API_TOKEN", "--gateway", cleartext];
    let (sent, outcome) = drive_with(&argv, cleartext, values_from(no_file()), || {
        panic!("nothing is sent over cleartext")
    })
    .await;
    assert!(sent.is_empty(), "sent {sent:?}");
    assert_ne!(outcome.exit(), CliExit::Ok, "{}", outcome.stderr());
    assert_unshown(&outcome, &argv);
}

/// CLIREMOTE.17: every method and path these commands send is listed in
/// docs/api/stable-ui-routes.md (a `{segment}` there matches one segment).
#[test]
fn every_route_the_commands_use_is_stable() {
    let doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/api/stable-ui-routes.md"),
    )
    .expect("the stable route list reads");
    let listed: Vec<(&str, Vec<&str>)> = doc
        .lines()
        .filter_map(|line| {
            let (route, _) = line.split_once(" — ")?;
            let (method, path) = route.split_once(' ')?;
            Some((method, path.split('/').collect()))
        })
        .collect();
    for (argv, method, path, _) in rows() {
        let sent: Vec<&str> = path.split('?').next().unwrap_or(path).split('/').collect();
        let stable = listed.iter().any(|(m, template)| {
            *m == method
                && template.len() == sent.len()
                && template
                    .iter()
                    .zip(&sent)
                    .all(|(t, s)| t == s || (t.starts_with('{') && t.ends_with('}')))
        });
        assert!(
            stable,
            "{argv:?}: {method} {path} is not in the stable route list"
        );
    }
}
