// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap remote`: each command sends the one request the web UI sends, once.
//! Create wraps the YAML as `{name,yaml}`; update and validate send it raw;
//! update and remove carry the `--if-match` given, never one fetched here.

use std::sync::Mutex;

use clap::Parser;
use reqwest::StatusCode;
use reqwest::header::{ETAG, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::cli_exit::{CliExit, CliOutcome};
use super::dashboard_link::{AdminBody, AdminCallError, AdminFailureKind, AdminResponse, LinkTls};
use super::remote_admin::{EnvInputs, Route, run_with};
use crate::cli::Cli;

const GW: &str = "http://127.0.0.1:9";
const YAML: &str = "name: weather\ndescription: d\n";

/// What one send carried: method, path, body, If-Match.
#[derive(Debug, PartialEq)]
struct Sent {
    method: String,
    path: String,
    body: Option<Body>,
    if_match: Option<String>,
}

/// A body as sent: parsed JSON, or the raw YAML bytes.
#[derive(Debug, PartialEq)]
enum Body {
    Json(Value),
    Yaml(Vec<u8>),
}

fn no_env(inputs: &EnvInputs) -> super::remote_admin::EnvValues {
    panic!("cap remote has no env inputs, yet {inputs:?} was resolved")
}

/// Route `argv`, then run it on a scripted send answering `reply`, with
/// `stdin` as the bytes standard input holds.
async fn drive(
    argv: &[&str],
    stdin: &[u8],
    reply: impl Fn() -> Result<AdminResponse, AdminCallError>,
) -> (Vec<Sent>, CliOutcome) {
    let mut full = vec!["mcp-gateway"];
    full.extend_from_slice(argv);
    let cli = Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Route::Remote(call, _) = super::remote_admin::route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to the gateway");
    };
    let sent = Mutex::new(Vec::new());
    let stdin = stdin.to_vec();
    let outcome = run_with(
        &call,
        GW,
        &LinkTls::default(),
        |name| (name == super::dashboard_link::TOKEN_ENV).then(|| "row-credential".to_owned()),
        no_env,
        move || Ok(stdin),
        |request| {
            sent.lock().expect("sent").push(Sent {
                method: request.method.to_string(),
                path: request.url.path().to_owned(),
                body: request.body.as_ref().map(|body| match body {
                    AdminBody::Json(value) => Body::Json(value.clone()),
                    AdminBody::Yaml(bytes) => Body::Yaml(bytes.clone()),
                }),
                if_match: request
                    .if_match
                    .as_ref()
                    .map(|v| v.to_str().expect("ascii").to_owned()),
            });
            let answer = reply();
            async move { answer }
        },
    )
    .await;
    (sent.into_inner().expect("sent"), outcome)
}

fn ok() -> AdminResponse {
    AdminResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: b"{}".to_vec(),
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

/// A YAML file holding [`YAML`], kept alive with its directory.
fn yaml_file() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("weather.yaml");
    std::fs::write(&path, YAML).expect("write");
    let path = path.to_str().expect("utf-8 path").to_owned();
    (dir, path)
}

fn sent(method: &str, path: &str, body: Option<Body>, if_match: Option<&str>) -> Sent {
    Sent {
        method: method.to_owned(),
        path: path.to_owned(),
        body,
        if_match: if_match.map(str::to_owned),
    }
}

#[tokio::test]
async fn cap_remote_list_and_show_send_one_get() {
    for (argv, path) in [
        (
            vec!["cap", "remote", "list", "--gateway", GW],
            "/ui/api/capabilities",
        ),
        (
            vec!["cap", "remote", "show", "weather", "--gateway", GW],
            "/ui/api/capabilities/weather",
        ),
    ] {
        let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
        assert_eq!(sent_, [sent("GET", path, None, None)], "{argv:?}");
        assert_eq!(outcome.exit(), CliExit::Ok, "{argv:?}");
    }
}

#[tokio::test]
async fn cap_remote_show_prints_the_revision_it_read() {
    let (_, outcome) = drive(
        &["cap", "remote", "show", "weather", "--gateway", GW],
        b"",
        || {
            let mut headers = HeaderMap::new();
            headers.insert(ETAG, HeaderValue::from_static("\"rev-1\""));
            Ok(AdminResponse {
                status: StatusCode::OK,
                headers,
                body: json!({"name": "weather", "yaml": YAML})
                    .to_string()
                    .into_bytes(),
            })
        },
    )
    .await;
    assert_eq!(outcome.exit(), CliExit::Ok);
    assert!(
        outcome.stderr().contains("\"rev-1\""),
        "{}",
        outcome.stderr()
    );
}

#[tokio::test]
async fn cap_remote_create_wraps_the_file_as_name_and_yaml() {
    let (_dir, file) = yaml_file();
    let argv = [
        "cap",
        "remote",
        "create",
        "weather",
        "--file",
        &file,
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    let body = Body::Json(json!({"name": "weather", "yaml": YAML}));
    assert_eq!(
        sent_,
        [sent("POST", "/ui/api/capabilities", Some(body), None)]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

#[tokio::test]
async fn cap_remote_update_sends_raw_yaml_with_the_given_if_match() {
    let (_dir, file) = yaml_file();
    let argv = [
        "cap",
        "remote",
        "update",
        "weather",
        "--file",
        &file,
        "--if-match",
        "\"rev-1\"",
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    let body = Body::Yaml(YAML.as_bytes().to_vec());
    assert_eq!(
        sent_,
        [sent(
            "PUT",
            "/ui/api/capabilities/weather",
            Some(body),
            Some("\"rev-1\"")
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

#[tokio::test]
async fn cap_remote_remove_sends_delete_with_the_given_if_match_only() {
    let argv = [
        "cap",
        "remote",
        "remove",
        "weather",
        "--if-match",
        "\"rev-1\"",
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    assert_eq!(
        sent_,
        [sent(
            "DELETE",
            "/ui/api/capabilities/weather",
            None,
            Some("\"rev-1\"")
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

#[tokio::test]
async fn cap_remote_validate_sends_raw_yaml_without_if_match() {
    let (_dir, file) = yaml_file();
    let argv = [
        "cap",
        "remote",
        "validate",
        "weather",
        "--file",
        &file,
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    let body = Body::Yaml(YAML.as_bytes().to_vec());
    assert_eq!(
        sent_,
        [sent(
            "POST",
            "/ui/api/capabilities/weather/validate",
            Some(body),
            None
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

#[tokio::test]
async fn cap_remote_reads_yaml_from_stdin_with_dash() {
    let argv = [
        "cap",
        "remote",
        "create",
        "weather",
        "--file",
        "-",
        "--gateway",
        GW,
    ];
    let (sent_, _) = drive(&argv, YAML.as_bytes(), || Ok(ok())).await;
    let body = Body::Json(json!({"name": "weather", "yaml": YAML}));
    assert_eq!(
        sent_,
        [sent("POST", "/ui/api/capabilities", Some(body), None)]
    );
    let argv = [
        "cap",
        "remote",
        "update",
        "weather",
        "--file",
        "-",
        "--if-match",
        "r",
        "--gateway",
        GW,
    ];
    let (sent_, _) = drive(&argv, YAML.as_bytes(), || Ok(ok())).await;
    assert_eq!(sent_[0].body, Some(Body::Yaml(YAML.as_bytes().to_vec())));
}

#[test]
fn update_and_remove_need_if_match_before_anything_is_sent() {
    for argv in [
        vec![
            "mcp-gateway",
            "cap",
            "remote",
            "update",
            "w",
            "--file",
            "-",
            "--gateway",
            GW,
        ],
        vec![
            "mcp-gateway",
            "cap",
            "remote",
            "remove",
            "w",
            "--gateway",
            GW,
        ],
    ] {
        let error = Cli::try_parse_from(&argv).expect_err("--if-match is required");
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{argv:?}"
        );
    }
}

#[tokio::test]
async fn a_stale_revision_is_shown_once_never_refetched() {
    for status in [StatusCode::CONFLICT, StatusCode::PRECONDITION_REQUIRED] {
        let argv = [
            "cap",
            "remote",
            "remove",
            "weather",
            "--if-match",
            "old",
            "--gateway",
            GW,
        ];
        let (sent_, outcome) = drive(&argv, b"", || {
            Ok(AdminResponse {
                status,
                headers: HeaderMap::new(),
                body: json!({"error": "revision changed"})
                    .to_string()
                    .into_bytes(),
            })
        })
        .await;
        assert_eq!(sent_.len(), 1, "{status}: one send, no fetch of a new base");
        assert_ne!(outcome.exit(), CliExit::Ok, "{status}");
    }
}

#[tokio::test]
async fn a_lost_reply_to_a_cap_change_is_uncertain_and_never_resent() {
    let (_dir, file) = yaml_file();
    for argv in [
        vec![
            "cap",
            "remote",
            "create",
            "w",
            "--file",
            &file,
            "--gateway",
            GW,
        ],
        vec![
            "cap",
            "remote",
            "update",
            "w",
            "--file",
            &file,
            "--if-match",
            "r",
            "--gateway",
            GW,
        ],
        vec![
            "cap",
            "remote",
            "remove",
            "w",
            "--if-match",
            "r",
            "--gateway",
            GW,
        ],
    ] {
        let (sent_, outcome) = drive(&argv, b"", lost).await;
        assert_eq!(sent_.len(), 1, "{argv:?}: one send, no retry");
        assert_eq!(outcome.exit(), CliExit::UncertainOutcome, "{argv:?}");
    }
}

#[tokio::test]
async fn a_path_shaped_cap_name_is_refused_before_sending() {
    let argv = ["cap", "remote", "show", "a/../../keys", "--gateway", GW];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    assert!(sent_.is_empty(), "nothing is sent: {sent_:?}");
    assert_eq!(outcome.exit(), CliExit::Usage);
}

#[tokio::test]
async fn an_unreadable_file_is_refused_before_sending() {
    let argv = [
        "cap",
        "remote",
        "create",
        "w",
        "--file",
        "/nonexistent/cap.yaml",
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || Ok(ok())).await;
    assert!(sent_.is_empty(), "nothing is sent: {sent_:?}");
    assert_ne!(outcome.exit(), CliExit::Ok);
}

/// An empty create would get the route's template back as a success while
/// creating nothing, so it is refused before anything is sent.
#[tokio::test]
async fn an_empty_create_is_refused_before_sending() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("empty.yaml");
    std::fs::write(&path, "").expect("write");
    let empty = path.to_str().expect("utf-8 path").to_owned();
    for (file, stdin) in [(empty.as_str(), &b""[..]), ("-", &b" \n\t\n"[..])] {
        let argv = [
            "cap",
            "remote",
            "create",
            "w",
            "--file",
            file,
            "--gateway",
            GW,
        ];
        let (sent_, outcome) = drive(&argv, stdin, || Ok(ok())).await;
        assert!(sent_.is_empty(), "{file}: nothing is sent: {sent_:?}");
        assert_eq!(outcome.exit(), CliExit::Usage, "{file}");
    }
}

/// Validate checks YAML and saves nothing: a lost answer is a lost read
/// (exit 5), never "the gateway may have applied this change".
#[tokio::test]
async fn a_lost_reply_to_validate_is_a_lost_read() {
    let (_dir, file) = yaml_file();
    let argv = [
        "cap",
        "remote",
        "validate",
        "w",
        "--file",
        &file,
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", lost).await;
    assert_eq!(sent_.len(), 1, "one send, no retry");
    assert_eq!(outcome.exit(), CliExit::Network);
}

/// Invalid YAML: validate's 422 names each problem, and the author sees them.
#[tokio::test]
async fn validate_shows_what_the_gateway_found_wrong() {
    let (_dir, file) = yaml_file();
    let argv = [
        "cap",
        "remote",
        "validate",
        "w",
        "--file",
        &file,
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, b"", || {
        Ok(AdminResponse {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            headers: HeaderMap::new(),
            body: json!({
                "error": "invalid",
                "message": "Capability 'w' would not load",
                "errors": [
                    {"line": 4, "field": "tools", "message": "no tools"},
                    {"line": 7, "message": "first part\nsecond part"},
                ],
            })
            .to_string()
            .into_bytes(),
        })
    })
    .await;
    assert_eq!(sent_.len(), 1);
    assert_eq!(outcome.exit(), CliExit::Gateway);
    // A message with a line break stays, as one line.
    assert!(
        outcome
            .stderr()
            .contains("Errors: line 4 tools: no tools; line 7: first part second part."),
        "{}",
        outcome.stderr()
    );
}

/// `show`'s answer as the UI's route sends it (raw YAML and an `ETag`), handed
/// to `update --file -` with the revision `show` printed: the update sends
/// those bytes and that revision, once.
#[tokio::test]
async fn show_hands_its_yaml_and_revision_to_update() {
    let (show_sent, shown) = drive(
        &["cap", "remote", "show", "weather", "--gateway", GW],
        b"",
        || {
            let mut headers = HeaderMap::new();
            headers.insert(ETAG, HeaderValue::from_static("\"rev-7\""));
            Ok(AdminResponse {
                status: StatusCode::OK,
                headers,
                body: YAML.as_bytes().to_vec(),
            })
        },
    )
    .await;
    assert_eq!(show_sent.len(), 1);
    assert_eq!(shown.exit(), CliExit::Ok);
    assert_eq!(
        shown.stdout(),
        YAML.as_bytes(),
        "show prints the YAML as sent"
    );
    // show's class is PASSTHROUGH: the YAML is expected, so stderr is only the
    // revision line an operator copies into --if-match.
    assert_eq!(
        shown.stderr(),
        "api: revision \"rev-7\"; to change this resource, send it with --if-match.\n"
    );
    let revision = shown
        .stderr()
        .lines()
        .find_map(|line| line.strip_prefix("api: revision ")?.split(';').next())
        .unwrap_or_else(|| panic!("no revision line: {}", shown.stderr()))
        .to_owned();
    let argv = [
        "cap",
        "remote",
        "update",
        "weather",
        "--file",
        "-",
        "--if-match",
        &revision,
        "--gateway",
        GW,
    ];
    let (sent_, outcome) = drive(&argv, shown.stdout(), || Ok(ok())).await;
    assert_eq!(
        sent_,
        [sent(
            "PUT",
            "/ui/api/capabilities/weather",
            Some(Body::Yaml(YAML.as_bytes().to_vec())),
            Some("\"rev-7\"")
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

/// Flow-style YAML is also JSON; show still prints it byte for byte, never
/// reformatted, so what `update` sends back is what the gateway holds.
#[tokio::test]
async fn show_prints_flow_style_yaml_byte_for_byte() {
    const FLOW: &str = "{\"name\":   \"weather\", \"description\": \"d\"}\n";
    let (_, shown) = drive(
        &["cap", "remote", "show", "weather", "--gateway", GW],
        b"",
        || {
            Ok(AdminResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: FLOW.as_bytes().to_vec(),
            })
        },
    )
    .await;
    assert_eq!(shown.exit(), CliExit::Ok);
    assert_eq!(shown.stdout(), FLOW.as_bytes());
}

/// The local cap command `argv` (after `mcp-gateway`) routed with `gateway` as
/// `MCP_GATEWAY_URL`: its parse failing fails the row.
fn routed(argv: &[&str], gateway: Option<&str>, f: impl FnOnce(&Route<'_>)) {
    let mut full = vec!["mcp-gateway"];
    full.extend_from_slice(argv);
    let cli = Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Some(crate::cli::Command::Cap(cap)) = cli.command.as_ref() else {
        panic!("{argv:?}: is not a cap command");
    };
    f(&super::remote_import::local_cap_route(cap, gateway));
}

/// The local cap commands read local files: a gateway in `MCP_GATEWAY_URL` is
/// refused before any read, and the refusal names the variable and `--local`.
#[test]
fn local_cap_commands_refuse_the_environment_gateway() {
    for argv in [
        &["cap", "list"][..],
        &["cap", "validate", "weather.yaml"][..],
    ] {
        routed(argv, Some(GW), |route| {
            let Route::Refused(leaf, message) = route else {
                panic!("{argv:?}: must be refused, got {route:?}");
            };
            assert!(leaf.starts_with("cap "), "{argv:?}: leaf {leaf}");
            assert!(
                message.contains("--local") && message.contains("MCP_GATEWAY_URL"),
                "{argv:?}: {message}"
            );
        });
    }
}

/// Capability YAML goes to the gateway as written: create and update say it is
/// not a way to import a secret.
#[test]
fn create_and_update_help_say_the_yaml_is_not_a_secret_import() {
    for leaf in ["create", "update"] {
        let argv = ["mcp-gateway", "cap", "remote", leaf, "--help"];
        let help = Cli::try_parse_from(argv)
            .expect_err("--help stops the parse")
            .to_string();
        assert!(
            help.contains("not a secret import"),
            "cap remote {leaf} --help: {help}"
        );
    }
}

/// With `--local`, or with the variable unset or empty, they stay local; a
/// typed `--gateway` is not a flag of theirs.
#[test]
fn local_cap_commands_stay_local_with_local_or_no_destination() {
    for (argv, gateway) in [
        (&["cap", "list", "--local"][..], Some(GW)),
        (
            &["cap", "validate", "weather.yaml", "--local"][..],
            Some(GW),
        ),
        (&["cap", "list"][..], None),
        (&["cap", "list"][..], Some("")),
        (&["cap", "validate", "weather.yaml"][..], None),
    ] {
        routed(argv, gateway, |route| {
            assert!(matches!(route, Route::Local), "{argv:?}: got {route:?}");
        });
    }
    assert!(
        Cli::try_parse_from(["mcp-gateway", "cap", "list", "--gateway", GW]).is_err(),
        "cap list takes no --gateway"
    );
}
