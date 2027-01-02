// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap import` and `cap import --preview` against a gateway: the one request
//! the web UI sends, once. A remote import by URL sends the digest its preview
//! returned, exactly as given; nothing is ever written on this host.

use std::sync::Mutex;

use clap::Parser;
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use super::cli_exit::{CliExit, CliOutcome};
use super::dashboard_link::{AdminBody, AdminCallError, AdminFailureKind, AdminResponse, LinkTls};
use super::remote_admin::{EnvInputs, Route, run_with};
use crate::cli::Cli;

const GW: &str = "http://127.0.0.1:9";
const URL: &str = "https://example.test/api.yaml";
/// A digest the stub gateway chose; it is not the SHA-256 of any fixture, so a
/// command that recomputed it would send something else.
const D: &str = "d1ce57feed0000000000000000000000000000000000000000000000000000ff";
const PREVIEW_PATH: &str = "/ui/api/import/openapi/preview";
const IMPORT_PATH: &str = "/ui/api/imports";

/// What one send carried: method, path and JSON body.
#[derive(Debug, PartialEq)]
struct Sent {
    method: String,
    path: String,
    body: Option<Value>,
}

fn no_env(inputs: &EnvInputs) -> super::remote_admin::EnvValues {
    panic!("cap import has no env inputs, yet {inputs:?} was resolved")
}

fn parse(argv: &[&str]) -> Cli {
    let mut full = vec!["mcp-gateway"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"))
}

/// Route `argv` to the gateway and run it on a scripted send answering
/// `reply`, with `stdin` as the bytes standard input holds.
async fn drive(
    argv: &[&str],
    stdin: &[u8],
    reply: impl Fn() -> Result<AdminResponse, AdminCallError>,
) -> (Vec<Sent>, CliOutcome) {
    let cli = parse(argv);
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
                    AdminBody::Json(value) => value.clone(),
                    AdminBody::Yaml(_) => panic!("cap import sends JSON"),
                }),
            });
            let answer = reply();
            async move { answer }
        },
    )
    .await;
    (sent.into_inner().expect("sent"), outcome)
}

/// The refusal a command gets before anything is read or sent.
fn refused(argv: &[&str]) -> String {
    let cli = parse(argv);
    match super::remote_admin::route(cli.command.as_ref()) {
        Route::Refused(_, message) => message,
        other => panic!("{argv:?}: must be refused before any request, got {other:?}"),
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "stands in for the transport call, which returns a Result"
)]
fn answer(status: StatusCode, body: &Value) -> Result<AdminResponse, AdminCallError> {
    Ok(AdminResponse {
        status,
        headers: HeaderMap::new(),
        body: body.to_string().into_bytes(),
    })
}

fn lost() -> Result<AdminResponse, AdminCallError> {
    Err(AdminCallError {
        kind: AdminFailureKind::ResponseLost,
        detail: "connection reset".to_owned(),
        status: None,
        request_id: None,
    })
}

fn previewed() -> Value {
    json!({
        "preview": {"transport": "openapi", "url": URL},
        "tools": [{"name": "getuser", "class": "read"}],
        "digest": D,
    })
}

fn sent(path: &str, body: Value) -> Sent {
    Sent {
        method: "POST".to_owned(),
        path: path.to_owned(),
        body: Some(body),
    }
}

#[tokio::test]
async fn r21a_preview_prints_the_gateways_digest_and_import_sends_it_unchanged() {
    let (sent_, outcome) = drive(
        &["cap", "import", URL, "--preview", "--gateway", GW],
        b"",
        || answer(StatusCode::OK, &previewed()),
    )
    .await;
    assert_eq!(sent_, [sent(PREVIEW_PATH, json!({"url": URL}))]);
    assert_eq!(outcome.exit(), CliExit::Ok);
    let shown: Value = serde_json::from_slice(outcome.stdout()).expect("stdout is the body");
    assert_eq!(shown["digest"], D, "its own member, byte for byte");

    let done = json!({"imported": ["getuser.yaml"], "skipped": [], "errors": []});
    let (sent_, outcome) = drive(
        &["cap", "import", URL, "--digest", D, "--gateway", GW],
        b"",
        || answer(StatusCode::OK, &done),
    )
    .await;
    assert_eq!(
        sent_,
        [sent(
            IMPORT_PATH,
            json!({"url": URL, "digest": D, "access": "read-only"})
        )],
        "one request: the import, the digest as given, no preview inside it"
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
}

const CHANGED: &str = "The address now serves a different document from the one previewed.";

#[tokio::test]
async fn r21b_a_changed_document_is_shown_verbatim_and_never_retried() {
    let (sent_, outcome) = drive(
        &["cap", "import", URL, "--digest", D, "--gateway", GW],
        b"",
        || answer(StatusCode::CONFLICT, &json!({"error": CHANGED})),
    )
    .await;
    assert_eq!(sent_.len(), 1, "one import request, no preview, no retry");
    assert_eq!(sent_[0].path, IMPORT_PATH);
    assert_eq!(outcome.exit(), CliExit::Gateway);
    assert!(outcome.stderr().contains(CHANGED), "{}", outcome.stderr());
}

#[test]
fn r21c_a_remote_import_by_url_needs_a_digest_before_any_request() {
    assert_eq!(
        refused(&["cap", "import", URL, "--gateway", GW]),
        "a remote import by URL needs --digest from a prior cap import --preview"
    );
}

#[tokio::test]
async fn r21d_an_inline_spec_sends_the_spec_and_no_digest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("api.yaml");
    std::fs::write(&path, "openapi: 3.0.0\n").expect("write");
    let file = path.to_str().expect("utf-8");
    let done = json!({"imported": ["getuser.yaml"], "skipped": [], "errors": []});
    let (sent_, outcome) = drive(
        &["cap", "import", "--file", file, "--gateway", GW],
        b"",
        || answer(StatusCode::OK, &done),
    )
    .await;
    assert_eq!(
        sent_,
        [sent(
            IMPORT_PATH,
            json!({"spec": "openapi: 3.0.0\n", "access": "read-only"})
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Ok);
    assert!(
        sent_[0]
            .body
            .as_ref()
            .expect("body")
            .get("selected_tools")
            .is_none(),
        "no --select: the key is absent, which the gateway reads as every tool"
    );

    let (sent_, _) = drive(
        &[
            "cap",
            "import",
            "--file",
            file,
            "--select",
            "a,b",
            "--gateway",
            GW,
        ],
        b"",
        || answer(StatusCode::OK, &done),
    )
    .await;
    assert_eq!(
        sent_,
        [sent(
            IMPORT_PATH,
            json!({"spec": "openapi: 3.0.0\n", "selected_tools": ["a", "b"], "access": "read-only"})
        )]
    );
}

const OFF: &str = "Capabilities are off on this gateway.";

#[tokio::test]
async fn r21e_capabilities_off_is_shown_verbatim_for_preview_and_import() {
    for argv in [
        vec!["cap", "import", URL, "--preview", "--gateway", GW],
        vec!["cap", "import", URL, "--digest", D, "--gateway", GW],
    ] {
        let (sent_, outcome) = drive(&argv, b"", || {
            answer(StatusCode::CONFLICT, &json!({"error": OFF}))
        })
        .await;
        assert_eq!(sent_.len(), 1, "{argv:?}");
        assert_eq!(outcome.exit(), CliExit::Gateway, "{argv:?}");
        assert!(outcome.stderr().contains(OFF), "{argv:?}");
    }
}

#[tokio::test]
async fn r21f_a_blank_digest_goes_as_given_and_the_gateways_422_is_shown() {
    let needed = "Importing from an address needs the digest returned by its preview.";
    let (sent_, outcome) = drive(
        &["cap", "import", URL, "--digest", " ", "--gateway", GW],
        b"",
        || answer(StatusCode::UNPROCESSABLE_ENTITY, &json!({"error": needed})),
    )
    .await;
    assert_eq!(
        sent_,
        [sent(
            IMPORT_PATH,
            json!({"url": URL, "digest": " ", "access": "read-only"})
        )]
    );
    assert_eq!(outcome.exit(), CliExit::Gateway);
    assert!(outcome.stderr().contains(needed), "{}", outcome.stderr());
}

#[test]
fn r21g_digest_is_a_usage_error_outside_a_remote_import_by_url() {
    for argv in [
        vec!["cap", "import", "./spec.yaml", "--digest", D, "--local"],
        vec![
            "cap",
            "import",
            "--file",
            "a.yaml",
            "--digest",
            D,
            "--gateway",
            GW,
        ],
        vec![
            "cap",
            "import",
            URL,
            "--preview",
            "--digest",
            D,
            "--gateway",
            GW,
        ],
    ] {
        let message = refused(&argv);
        assert!(message.contains("--digest"), "{argv:?}: {message}");
    }
}

#[test]
fn local_import_is_unchanged_and_remote_only_flags_are_refused_locally() {
    let cli = parse(&["cap", "import", "./spec.yaml", "--local"]);
    assert!(matches!(
        super::remote_admin::route(cli.command.as_ref()),
        Route::Local
    ));
    for flag in [["--preview"], ["--select"]] {
        let mut argv = vec!["cap", "import", "./spec.yaml", "--local", flag[0]];
        if flag[0] == "--select" {
            argv.push("a");
        }
        assert!(refused(&argv).contains(flag[0]), "{argv:?}");
    }
}

#[test]
fn remote_import_takes_no_prefix_and_no_auth_key() {
    for flag in ["--prefix", "--auth-key"] {
        let message = refused(&[
            "cap",
            "import",
            URL,
            "--digest",
            D,
            flag,
            "x",
            "--gateway",
            GW,
        ]);
        assert!(message.contains(flag), "{message}");
    }
}

#[tokio::test]
async fn an_import_answering_200_with_errors_exits_nonzero_and_keeps_the_body() {
    let body = json!({"imported": [], "skipped": [], "errors": ["getuser: name taken"]});
    let (_, outcome) = drive(
        &["cap", "import", URL, "--digest", D, "--gateway", GW],
        b"",
        || answer(StatusCode::OK, &body),
    )
    .await;
    assert_eq!(outcome.exit(), CliExit::Gateway);
    let shown: Value = serde_json::from_slice(outcome.stdout()).expect("body kept");
    assert_eq!(shown, body);
}

#[tokio::test]
async fn a_lost_import_reply_is_uncertain_and_sent_once() {
    let (sent_, outcome) = drive(
        &["cap", "import", URL, "--digest", D, "--gateway", GW],
        b"",
        lost,
    )
    .await;
    assert_eq!(sent_.len(), 1);
    assert_eq!(outcome.exit(), CliExit::UncertainOutcome);
}

// ── backends preview: describe, consent, then confirm ──────────────────────

/// The same document fails on this machine, so it fails from afar.
#[tokio::test]
async fn an_import_that_gives_no_tool_is_no_success() {
    let left_out = json!({"total": 1, "reasons": []});
    for (skipped, exit) in [
        (json!([]), CliExit::LocalFailure),
        (json!(["other"]), CliExit::Ok),
    ] {
        let body = json!({
            "imported": [], "skipped": skipped, "errors": [], "not_imported": left_out,
        });
        let argv = ["cap", "import", URL, "--digest", D, "--gateway", GW];
        let (_, outcome) = drive(&argv, b"", || answer(StatusCode::OK, &body)).await;
        assert_eq!(outcome.exit(), exit, "{body}");
    }
}

use super::confirm::Answer;
use super::remote_import::run_preview_with;

const TOKEN: &str = "confirm-token-1";

/// Run `backends preview` on a send answering `replies` in order, with the
/// person answering `answer`; the question asked, if any, comes back too.
async fn preview(
    argv: &[&str],
    replies: Vec<Result<AdminResponse, AdminCallError>>,
    consent: Answer,
) -> (Vec<Sent>, CliOutcome, Option<String>) {
    let cli = parse(argv);
    let Route::Remote(call, _) = super::remote_admin::route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to the gateway");
    };
    let sent = Mutex::new(Vec::new());
    let asked = Mutex::new(None);
    let replies = Mutex::new(replies.into_iter());
    let outcome = run_preview_with(
        &call,
        GW,
        &LinkTls::default(),
        |name| (name == super::dashboard_link::TOKEN_ENV).then(|| "row-credential".to_owned()),
        |question| {
            *asked.lock().expect("asked") = Some(question.to_owned());
            consent
        },
        |request| {
            sent.lock().expect("sent").push(Sent {
                method: request.method.to_string(),
                path: request.url.path().to_owned(),
                body: request.body.as_ref().map(|body| match body {
                    AdminBody::Json(value) => value.clone(),
                    AdminBody::Yaml(_) => panic!("backends preview sends JSON"),
                }),
            });
            let answer = replies.lock().expect("replies").next().expect("a reply");
            async move { answer }
        },
    )
    .await;
    (
        sent.into_inner().expect("sent"),
        outcome,
        asked.into_inner().expect("asked"),
    )
}

fn described() -> Value {
    json!({"confirm": TOKEN, "preview": {"transport": "http", "url": "https://mcp.example.test/"}})
}

const PREVIEWS: &str = "/ui/api/previews";
const ARGV: [&str; 8] = [
    "backends",
    "preview",
    "tavily",
    "--url",
    "https://mcp.example.test/",
    "--yes",
    "--gateway",
    GW,
];

#[tokio::test]
async fn backends_preview_confirms_only_after_consent_with_the_same_body_and_the_token() {
    let (sent_, outcome, asked) = preview(
        &ARGV,
        vec![
            answer(StatusCode::ACCEPTED, &described()),
            answer(StatusCode::OK, &json!({"tools": []})),
        ],
        Answer::Proceed,
    )
    .await;
    let body = json!({"name": "tavily", "url": "https://mcp.example.test/"});
    let mut confirmed = body.clone();
    confirmed["confirm"] = json!(TOKEN);
    assert_eq!(sent_, [sent(PREVIEWS, body), sent(PREVIEWS, confirmed)]);
    assert_eq!(outcome.exit(), CliExit::Ok);
    assert!(
        asked.is_some_and(|q| q.contains("https://mcp.example.test/")),
        "the question shows what the preview would do"
    );
}

#[tokio::test]
async fn a_declined_backends_preview_sends_no_confirm() {
    let (sent_, outcome, _) = preview(
        &ARGV,
        vec![answer(StatusCode::ACCEPTED, &described())],
        Answer::Declined,
    )
    .await;
    assert_eq!(sent_.len(), 1);
    assert_eq!(outcome.exit(), CliExit::Declined);
}

#[tokio::test]
async fn a_refused_describe_asks_nothing_and_sends_no_confirm() {
    let refusal = json!({"error": "Preview supports command and http(s) MCP servers."});
    let (sent_, outcome, asked) = preview(
        &ARGV,
        vec![answer(StatusCode::UNPROCESSABLE_ENTITY, &refusal)],
        Answer::Proceed,
    )
    .await;
    assert_eq!(sent_.len(), 1);
    assert_eq!(outcome.exit(), CliExit::Gateway);
    assert_eq!(asked, None);
}

#[tokio::test]
async fn a_lost_confirm_reply_is_uncertain_and_never_resent() {
    let (sent_, outcome, _) = preview(
        &ARGV,
        vec![answer(StatusCode::ACCEPTED, &described()), lost()],
        Answer::Proceed,
    )
    .await;
    assert_eq!(sent_.len(), 2);
    assert_eq!(outcome.exit(), CliExit::UncertainOutcome);
}

#[tokio::test]
async fn a_describe_missing_its_preview_or_its_token_stops_before_any_question() {
    let shown = json!({"transport": "http", "url": "https://mcp.example.test/"});
    for partial in [json!({"preview": shown}), json!({"confirm": TOKEN})] {
        let (sent_, outcome, asked) = preview(
            &ARGV,
            vec![answer(StatusCode::ACCEPTED, &partial)],
            Answer::Proceed,
        )
        .await;
        assert_eq!(sent_.len(), 1, "{partial}");
        assert_eq!(outcome.exit(), CliExit::Gateway, "{partial}");
        assert_eq!(asked, None, "{partial}");
    }
}

#[test]
fn a_remote_import_refuses_what_it_would_silently_drop() {
    let cases: [(&[&str], &str); 2] = [
        (&["--preview", "--select", "a"], "--select"),
        (&["--digest", D, "-o", "elsewhere"], "--output"),
    ];
    for (extra, flag) in cases {
        let mut argv = vec!["cap", "import", URL, "--gateway", GW];
        argv.extend(extra);
        let message = refused(&argv);
        assert!(message.contains(flag), "{argv:?}: {message}");
    }
}

/// A gateway that does not know the setting would switch every tool on, so it is
/// asked where it has no address, and never a second time.
#[tokio::test]
async fn an_import_never_reaches_a_gateway_that_would_ignore_its_access() {
    for (more, value) in [
        (&[][..], "read-only"),
        (&["--access", "read-write"], "read-write"),
    ] {
        let mut argv = vec!["cap", "import", URL, "--digest", D, "--gateway", GW];
        argv.extend(more);
        let (sent_, outcome) =
            drive(&argv, b"", || answer(StatusCode::NOT_FOUND, &json!({}))).await;
        let body = json!({"url": URL, "digest": D, "access": value});
        assert_eq!(sent_, [sent("/ui/api/imports", body)]);
        assert_eq!(outcome.exit(), CliExit::NotFound);
        let said = outcome.stderr();
        assert!(said.contains("too old for --access"), "{said}");
        assert!(said.contains("Nothing was imported"), "{said}");
    }
}
