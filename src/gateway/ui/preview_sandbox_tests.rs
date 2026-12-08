// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command preview route through its seam: the describe gate, the run
//! (start, handshake, listing, teardown), each failure's status and body,
//! the single clock, and Busy kept until the reap.
//!
//! Bodies are compared against the shared values (`Refusal`, `PipeFailure`,
//! `PreviewFailure`); each text's literal is pinned once beside its
//! definition. F1 is one `sh` MCP server driven by environment knobs, one
//! per row: `ON_INIT` / `ON_LIST` say how it meets that method (and
//! `ON_INIT_ONCE` how it meets the first initialize only), `TOOLS` is
//! its listing, `SELECTS` the revision it picks, `BEFORE` a line it prints
//! ahead of its first answer, `STDERR_BYTES` / `STDERR_LINE` its stderr,
//! and `RECORD` the file that gets every line it reads.

use std::path::PathBuf;
use std::time::Duration;

use axum::response::Response;
use serde_json::{Value, json};

use super::seam::{self, Scripted};
use super::{PreviewFailure, admit, protected_dir, run, spawn_reaper};
use crate::gateway::ui::preview::Busy;
use crate::preview_sandbox::{Isolation, Network, Refusal, Started, Target};
use crate::transport::PipeFailure;

/// F1. `reply RESULT` answers the line just read; `act KNOB RESULT` applies
/// a knob: `exit:N`, `kill`, `close-out`, `close-in` (stdin shut, then
/// `$CLOSED_LINE` or the normal reply), `error:JSON`, `raw:TEXT`, or none.
/// The two closing knobs `exec` their wait, so killing F1 leaves no orphan.
const F1: &str = r#"
reply() { printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$1"; }
act() {
    case "$1" in
        exit:*) exit "${1#exit:}" ;;
        kill) kill -9 $$ ;;
        close-out) exec 1>&-; exec sleep 300 ;;
        close-in)
            exec 0<&-
            if [ -n "$CLOSED_LINE" ]; then printf '%s\n' "$CLOSED_LINE"; else reply "$2"; fi
            exec sleep 300 ;;
        error:*) printf '{"jsonrpc":"2.0","id":%s,"error":%s}\n' "$id" "${1#error:}" ;;
        raw:*) printf '%s\n' "${1#raw:}" ;;
        pad:*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"pad":"' "$id"
            head -c "${1#pad:}" /dev/zero | tr '\0' 'a'
            printf '"}}\n' ;;
        *) reply "$2" ;;
    esac
}
[ -z "$STDERR_BYTES" ] || head -c "$STDERR_BYTES" /dev/zero | tr '\0' 'e' >&2
[ -z "$STDERR_LINE" ] || printf '%s\n' "$STDERR_LINE" >&2
first=1
while IFS= read -r line; do
    [ -z "$RECORD" ] || printf '%s\n' "$line" >> "$RECORD"
    id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\)[,}].*/\1/p')
    case "$line" in
        *'"method":"initialize"'*)
            if [ -n "$first" ] && [ -n "$BEFORE" ]; then printf '%s\n' "$BEFORE"; fi
            knob="$ON_INIT"
            if [ -n "$first" ] && [ -n "$ON_INIT_ONCE" ]; then knob="$ON_INIT_ONCE"; fi
            first=""
            act "$knob" "{\"protocolVersion\":\"${SELECTS:-2025-06-18}\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"f1\",\"version\":\"0\"}}" ;;
        *'"method":"tools/list"'*)
            act "$ON_LIST" "{\"tools\":${TOOLS:-[]}}"
            [ -z "$EXIT_AFTER_LIST" ] || exit 0 ;;
    esac
done
"#;

const TOOL_A: &str = r#"{"name":"a","description":"A","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}"#;
const TOOL_B: &str = r#"{"name":"b","description":"B","inputSchema":{"type":"object"}}"#;

fn two_tools() -> String {
    format!("[{TOOL_A},{TOOL_B}]")
}

/// F1's folder, kept until the row ends; the child dies with its handle.
struct Server(tempfile::TempDir);

impl Server {
    /// Every line F1 read, in order.
    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.0.path().join("record"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// F1 running with `knobs`, handed over as the fake start's `Started`.
fn f1(knobs: &[(&str, &str)]) -> (Server, Started) {
    let folder = tempfile::tempdir().expect("F1 folder");
    std::fs::write(folder.path().join("f1.sh"), F1).expect("write F1");
    let mut command = tokio::process::Command::new("sh");
    command
        .arg("f1.sh")
        .current_dir(folder.path())
        .env("RECORD", folder.path().join("record"))
        .envs(knobs.iter().copied())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = command.spawn().expect("start F1");
    (
        Server(folder),
        Started {
            child,
            isolation: isolation(),
        },
    )
}

/// Every field set, the fetch included, spelled out field by field rather
/// than built by the sandbox's own constructor.
fn isolation() -> Isolation {
    Isolation {
        os: "linux",
        readable: vec!["/usr".to_owned(), "/etc/ssl".to_owned()],
        hidden: vec!["/etc/shadow".to_owned()],
        writable: vec!["/home/preview".to_owned()],
        network: Network {
            fetch: Some("registry.npmjs.org".to_owned()),
            run: "none",
        },
        cleanup: "process namespace killed",
    }
}

fn f1_target() -> Target {
    Target {
        program: PathBuf::from("sh"),
        args: vec!["f1.sh".into()],
    }
}

/// A Busy key no gateway holds, new for each use so parallel rows never meet.
fn fresh_key() -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1 << 40);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn described() -> Value {
    json!({"transport": "stdio", "url": null, "package": null})
}

/// One confirmed run under `key`, with the start already scripted.
async fn confirmed(key: usize, configured: Option<&str>) -> Response {
    let busy = Busy::for_key(key).expect("the row's key is free");
    run(
        busy,
        "f1".to_owned(),
        f1_target(),
        vec![PathBuf::from("/cfg")],
        configured.map(str::to_owned),
        described(),
    )
    .await
}

/// One confirmed run of F1 with `knobs`.
async fn run_f1(knobs: &[(&str, &str)]) -> (Server, Response) {
    let (server, started) = f1(knobs);
    seam::script(Scripted::started(started));
    (server, confirmed(fresh_key(), None).await)
}

async fn opened(response: Response) -> (u16, Value) {
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A refusal or failure: exactly `{"error": text}` under `status`.
async fn answered(response: Response, status: u16, text: &str) {
    let (got, body) = opened(response).await;
    assert_eq!(body, json!({ "error": text }), "body (status {got})");
    assert_eq!(got, status, "status for {text:?}");
}

/// A run that failed with `failure`: its status and its text.
async fn failed_with(response: Response, failure: PreviewFailure) {
    answered(response, failure.status().as_u16(), &failure.to_string()).await;
}

/// Busy for `key` comes free within `bound` of wall-clock time: a real
/// child's reap runs on the wall clock even while tokio's is paused.
async fn freed_within(key: usize, bound: Duration) -> bool {
    let until = std::time::Instant::now() + bound;
    loop {
        if let Some(busy) = Busy::for_key(key) {
            drop(busy);
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ── Describe: the plan, then the host (D1, D2) ──────────────────────────────

/// R1: each refusal the host can give stops describe with that refusal's
/// own text, and nothing starts.
#[tokio::test(flavor = "current_thread")]
async fn r1_describe_answers_each_host_refusal_with_its_text() {
    let refusals = [
        Refusal::UserNamespacesDisabled,
        Refusal::AppArmorRestricted,
        Refusal::Container,
        Refusal::MissingTool("util-linux unshare"),
        Refusal::Unsupported,
        Refusal::Step("x".to_owned()),
        Refusal::Command("y".to_owned()),
    ];
    for refusal in refusals {
        seam::script(Scripted::host(vec![Err(refusal.clone())]));
        assert_eq!(admit(&f1_target()).await, Err(refusal));
    }
    assert_eq!(seam::starts(), 0, "describe starts nothing");
    assert_eq!(seam::probes(), 7, "the host was asked each time");
}

/// R2: the command plan refuses before the host is asked.
#[tokio::test(flavor = "current_thread")]
async fn r2_describe_refuses_an_option_before_the_npx_spec() {
    seam::script(Scripted::host(vec![Ok(())]));
    let npx = Target {
        program: PathBuf::from("npx"),
        args: vec!["--registry=http://x".into(), "pkg".into()],
    };
    let plan = crate::preview_sandbox::check(&npx).expect_err("the plan refuses");
    assert!(matches!(plan, Refusal::Command(_)), "got {plan:?}");
    assert_eq!(admit(&npx).await, Err(plan));
    assert_eq!(seam::probes(), 0, "refused before the host was asked");
}

/// R18: a uvx command answers the staged gate's refusal.
#[tokio::test(flavor = "current_thread")]
async fn r18_describe_of_uvx_answers_the_uv_gate() {
    seam::script(Scripted::host(vec![Ok(())]));
    let uvx = Target {
        program: PathBuf::from("uvx"),
        args: vec!["probe-cli".into()],
    };
    let gate = Refusal::Command(crate::preview_sandbox::UV_NOT_ENABLED.to_owned());
    assert_eq!(admit(&uvx).await, Err(gate));
}

/// R11c: the route keeps no refusal; the next describe asks the host again.
#[tokio::test(flavor = "current_thread")]
async fn r11c_describe_after_a_refusal_asks_the_host_again() {
    seam::script(Scripted::host(vec![Err(Refusal::Container), Ok(())]));
    assert_eq!(admit(&f1_target()).await, Err(Refusal::Container));
    assert_eq!(admit(&f1_target()).await, Ok(()));
    assert_eq!(seam::probes(), 2);
}

/// R10: protected is the loaded config file's folder, or nothing.
#[test]
fn r10_protected_is_the_config_files_folder() {
    let config = PathBuf::from("/srv/gw/cfg/gateway.yaml");
    assert_eq!(
        protected_dir(Some(&config)),
        vec![PathBuf::from("/srv/gw/cfg")]
    );
    assert_eq!(protected_dir(None), Vec::<PathBuf>::new());
}

/// R10 (handed on) and R10t: the start gets the target and the protected
/// paths exactly as the route got them.
#[tokio::test(flavor = "current_thread")]
async fn r10t_the_start_gets_target_and_protected_unchanged() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    let typed = Target {
        program: PathBuf::from("sh"),
        args: vec![
            "-c".into(),
            "echo \"a b\"".into(),
            "x".into(),
            "--flag=q r".into(),
        ],
    };
    let protected = vec![PathBuf::from("/tmp/r10/cfg")];
    let busy = Busy::for_key(fresh_key()).expect("free");
    let _ = run(
        busy,
        "f1".to_owned(),
        typed.clone(),
        protected.clone(),
        None,
        described(),
    )
    .await;
    assert_eq!(seam::started_with(), vec![(typed, protected)]);
}

// ── Through the HTTP handler (ROUTE.1) ──────────────────────────────────────

/// An admin as the route's guard sees one.
fn admin() -> crate::gateway::auth::AuthenticatedClient {
    crate::gateway::auth::AuthenticatedClient {
        name: "preview-admin".into(),
        admin: true,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
        principal: crate::gateway::auth::principal_of("preview-admin-key"),
        ..crate::gateway::auth::anonymous_client()
    }
}

/// One `POST /ui/api/previews` with `body`, straight into the handler.
async fn posted(
    state: &std::sync::Arc<crate::gateway::router::AppState>,
    body: &Value,
) -> (u16, Value) {
    use axum::extract::{Extension, Json, State};
    let request = serde_json::from_value(body.clone()).expect("preview body");
    let guard = crate::gateway::ui::guard::Guard::for_route(
        crate::gateway::ui::routes::UI_PREVIEWS,
        &axum::http::Method::POST,
        Some(admin()),
    );
    let response = crate::gateway::ui::preview::preview_backend(
        State(std::sync::Arc::clone(state)),
        Extension(state.live_config.generation()),
        guard,
        Json(request),
    )
    .await;
    opened(response).await
}

/// ROUTE.1's first clause: describe admits a command server and mints a
/// token, and the confirmed run goes to the sandbox's start and lists.
#[tokio::test(flavor = "current_thread")]
async fn the_handler_sends_a_confirmed_command_preview_to_the_sandbox() {
    let (state, _store) = crate::gateway::router::tests::audience_state(
        &crate::config::AuthConfig::default(),
        (None, None),
        |meta| meta,
    )
    .await;
    let body = json!({"name": "f1", "command": "sh f1.sh"});
    seam::script(Scripted::host(vec![Ok(())]));
    let (status, described) = posted(&state, &body).await;
    assert_eq!(status, 202, "describe: {described}");
    let confirm = described["confirm"].as_str().expect("a token").to_owned();

    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    let mut confirmed_body = body;
    confirmed_body["confirm"] = json!(confirm);
    let (status, listed) = posted(&state, &confirmed_body).await;
    assert_eq!(status, 200, "run: {listed}");
    assert_eq!(seam::started_with(), vec![(f1_target(), Vec::new())]);
    assert_eq!(listed["tools"].as_array().map(Vec::len), Some(2));
    assert_eq!(listed["preview"]["isolation"]["os"], json!("linux"));
}

// ── Run: the listing and the isolation (ROUTE.1, D6) ────────────────────────

/// R3: the tools, and the isolation exactly as the start returned it.
#[tokio::test(flavor = "current_thread")]
async fn r3_run_lists_tools_and_shows_only_the_returned_isolation() {
    let (_server, response) = run_f1(&[("TOOLS", &two_tools())]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    let listed: Vec<(&str, &str)> = body["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| {
            (
                tool["name"].as_str().unwrap_or_default(),
                tool["class"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(listed, [("a", "read"), ("b", "write")]);
    assert_eq!(
        body["preview"]["isolation"],
        json!({
            "os": "linux",
            "readable": ["/usr", "/etc/ssl"],
            "hidden": ["/etc/shadow"],
            "writable": ["/home/preview"],
            "network": {"fetch": "registry.npmjs.org", "run": "none"},
            "cleanup": "process namespace killed",
        })
    );
    assert!(body["preview"]["teardown"]["ms"].is_u64(), "teardown time");
}

/// R5o: an empty listing is still a listing.
#[tokio::test(flavor = "current_thread")]
async fn r5o_an_empty_listing_answers_200() {
    let (_server, response) = run_f1(&[]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    assert_eq!(body["tools"], json!([]));
}

/// R5p: exiting just after the listing is not a failure.
#[tokio::test(flavor = "current_thread")]
async fn r5p_an_exit_after_the_listing_answers_200() {
    let (_server, response) = run_f1(&[("TOOLS", &two_tools()), ("EXIT_AFTER_LIST", "1")]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    assert_eq!(body["tools"].as_array().map(Vec::len), Some(2));
}

/// R5i: a `tools` that is no array. The shared listing refuses that page,
/// and the route names it with the design's own text.
#[tokio::test(flavor = "current_thread")]
async fn r5i_a_tools_member_that_is_no_array_is_malformed() {
    let (_server, response) = run_f1(&[("TOOLS", "\"x\"")]).await;
    failed_with(response, PreviewFailure::Malformed).await;
}

/// An initialize refused for its revision and then accepted on the retry
/// leaves no error behind: a later listing failure is named for itself, not
/// as the initialize's code.
#[tokio::test(flavor = "current_thread")]
async fn an_error_answer_retried_away_is_not_reported_later() {
    let (_server, response) = run_f1(&[
        (
            "ON_INIT_ONCE",
            r#"error:{"code":-32602,"message":"Unsupported protocol version (supported versions: 2025-06-18)"}"#,
        ),
        ("TOOLS", "\"x\""),
    ])
    .await;
    failed_with(response, PreviewFailure::Malformed).await;
}

/// R5j (lead deviation 2026-12-07): the listing URL previews share keeps a
/// nameless entry out of the listing and answers 200.
#[tokio::test(flavor = "current_thread")]
async fn r5j_a_nameless_entry_is_left_out() {
    let (_server, response) = run_f1(&[("TOOLS", r#"[{"description":"no name"}]"#)]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    assert_eq!(body["tools"], json!([]));
}

/// R5n (lead deviation 2026-12-07): an initialize result that names no
/// revision takes the proposal, as for a configured stdio backend.
#[tokio::test(flavor = "current_thread")]
async fn r5n_no_named_revision_takes_the_proposal() {
    let (_server, response) = run_f1(&[
        (
            "ON_INIT",
            r#"raw:{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#,
        ),
        ("TOOLS", &two_tools()),
    ])
    .await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
}

/// R12b: the first proposal is the configured revision, else the latest.
#[tokio::test(flavor = "current_thread")]
async fn r12b_the_first_proposal_is_the_configured_revision() {
    for (configured, expected) in [(Some("2025-03-26"), "2025-03-26"), (None, "2025-11-25")] {
        let (server, started) = f1(&[]);
        seam::script(Scripted::started(started));
        let _ = confirmed(fresh_key(), configured).await;
        let first = server.lines().first().cloned().unwrap_or_default();
        let wanted = format!(r#""protocolVersion":"{expected}""#);
        assert!(first.contains(&wanted), "first initialize: {first}");
    }
}

/// R7: a server request gets the fixed refusal and nothing of it shows.
#[tokio::test(flavor = "current_thread")]
async fn r7_a_server_request_gets_the_fixed_refusal() {
    let (server, response) = run_f1(&[
        (
            "BEFORE",
            r#"{"jsonrpc":"2.0","id":"s1","method":"roots/list"}"#,
        ),
        ("TOOLS", &two_tools()),
    ])
    .await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    let lines = server.lines();
    assert_eq!(
        lines.len(),
        4,
        "initialize, refusal, initialized, tools/list: {lines:?}"
    );
    let refusal: Value = serde_json::from_str(&lines[1]).expect("refusal line");
    assert_eq!(refusal["id"], json!("s1"));
    assert_eq!(refusal["error"]["code"], json!(-32601));
}

/// R9c: a megabyte on stderr before the first answer does not stall it.
#[tokio::test(flavor = "current_thread")]
async fn r9c_stderr_is_drained() {
    let (_server, response) = run_f1(&[("STDERR_BYTES", "1048576"), ("TOOLS", &two_tools())]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
}

// ── Run: the closed failure set (D5) ────────────────────────────────────────

/// R4: stderr is never read for meaning: a forged helper line is an exit.
#[tokio::test(flavor = "current_thread")]
async fn r4_a_forged_refusal_on_stderr_is_an_exit() {
    let (_server, response) = run_f1(&[
        (
            "STDERR_LINE",
            "preview-sandbox: refused at CANARY-4 binding",
        ),
        ("ON_INIT", "exit:3"),
    ])
    .await;
    failed_with(response, PreviewFailure::Exited).await;
}

/// R5a, R5q: an exit and a kill before the answer read the same.
#[tokio::test(flavor = "current_thread")]
async fn r5a_r5q_an_exit_or_a_kill_before_the_answer() {
    for knob in ["exit:7", "kill"] {
        let (_server, response) = run_f1(&[("ON_INIT", knob)]).await;
        failed_with(response, PreviewFailure::Exited).await;
    }
}

/// R5b: output shut while the server stays alive.
#[tokio::test(flavor = "current_thread")]
async fn r5b_output_shut_while_alive() {
    let (_server, response) = run_f1(&[("ON_INIT", "close-out")]).await;
    failed_with(response, PreviewFailure::OutputClosed).await;
}

/// R5c: the route's next write finds the input shut.
#[tokio::test(flavor = "current_thread")]
async fn r5c_the_next_write_finds_the_input_shut() {
    let (_server, response) = run_f1(&[("ON_INIT", "close-in")]).await;
    failed_with(response, PreviewFailure::InputClosed).await;
}

/// R5k: writing the fixed refusal finds the input shut.
#[tokio::test(flavor = "current_thread")]
async fn r5k_the_refusal_write_finds_the_input_shut() {
    let (_server, response) = run_f1(&[
        ("ON_INIT", "close-in"),
        (
            "CLOSED_LINE",
            r#"{"jsonrpc":"2.0","id":"s1","method":"roots/list"}"#,
        ),
    ])
    .await;
    failed_with(response, PreviewFailure::InputClosed).await;
}

/// R5d, R5e: a frame that is not JSON, and an error that is not JSON-RPC.
#[tokio::test(flavor = "current_thread")]
async fn r5d_r5e_frames_that_are_not_json_rpc() {
    for knobs in [
        [("BEFORE", "not json {")],
        [("ON_INIT", "error:\"CANARY-5e\"")],
    ] {
        let (_server, response) = run_f1(&knobs).await;
        failed_with(response, PreviewFailure::NotJsonRpc).await;
    }
}

/// R5f, R5g: a JSON-RPC error answer names its method and code, never its
/// message.
#[tokio::test(flavor = "current_thread")]
async fn r5f_r5g_error_answers_name_method_and_code() {
    let cases = [
        (
            ("ON_INIT", r#"error:{"code":-32001,"message":"CANARY-5f"}"#),
            PreviewFailure::ErrorCode {
                method: "initialize",
                code: -32001,
            },
        ),
        (
            ("ON_LIST", r#"error:{"code":-32602,"message":"CANARY-5g"}"#),
            PreviewFailure::ErrorCode {
                method: "tools/list",
                code: -32602,
            },
        ),
    ];
    for (knob, failure) in cases {
        let (_server, response) = run_f1(&[knob]).await;
        failed_with(response, failure).await;
    }
}

/// R5h: a revision the gateway does not speak.
#[tokio::test(flavor = "current_thread")]
async fn r5h_an_unsupported_selected_revision() {
    let (_server, response) = run_f1(&[("SELECTS", "1999-01-01")]).await;
    failed_with(response, PreviewFailure::UnsupportedVersion).await;
}

/// R6a: a frame past the pipe's cap. The cap's exact edge and the total
/// budget are the pipe's own rows.
#[tokio::test(flavor = "current_thread")]
async fn r6a_a_frame_past_the_cap() {
    // F1 writes the 4 MiB pad itself: a knob that size would not fit in
    // the environment.
    let pad = (4 * 1024 * 1024).to_string();
    let knob = format!("pad:{pad}");
    let (_server, response) = run_f1(&[("ON_INIT", &knob)]).await;
    failed_with(response, PreviewFailure::FrameOverCap).await;
}

/// R5m: the failure set's statuses and texts. The route's own texts are
/// pinned here, beside their definition; the pipe's come from the pipe.
#[test]
fn r5m_failure_texts_and_statuses() {
    let own = [
        (
            PreviewFailure::Deadline,
            504,
            "the server did not answer within 30 s",
        ),
        (
            PreviewFailure::Exited,
            502,
            "the server exited before it answered",
        ),
        (
            PreviewFailure::OutputClosed,
            502,
            "the server closed its output before it answered",
        ),
        (
            PreviewFailure::ErrorCode {
                method: "tools/list",
                code: -5,
            },
            502,
            "tools/list failed: error code -5",
        ),
        (
            PreviewFailure::UnsupportedVersion,
            502,
            "the server selected an unsupported protocol version",
        ),
        (
            PreviewFailure::TeardownOverdue,
            500,
            "the preview did not finish tearing down within 5 s",
        ),
        (
            PreviewFailure::Malformed,
            502,
            "the server's tools/list result is malformed",
        ),
        (
            PreviewFailure::Protocol,
            502,
            "the server broke the MCP protocol",
        ),
    ];
    for (failure, status, text) in own {
        assert_eq!(failure.to_string(), text);
        assert_eq!(failure.status().as_u16(), status, "{text}");
    }
    let piped = [
        (PreviewFailure::InputClosed, PipeFailure::InputClosed),
        (PreviewFailure::NotJsonRpc, PipeFailure::NotJsonRpc),
        (PreviewFailure::FrameOverCap, PipeFailure::FrameOverCap),
        (PreviewFailure::OverBudget, PipeFailure::OverBudget),
    ];
    for (failure, pipe) in piped {
        assert_eq!(failure.to_string(), pipe.to_string());
        assert_eq!(failure.status().as_u16(), 502);
    }
}

// ── One clock, teardown before the answer, Busy until the reap (D1, D4) ─────

/// A start refused before the deadline answers 422 with that refusal.
#[tokio::test(flavor = "current_thread")]
async fn a_start_refusal_answers_422_with_its_text() {
    let refusal = Refusal::Step("binding".to_owned());
    seam::script(Scripted::refused_after(Duration::ZERO, refusal.clone()));
    let response = confirmed(fresh_key(), None).await;
    answered(response, 422, &refusal.to_string()).await;
}

/// R8a: a refusal 1 ms before the deadline is that refusal; one at the
/// deadline is the deadline's answer.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r8a_a_refusal_at_the_deadline_is_the_deadlines() {
    let early = Refusal::Step("z".to_owned());
    seam::script(Scripted::refused_after(
        Duration::from_millis(29_999),
        early.clone(),
    ));
    answered(confirmed(fresh_key(), None).await, 422, &early.to_string()).await;
    seam::script(Scripted::refused_after(
        Duration::from_secs(30),
        Refusal::Step("w".to_owned()),
    ));
    failed_with(confirmed(fresh_key(), None).await, PreviewFailure::Deadline).await;
}

/// R8b, R30: a start that overruns is answered at 30 s while it still runs,
/// and Busy stays taken until it returns and its process is reaped.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r8b_an_overrunning_start_is_answered_at_the_deadline() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started_after(Duration::from_secs(40), started));
    let key = fresh_key();
    let began = tokio::time::Instant::now();
    let response = confirmed(key, None).await;
    assert_eq!(
        began.elapsed(),
        Duration::from_secs(30),
        "answered at the deadline"
    );
    assert_eq!(seam::starts_finished(), 0, "the start still runs");
    failed_with(response, PreviewFailure::Deadline).await;
    assert!(
        Busy::for_key(key).is_none(),
        "Busy kept while the start runs"
    );
    assert!(
        freed_within(key, Duration::from_secs(20)).await,
        "freed after the reap"
    );
    assert_eq!(seam::starts_finished(), 1);
}

/// R9: while the first run reaps, a second finds Busy taken; the first
/// answers only once reaped.
#[tokio::test(flavor = "current_thread")]
async fn r9_busy_until_the_reap_then_the_answer() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::gate_reap();
    let key = fresh_key();
    let first = tokio::spawn(confirmed(key, None));
    // Synchronised on the seam, not on a clock: the first run is now inside
    // its reap, held at the gate.
    while !seam::reap_waiting() {
        tokio::task::yield_now().await;
    }
    assert!(
        Busy::for_key(key).is_none(),
        "a second run finds Busy taken"
    );
    seam::open_gate();
    let (status, _) = opened(first.await.expect("run task")).await;
    assert_eq!(status, 200);
    assert_eq!(seam::reaps(), 1, "reaped before the answer");
    assert!(Busy::for_key(key).is_some(), "free once answered");
}

/// R9b: a reap past 5 s answers 500 at the cap and keeps Busy until the
/// wait returns; a 4.9 s reap answers the usual 200. The listing runs on
/// the wall clock; the reap seam pauses tokio's clock once the real wait
/// returned, so the cap and the delay are exact.
#[tokio::test(flavor = "current_thread")]
async fn r9b_a_slow_reap_answers_500_and_keeps_busy() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    seam::delay_reap_paused(Duration::from_secs(6));
    let key = fresh_key();
    failed_with(confirmed(key, None).await, PreviewFailure::TeardownOverdue).await;
    assert_eq!(seam::reaps(), 0, "the wait is still held");
    assert!(Busy::for_key(key).is_none(), "Busy kept until the reap");
    assert!(freed_within(key, Duration::from_secs(20)).await);
    assert_eq!(seam::reaps(), 1);

    tokio::time::resume();
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    seam::delay_reap_paused(Duration::from_millis(4_900));
    let (status, body) = opened(confirmed(fresh_key(), None).await).await;
    assert_eq!(status, 200, "body {body}");
}

/// R34: a start that hands back its unreaped process answers 500, and Busy
/// is kept until that process is reaped.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r34_an_unreaped_start_answers_500_and_keeps_busy() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::unreaped(
        started.child,
        Refusal::Step("binding".to_owned()),
    ));
    seam::delay_reap(Duration::from_secs(6));
    let key = fresh_key();
    failed_with(confirmed(key, None).await, PreviewFailure::TeardownOverdue).await;
    assert!(Busy::for_key(key).is_none(), "Busy kept until the reap");
    assert!(freed_within(key, Duration::from_secs(20)).await);
    assert_eq!(seam::reaps(), 1);
}

/// D4: a wait that fails confirms no reap, so the preview answers that its
/// teardown did not finish and Busy stays taken: the next preview is refused
/// as busy rather than started beside a process that may still exist.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_reap_keeps_busy_taken() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::fail_reap();
    let key = fresh_key();
    failed_with(confirmed(key, None).await, PreviewFailure::TeardownOverdue).await;
    // The answer came after the reaper ended, so its guard has already kept
    // or let go of Busy: no window to wait out.
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a failed reap"
    );
}

/// D4: a reaper that panics before the reap is confirmed must not release
/// Busy as it unwinds: the next preview is refused as busy.
#[tokio::test(flavor = "current_thread")]
async fn a_panicking_reaper_keeps_busy_taken() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::panic_reap();
    let key = fresh_key();
    failed_with(confirmed(key, None).await, PreviewFailure::TeardownOverdue).await;
    // The handler saw the reaper's panic at its join, after the unwind.
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a reaper panic"
    );
}

/// D4: a reaper cancelled before its first poll has not confirmed a reap,
/// so Busy stays taken. On a current-thread runtime the spawned task cannot
/// run before this row yields, so the abort lands before it starts.
#[tokio::test(flavor = "current_thread")]
async fn a_reaper_aborted_before_it_runs_keeps_busy_taken() {
    let (_server, started) = f1(&[]);
    let key = fresh_key();
    let busy = Busy::for_key(key).expect("the row's key is free");
    let reaper = spawn_reaper(started.child, busy);
    reaper.abort();
    let ended = reaper.await.expect_err("the reaper was aborted");
    assert!(ended.is_cancelled(), "cancelled, not panicked: {ended}");
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a reaper aborted before it ran"
    );
}
