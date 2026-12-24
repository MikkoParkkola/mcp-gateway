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
//! ahead of its first answer, `STDERR_BYTES` / `STDERR_LINE` its stderr
//! (and `STDERR_HOLD` a writer that keeps it open),
//! and `RECORD` the file that gets every line it reads.

use std::path::PathBuf;
use std::time::Duration;

use axum::response::Response;
use serde_json::{Value, json};

use super::seam::{self, Scripted};
use super::{End, PreviewFailure, admit, protected_dir, run};
use crate::gateway::ui::preview::Busy;
use crate::preview_sandbox::{Isolation, Network, Refusal, Started, Target};
use crate::transport::PipeFailure;

/// F1. `reply RESULT` answers the line just read; `act KNOB RESULT` applies
/// a knob: `exit:N`, `kill`, `close-out`, `close-in` (stdin shut, then
/// `$CLOSED_LINE` or the normal reply), `close-in-exit:N` (stdin shut, the
/// reply, then exit N), `error:JSON`, `raw:TEXT`, or none.
/// The two closing knobs `exec` their wait, so killing F1 leaves no orphan.
const F1: &str = r#"
reply() { printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$1"; }
act() {
    case "$1" in
        exit:*) exit "${1#exit:}" ;;
        kill) kill -9 $$ ;;
        close-out) exec 1>&-; exec sleep 300 ;;
        close-in-exit:*) exec 0<&-; reply "$2"; exit "${1#close-in-exit:}" ;;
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
# A writer that keeps stderr open (only stderr) for STDERR_HOLD seconds.
[ -z "$STDERR_HOLD" ] || sleep "$STDERR_HOLD" </dev/null >/dev/null &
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
    f1_on("linux", knobs)
}

/// [`f1`] reported as a preview on `os`.
fn f1_on(os: &'static str, knobs: &[(&str, &str)]) -> (Server, Started) {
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
    let isolation = Isolation { os, ..isolation() };
    let started = Started::new(child, isolation).expect("F1's stdio is piped");
    (Server(folder), started)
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
        memory: "a hard limit: no process of the preview can map more than 4 GiB (RLIMIT_AS)",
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
    run_f1_on("linux", knobs).await
}

async fn run_f1_on(os: &'static str, knobs: &[(&str, &str)]) -> (Server, Response) {
    let (server, started) = f1_on(os, knobs);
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
            "memory": "a hard limit: no process of the preview can map more than 4 GiB (RLIMIT_AS)",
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
    failed_with(response, exited(3)).await;
}

fn exited(code: i32) -> PreviewFailure {
    PreviewFailure::Exited(Some(End::Status(code)))
}

/// R5a, R5q: an exit and a kill before the answer, each with how it ended.
#[tokio::test(flavor = "current_thread")]
async fn r5a_r5q_an_exit_or_a_kill_before_the_answer() {
    let cases = [
        ("exit:7", exited(7)),
        ("kill", PreviewFailure::Exited(Some(End::Signal(9)))),
    ];
    for (knob, failure) in cases {
        let (_server, response) = run_f1(&[("ON_INIT", knob)]).await;
        failed_with(response, failure).await;
    }
}

/// The helper's refusal line, as a macOS helper writes it.
const HELPER_LINE: &str = "preview-sandbox: refused at the interpreter (node --version)";

/// On macOS, where the helper's last steps run after the start, an exit 97
/// with the helper's own refusal line is that step's refusal (422).
#[tokio::test(flavor = "current_thread")]
async fn a_mac_exit_97_with_the_helpers_line_is_its_refusal() {
    let knobs = [("STDERR_LINE", HELPER_LINE), ("ON_INIT", "exit:97")];
    let (_server, response) = run_f1_on("macos", &knobs).await;
    let step = Refusal::Step("the interpreter (node --version)".to_owned());
    answered(response, 422, &step.to_string()).await;
}

/// Kills "the line counts only at the end of stderr": a writer holds stderr
/// open for 60 s past the exit, twice what the row allows for the answer, so
/// a route that waited for stderr to close could not answer in time; a line
/// already read still answers the refusal. Only this row starts the writer.
#[tokio::test(flavor = "current_thread")]
async fn a_line_read_counts_while_stderr_stays_open() {
    let knobs = [
        ("STDERR_LINE", HELPER_LINE),
        ("STDERR_HOLD", "60"),
        ("ON_INIT", "exit:97"),
    ];
    let (_server, response) =
        tokio::time::timeout(Duration::from_secs(30), run_f1_on("macos", &knobs))
            .await
            .expect("answered within 30 s while stderr stays open");
    let step = Refusal::Step("the interpreter (node --version)".to_owned());
    answered(response, 422, &step.to_string()).await;
}

/// Kills "the kept line is believed as it comes": a line with a control
/// character, one past the cap, one on any other exit, and any line on
/// Linux (whose helper refuses before the start) all read as a plain exit.
#[tokio::test(flavor = "current_thread")]
async fn a_refusal_line_counts_only_in_the_helpers_own_shape_and_place() {
    let tabbed = format!("{HELPER_LINE}\tmore");
    let long = format!("{HELPER_LINE}{}", "a".repeat(600));
    let cases: [(&str, &str, &str, i32); 4] = [
        ("macos", &tabbed, "exit:97", 97),
        ("macos", &long, "exit:97", 97),
        ("macos", HELPER_LINE, "exit:3", 3),
        ("linux", HELPER_LINE, "exit:97", 97),
    ];
    for (os, line, knob, code) in cases {
        let (_server, response) = run_f1_on(os, &[("STDERR_LINE", line), ("ON_INIT", knob)]).await;
        failed_with(response, exited(code)).await;
    }
}

/// A refusal line of `len` bytes, its newline not counted.
fn line_of(len: usize) -> String {
    let prefix = "preview-sandbox: refused at ";
    format!("{prefix}{}", "a".repeat(len - prefix.len()))
}

/// Kills an off-by-one at the cap: a 512-byte line counts, a 513-byte one
/// does not, and a good line after a long one still counts.
#[tokio::test(flavor = "current_thread")]
async fn the_kept_line_cap_is_512_bytes() {
    let at_cap = line_of(512);
    let step = |line: &str| Refusal::Step(line["preview-sandbox: refused at ".len()..].to_owned());
    let (_server, response) =
        run_f1_on("macos", &[("STDERR_LINE", &at_cap), ("ON_INIT", "exit:97")]).await;
    answered(response, 422, &step(&at_cap).to_string()).await;
    let past = line_of(513);
    let (_server, response) =
        run_f1_on("macos", &[("STDERR_LINE", &past), ("ON_INIT", "exit:97")]).await;
    failed_with(response, exited(97)).await;
    let both = format!("{}\n{HELPER_LINE}", line_of(600));
    let (_server, response) =
        run_f1_on("macos", &[("STDERR_LINE", &both), ("ON_INIT", "exit:97")]).await;
    answered(response, 422, &step(HELPER_LINE).to_string()).await;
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

/// Kills "a closed input is never read as the exit": a command that shuts
/// its input, answers and exits is met first as a closed input on the
/// route's next write, and answered with how it ended.
#[tokio::test(flavor = "current_thread")]
async fn an_exit_met_as_a_closed_input_is_the_exit() {
    let (_server, response) = run_f1(&[("ON_INIT", "close-in-exit:4")]).await;
    failed_with(response, exited(4)).await;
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

/// The overdue teardown's text: each system names its own bound.
#[cfg(not(target_os = "macos"))]
const TEARDOWN_TEXT: &str = "the preview did not finish tearing down within 5 s";
#[cfg(target_os = "macos")]
const TEARDOWN_TEXT: &str = "the preview did not finish tearing down within 22 s";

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
            exited(7),
            502,
            "the command exited before it answered (exit 7)",
        ),
        (
            PreviewFailure::Exited(Some(End::Signal(9))),
            502,
            "the command exited before it answered (signal 9)",
        ),
        (
            PreviewFailure::Exited(None),
            502,
            "the command exited before it answered",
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
        (PreviewFailure::TeardownOverdue, 500, TEARDOWN_TEXT),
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

// The clock and teardown rows (one deadline, Busy until a confirmed reap)
// live in their own file, which uses this one's fixtures.
#[path = "preview_sandbox_clock_tests.rs"]
mod clock;
