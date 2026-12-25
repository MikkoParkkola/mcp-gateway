// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command half of `POST /ui/api/previews`: the server runs once inside
//! the preview sandbox (ADR-027), the route lists its tools over the
//! child's stdin and stdout, then tears it down.

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use super::Busy;
use crate::backend::PreviewListing;
use crate::preview_sandbox::preview::Ended;
use crate::preview_sandbox::{Preview, Refusal, StartFailed, Started, Target};
use crate::transport::{PipeFailure, PreviewPipe, Transport as _, preview_handshake};

/// How a command preview ended badly. Closed set: every text is the
/// gateway's own, with at most a method name and a numeric code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewFailure {
    Deadline,
    Exited,
    OutputClosed,
    InputClosed,
    NotJsonRpc,
    ErrorCode {
        method: &'static str,
        code: i32,
    },
    UnsupportedVersion,
    FrameOverCap,
    OverBudget,
    TeardownOverdue,
    /// The macOS memory watchdog killed the preview, for this fixed reason.
    Killed(&'static str),
    /// A listing the shared drain refused as unreadable (no JSON-RPC error
    /// and no pipe failure behind it).
    Malformed,
    Protocol,
}

impl PreviewFailure {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::Deadline => StatusCode::GATEWAY_TIMEOUT,
            Self::TeardownOverdue => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_GATEWAY,
        }
    }

    /// The failure as the route answers it; the URL preview's deadline uses
    /// it too, so the 504 has one status and one text.
    pub(super) fn answer(self) -> Response {
        super::flat_error(self.status(), self.to_string()).into_response()
    }
}

impl std::fmt::Display for PreviewFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deadline => f.write_str("the server did not answer within 30 s"),
            Self::Exited => f.write_str("the server exited before it answered"),
            Self::OutputClosed => f.write_str("the server closed its output before it answered"),
            Self::InputClosed => PipeFailure::InputClosed.fmt(f),
            Self::NotJsonRpc => PipeFailure::NotJsonRpc.fmt(f),
            Self::ErrorCode { method, code } => write!(f, "{method} failed: error code {code}"),
            Self::UnsupportedVersion => {
                f.write_str("the server selected an unsupported protocol version")
            }
            Self::FrameOverCap => PipeFailure::FrameOverCap.fmt(f),
            Self::OverBudget => PipeFailure::OverBudget.fmt(f),
            Self::TeardownOverdue => {
                f.write_str("the preview did not finish tearing down within 5 s")
            }
            Self::Killed(cause) => write!(f, "the preview was killed: {cause}"),
            Self::Malformed => f.write_str("the server's tools/list result is malformed"),
            Self::Protocol => f.write_str("the server broke the MCP protocol"),
        }
    }
}

/// A command server's typed command as the sandbox's target, with the
/// revision it is configured to propose; `None` for any other transport.
pub(super) fn command_of(
    backend: &crate::config::BackendConfig,
) -> Option<Result<(Target, Option<String>), Refusal>> {
    let crate::config::TransportConfig::Stdio {
        command,
        protocol_version,
        ..
    } = &backend.transport
    else {
        return None;
    };
    let mut parts = crate::transport::split_command(command)
        .unwrap_or_default()
        .into_iter();
    let Some(program) = parts.next() else {
        return Some(Err(Refusal::Command(
            "its quoting does not parse".to_owned(),
        )));
    };
    let target = Target {
        program: PathBuf::from(program),
        args: parts.map(Into::into).collect(),
    };
    Some(Ok((target, protocol_version.clone())))
}

/// A refusal as describe answers it: 422 with the refusal's own text.
pub(super) fn refused(refusal: &Refusal) -> Response {
    super::flat_error(StatusCode::UNPROCESSABLE_ENTITY, refusal.to_string()).into_response()
}

/// A confirmed command preview on `state`'s gateway, hiding the loaded
/// config file's folder as well.
pub(super) async fn run_on(
    state: &crate::gateway::router::AppState,
    busy: Busy,
    name: String,
    (target, configured): (Target, Option<String>),
    described: Value,
) -> Response {
    let config_path = state
        .meta_mcp
        .reload_context()
        .map(|context| context.config_path.clone());
    let protected = protected_dir(config_path.as_deref());
    run(busy, name, target, protected, configured, described).await
}

/// The loaded config file's folder, which the sandbox hides as well; with no
/// config file loaded, nothing beyond the sandbox's own list (D8).
pub(super) fn protected_dir(config_path: Option<&Path>) -> Vec<PathBuf> {
    config_path
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .into_iter()
        .collect()
}

/// Whether describe may offer `target` a preview: the command's own plan
/// first, then the host (D1, D2). No token is minted on a refusal.
pub(super) async fn admit(target: &Target) -> Result<(), Refusal> {
    crate::preview_sandbox::check(target)?;
    host().await
}

async fn host() -> Result<(), Refusal> {
    #[cfg(all(test, unix))]
    if let Some(answer) = seam::host() {
        return answer;
    }
    crate::preview_sandbox::availability().await
}

/// One confirmed command preview, on one 30 s clock (D1).
///
/// The start is never cancelled from outside: a dropped start could leave a
/// launched child nobody reaps. So the run is a task that holds `busy` to the
/// end, and this request waits for it with the deadline only until the start
/// returns (504 there; the task goes on and keeps Busy until its process is
/// reaped). From then on the task bounds itself: the handshake and listing
/// stop at the deadline, and teardown takes at most 5 s more.
pub(super) async fn run(
    busy: Busy,
    name: String,
    target: Target,
    protected: Vec<PathBuf>,
    configured: Option<String>,
    described: Value,
) -> Response {
    let began = tokio::time::Instant::now();
    let deadline = began + super::PREVIEW_CAP;
    let (returned, start_returned) = tokio::sync::oneshot::channel();
    let job = Job {
        name,
        target,
        protected,
        configured,
        described,
        began,
        deadline,
    };
    let task = tokio::spawn(job.run(busy, returned));
    // A start that returned, or a task that ended without saying so: either
    // way the task's own answer follows.
    if tokio::time::timeout_at(deadline, start_returned)
        .await
        .is_err()
    {
        return PreviewFailure::Deadline.answer();
    }
    task.await.unwrap_or_else(|_| {
        super::flat_error(StatusCode::INTERNAL_SERVER_ERROR, "the preview failed").into_response()
    })
}

/// What one run needs, moved into its task.
struct Job {
    name: String,
    target: Target,
    protected: Vec<PathBuf>,
    configured: Option<String>,
    described: Value,
    began: tokio::time::Instant,
    deadline: tokio::time::Instant,
}

impl Job {
    async fn run(self, busy: Busy, returned: tokio::sync::oneshot::Sender<()>) -> Response {
        let started = start(&self.target, &self.protected, self.deadline).await;
        let _ = returned.send(());
        let Started {
            stdin,
            stdout,
            stderr,
            isolation,
            mut preview,
        } = match started {
            Ok(started) => started,
            Err(failed) => return self.refused(*failed, busy),
        };
        let listed = self.list(stdin, stdout, stderr, &mut preview).await;
        // Teardown before any answer: the kill goes out now and takes the
        // sandbox and everything in it; the reaper holds Busy until the reap.
        let _ = preview.kill();
        let closing = tokio::time::Instant::now();
        let reaper = spawn_reaper(preview, busy);
        // Only a reap the reaper confirmed counts: a failed wait, a panicked
        // reaper or the cap passing is a teardown not known to be done.
        let ended = match tokio::time::timeout(super::TEARDOWN_CAP, reaper).await {
            Ok(Ok(ended)) => ended,
            _ => Ended::default(),
        };
        if !ended.clean {
            return overdue(&ended);
        }
        let teardown = closing.elapsed();
        match listed {
            // The watchdog's reason says more than the exit or closed pipe the
            // route saw. A finished listing stands, as after any later exit,
            // and carries the reason.
            Err(failure) => ended.cause.map_or(failure, PreviewFailure::Killed).answer(),
            Ok(listing) => {
                let mut body = super::listed_body(&listing, self.described, self.began.elapsed());
                body["preview"]["isolation"] = serde_json::to_value(&isolation).unwrap_or_default();
                body["preview"]["teardown"] = serde_json::json!({"ms": super::millis(teardown)});
                if let Some(cause) = ended.cause {
                    body["preview"]["teardown"]["cause"] = cause.into();
                }
                if let Some(group) = ended.group {
                    body["preview"]["teardown"]["group"] = group.pid.into();
                }
                if !ended.killed.is_empty() {
                    body["preview"]["teardown"]["killed"] = serde_json::json!(ended.killed);
                }
                axum::Json(body).into_response()
            }
        }
    }

    /// A refused start: its own text before the deadline, the deadline's
    /// answer at or after it, and a process it could not reap kept with
    /// Busy until it is.
    fn refused(&self, failed: StartFailed, busy: Busy) -> Response {
        if let Some(preview) = failed.unreaped {
            spawn_reaper(preview, busy);
            return PreviewFailure::TeardownOverdue.answer();
        }
        if tokio::time::Instant::now() >= self.deadline {
            return PreviewFailure::Deadline.answer();
        }
        super::flat_error(StatusCode::UNPROCESSABLE_ENTITY, failed.refusal.to_string())
            .into_response()
    }

    /// The handshake and the listing over the preview's pipes, by the
    /// deadline; its stderr is drained unread.
    async fn list(
        &self,
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: ChildStderr,
        preview: &mut Preview,
    ) -> Result<PreviewListing, PreviewFailure> {
        spawn_drain(stderr);
        let pipe = PreviewPipe::new(stdin, stdout);
        let steps = async {
            preview_handshake(&pipe, self.configured.as_deref())
                .await
                .map_err(|_| Phase::Handshake)?;
            crate::backend::list_tools_for_preview(&self.name, &pipe)
                .await
                .map_err(|_| Phase::Listing)
        };
        let outcome = match tokio::time::timeout_at(self.deadline, steps).await {
            Err(_) => Err(PreviewFailure::Deadline),
            Ok(Ok(listing)) => Ok(listing),
            Ok(Err(phase)) => Err(classify(&pipe, phase, preview).await),
        };
        let _ = pipe.close().await;
        outcome
    }
}

/// Which step a failure came from: only the handshake can refuse the
/// server's selected revision.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Handshake,
    Listing,
}

/// How long a server that closed its output has to exit before the answer
/// says it closed its output rather than exited (R5b).
const EXIT_GRACE: Duration = Duration::from_millis(100);

/// The closed failure for a step that returned an error: the pipe's own kind
/// first, then a JSON-RPC error's method and code, then the revision check.
async fn classify(pipe: &PreviewPipe, phase: Phase, preview: &mut Preview) -> PreviewFailure {
    match pipe.failure() {
        Some(PipeFailure::OutputEnded) => {
            let until = tokio::time::Instant::now() + EXIT_GRACE;
            loop {
                if matches!(preview.try_wait(), Ok(Some(_))) {
                    return PreviewFailure::Exited;
                }
                if tokio::time::Instant::now() >= until {
                    return PreviewFailure::OutputClosed;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        Some(PipeFailure::InputClosed) => PreviewFailure::InputClosed,
        Some(PipeFailure::NotJsonRpc) => PreviewFailure::NotJsonRpc,
        Some(PipeFailure::FrameOverCap) => PreviewFailure::FrameOverCap,
        Some(PipeFailure::OverBudget) => PreviewFailure::OverBudget,
        None => match (pipe.error_answer(), phase) {
            (Some((method, code)), _) => match method.as_str() {
                "initialize" => PreviewFailure::ErrorCode {
                    method: "initialize",
                    code,
                },
                "tools/list" => PreviewFailure::ErrorCode {
                    method: "tools/list",
                    code,
                },
                _ => PreviewFailure::Protocol,
            },
            (None, Phase::Handshake) => PreviewFailure::UnsupportedVersion,
            // The shared drain refuses an unreadable page (list_drain.rs).
            (None, Phase::Listing) => PreviewFailure::Malformed,
        },
    }
}

/// The answer to an end that was not clean: why the watchdog killed the
/// preview, if it did, then what the end killed and what it found and did not
/// kill. A kill that was sent is not a process seen ended, and the text says
/// so. Pids only, never a name or a path.
fn overdue(ended: &Ended) -> Response {
    let failure = PreviewFailure::TeardownOverdue;
    let mut parts = vec![failure.to_string()];
    parts.extend(ended.cause.map(ToOwned::to_owned));
    if let Some(group) = ended.group {
        let done = if group.killed { "killed" } else { "not killed" };
        parts.push(format!("process group {} {done}", group.pid));
    }
    for (what, pids) in [
        ("processes killed, end not confirmed", &ended.killed),
        ("processes found, not killed", &ended.left),
    ] {
        if !pids.is_empty() {
            let pids: Vec<String> = pids.iter().map(ToString::to_string).collect();
            parts.push(format!("{what}: {}", pids.join(", ")));
        }
    }
    if ended.unsettled && ended.left.is_empty() {
        parts.push("the scan could not confirm that no other process is left".to_owned());
    }
    super::flat_error(failure.status(), parts.join("; ")).into_response()
}

/// The sandbox's start, or the row's scripted one.
async fn start(
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Box<StartFailed>> {
    #[cfg(all(test, unix))]
    if let Some(scripted) = seam::start(target, protected) {
        return scripted.await;
    }
    crate::preview_sandbox::start_preview(target, protected, deadline).await
}

/// Ends the preview: its kill and the reap, so the kill cannot reach a reused
/// pid. How that end went.
async fn reap(preview: Preview) -> Ended {
    #[cfg(all(test, unix))]
    return seam::reap(preview).await;
    #[cfg(not(all(test, unix)))]
    preview.finish().await
}

/// Busy as the reaper holds it: let go only by [`ReapGuard::release`] after a
/// confirmed reap. Dropped any other way (a failed wait, or a panic or cancel
/// unwinding the reaper) it keeps the preview slot taken for the process's
/// life, the same as a reap that never returns (D4).
struct ReapGuard(Option<Busy>);

impl ReapGuard {
    fn release(mut self) {
        drop(self.0.take());
    }
}

impl Drop for ReapGuard {
    fn drop(&mut self) {
        if let Some(busy) = self.0.take() {
            tracing::error!(
                "a command preview's sandbox process could not be confirmed reaped; \
                 previews stay refused as busy until the gateway restarts"
            );
            std::mem::forget(busy);
        }
    }
}

/// Starts a task that ends `preview` and then lets `busy` go, so no next
/// preview starts while this one's process exists (D4). Only a confirmed
/// reap releases it; the task answers how the end went. The guard exists
/// before the task does, so a task aborted before its first poll drops the
/// guard, never a bare Busy.
fn spawn_reaper(preview: Preview, busy: Busy) -> tokio::task::JoinHandle<Ended> {
    let guard = ReapGuard(Some(busy));
    tokio::spawn(async move {
        let ended = reap(preview).await;
        if ended.clean {
            guard.release();
        }
        ended
    })
}

/// Starts a task that reads a child's stderr into nothing: the stream is the
/// package's as much as the helper's, so no byte of it is kept or shown (D4,
/// D5). It ends when the child's end of the pipe closes.
fn spawn_drain(mut stderr: tokio::process::ChildStderr) {
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
    });
}

// The seam serves the rows, which run on Unix only (their fixture is `sh`).
#[cfg(all(test, unix))]
#[path = "preview_command_seam.rs"]
pub(super) mod seam;

#[cfg(tp3)]
#[cfg(test)]
#[cfg(unix)]
#[path = "preview_sandbox_tests.rs"]
mod tests;

// The real sandbox fetches the package, so these rows are Linux-only.
#[cfg(tp3)]
#[cfg(test)]
#[cfg(target_os = "linux")]
#[path = "preview_sandbox_cold_npx_tests.rs"]
mod cold_npx_tests;

#[cfg(tp3)]
#[cfg(test)]
#[cfg(unix)]
#[path = "preview_sandbox_text_tests.rs"]
mod text_tests;
