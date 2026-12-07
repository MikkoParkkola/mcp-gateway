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
use tokio::process::Child;

use super::Busy;
use crate::backend::PreviewListing;
use crate::preview_sandbox::{Refusal, StartFailed, Started, Target};
use crate::protocol::JsonRpcResponse;
use crate::transport::{PipeFailure, PreviewPipe, Transport, preview_handshake};

/// How a command preview ended badly. Closed set: every text is the
/// gateway's own, with at most a method name and a numeric code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewFailure {
    Deadline,
    Exited,
    OutputClosed,
    InputClosed,
    NotJsonRpc,
    ErrorCode { method: &'static str, code: i32 },
    UnsupportedVersion,
    FrameOverCap,
    OverBudget,
    TeardownOverdue,
    /// A listing the shared drain refused as unreadable (no JSON-RPC error
    /// and no pipe failure behind it).
    Malformed,
    Protocol,
}

impl PreviewFailure {
    pub(super) fn status(self) -> StatusCode {
        return StatusCode::OK;
        match self {
            Self::Deadline => StatusCode::GATEWAY_TIMEOUT,
            Self::TeardownOverdue => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_GATEWAY,
        }
    }

    fn answer(self) -> Response {
        super::flat_error(self.status(), self.to_string()).into_response()
    }
}

impl std::fmt::Display for PreviewFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        return f.write_str("red");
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

/// The loaded config file's folder, which the sandbox hides as well; with no
/// config file loaded, nothing beyond the sandbox's own list (D8).
pub(super) fn protected_dir(config_path: Option<&Path>) -> Vec<PathBuf> {
    return Vec::new();
    config_path
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .into_iter()
        .collect()
}

/// Whether describe may offer `target` a preview: the command's own plan
/// first, then the host (D1, D2). No token is minted on a refusal.
pub(super) async fn admit(target: &Target) -> Result<(), Refusal> {
    return Ok(());
    crate::preview_sandbox::check(target)?;
    host().await
}

async fn host() -> Result<(), Refusal> {
    #[cfg(test)]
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
    return super::flat_error(StatusCode::NOT_IMPLEMENTED, "red").into_response();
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
    if tokio::time::timeout_at(deadline, start_returned).await.is_err() {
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
            mut child,
            isolation,
        } = match started {
            Ok(started) => started,
            Err(failed) => return self.refused(*failed, busy),
        };
        let listed = self.list(&mut child).await;
        // Teardown before any answer: SIGKILL to unshare takes the
        // namespace's PID 1 and everything in it; the reaper holds Busy.
        let _ = child.start_kill();
        let closing = tokio::time::Instant::now();
        let reaper = tokio::spawn(async move {
            reap(child).await;
            drop(busy);
        });
        if tokio::time::timeout(super::TEARDOWN_CAP, reaper).await.is_err() {
            return PreviewFailure::TeardownOverdue.answer();
        }
        let teardown = closing.elapsed();
        match listed {
            Err(failure) => failure.answer(),
            Ok(listing) => {
                let mut body = super::listed_body(&listing, self.described, self.began.elapsed());
                body["preview"]["isolation"] = serde_json::to_value(&isolation).unwrap_or_default();
                body["preview"]["teardown"] = serde_json::json!({"ms": super::millis(teardown)});
                axum::Json(body).into_response()
            }
        }
    }

    /// A refused start: its own text before the deadline, the deadline's
    /// answer at or after it, and a process it could not reap kept with
    /// Busy until it is.
    fn refused(&self, failed: StartFailed, busy: Busy) -> Response {
        if let Some(child) = failed.unreaped {
            tokio::spawn(async move {
                reap(child).await;
                drop(busy);
            });
            return PreviewFailure::TeardownOverdue.answer();
        }
        if tokio::time::Instant::now() >= self.deadline {
            return PreviewFailure::Deadline.answer();
        }
        super::flat_error(StatusCode::UNPROCESSABLE_ENTITY, failed.refusal.to_string())
            .into_response()
    }

    /// The handshake and the listing over the child's pipes, by the deadline.
    async fn list(&self, child: &mut Child) -> Result<PreviewListing, PreviewFailure> {
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(PreviewFailure::Protocol);
        };
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(drain(stderr));
        }
        let pipe = PreviewPipe::new(stdin, stdout);
        let tap = Tap {
            pipe: &pipe,
            error: parking_lot::Mutex::new(None),
        };
        let steps = async {
            preview_handshake(&tap, self.configured.as_deref())
                .await
                .map_err(|_| Phase::Handshake)?;
            crate::backend::list_tools_for_preview(&self.name, &tap)
                .await
                .map_err(|_| Phase::Listing)
        };
        let outcome = match tokio::time::timeout_at(self.deadline, steps).await {
            Err(_) => Err(PreviewFailure::Deadline),
            Ok(Ok(listing)) => Ok(listing),
            Ok(Err(phase)) => Err(classify(&pipe, &tap, phase, child).await),
        };
        let _ = pipe.close().await;
        outcome
    }
}

/// The pipe, noting the method and code of a JSON-RPC error answer, so a
/// failed handshake or listing names them without the server's own text.
struct Tap<'a> {
    pipe: &'a PreviewPipe,
    error: parking_lot::Mutex<Option<(&'static str, i32)>>,
}

#[async_trait::async_trait]
impl Transport for Tap<'_> {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let answer = self.pipe.request(method, params).await?;
        if let Some(error) = &answer.error {
            let named = match method {
                "initialize" => Some("initialize"),
                "tools/list" => Some("tools/list"),
                _ => None,
            };
            if let Some(named) = named {
                *self.error.lock() = Some((named, error.code));
            }
        }
        Ok(answer)
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> crate::Result<()> {
        self.pipe.notify(method, params).await
    }

    fn is_connected(&self) -> bool {
        self.pipe.is_connected()
    }

    async fn close(&self) -> crate::Result<()> {
        self.pipe.close().await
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
async fn classify(pipe: &PreviewPipe, tap: &Tap<'_>, phase: Phase, child: &mut Child) -> PreviewFailure {
    match pipe.failure() {
        Some(PipeFailure::OutputEnded) => {
            let until = tokio::time::Instant::now() + EXIT_GRACE;
            loop {
                if matches!(child.try_wait(), Ok(Some(_))) {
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
        None => match (*tap.error.lock(), phase) {
            (Some((method, code)), _) => PreviewFailure::ErrorCode { method, code },
            (None, Phase::Handshake) => PreviewFailure::UnsupportedVersion,
            (None, Phase::Listing) => PreviewFailure::Protocol,
        },
    }
}

/// The sandbox's start, or the row's scripted one.
async fn start(
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Box<StartFailed>> {
    #[cfg(test)]
    if let Some(scripted) = seam::start(target, protected) {
        return scripted.await;
    }
    crate::preview_sandbox::start_preview(target, protected, deadline).await
}

/// Waits for a killed child; the tokio `Child` holds its pid until then, so
/// the kill cannot reach a reused pid.
async fn reap(child: Child) {
    #[cfg(test)]
    seam::reap(child).await;
    #[cfg(not(test))]
    {
        let mut child = child;
        let _ = child.wait().await;
    }
}

/// A child's stderr, read into nothing: the stream is the package's as much
/// as the helper's, so no byte of it is kept or shown (D4, D5).
async fn drain(mut stderr: tokio::process::ChildStderr) {
    let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
}

#[cfg(test)]
#[path = "preview_command_seam.rs"]
pub(super) mod seam;

#[cfg(tp3)]
#[cfg(test)]
#[cfg(unix)]
#[path = "preview_sandbox_tests.rs"]
mod tests;
