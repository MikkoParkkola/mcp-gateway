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
use crate::preview_sandbox::{Preview, REFUSED, REFUSED_AT, Refusal, StartFailed, Started, Target};
use crate::transport::{PipeFailure, PreviewPipe, Transport as _, preview_handshake};

/// How a command preview ended badly. Closed set: every text is the
/// gateway's own, with at most a method name and a numeric code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewFailure {
    Deadline,
    /// The command ended before its first answer, with how it ended when
    /// that could be read.
    Exited(Option<End>),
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
    /// The preview's end took longer than [`TEARDOWN`].
    TeardownOverdue,
    /// The preview's end was over in time and is not confirmed.
    EndUnconfirmed,
    /// The macOS memory watchdog killed the preview, for this fixed reason.
    Killed(&'static str),
    /// A listing the shared drain refused as unreadable (no JSON-RPC error
    /// and no pipe failure behind it).
    Malformed,
    Protocol,
}

/// How a command ended: its exit status, or (Unix only, where a signal can
/// end a process) the signal that ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    Status(i32),
    #[cfg(unix)]
    Signal(i32),
}

impl End {
    fn of(status: std::process::ExitStatus) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(code) = status.code() {
            return Some(Self::Status(code));
        }
        #[cfg(unix)]
        if let Some(signal) = status.signal() {
            return Some(Self::Signal(signal));
        }
        None
    }
}

/// How long the answer waits for the preview's end. Linux kills one
/// namespace; a Mac's end also runs the watchdog's last pass, the escapee
/// scan, the leader's reap and the home image's detach, each at its own
/// limit. Each system waits for its own steps only.
#[cfg(not(target_os = "macos"))]
pub(super) const TEARDOWN: Duration = Duration::from_secs(5);
#[cfg(target_os = "macos")]
pub(super) const TEARDOWN: Duration = crate::preview_sandbox::MACOS_END_CAP;

impl PreviewFailure {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::Deadline => StatusCode::GATEWAY_TIMEOUT,
            Self::TeardownOverdue | Self::EndUnconfirmed => StatusCode::INTERNAL_SERVER_ERROR,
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
            Self::Exited(end) => {
                f.write_str("the command exited before it answered")?;
                match end {
                    Some(End::Status(code)) => write!(f, " (exit {code})"),
                    #[cfg(unix)]
                    Some(End::Signal(signal)) => write!(f, " (signal {signal})"),
                    None => Ok(()),
                }
            }
            Self::OutputClosed => f.write_str("the server closed its output before it answered"),
            Self::InputClosed => PipeFailure::InputClosed.fmt(f),
            Self::NotJsonRpc => PipeFailure::NotJsonRpc.fmt(f),
            Self::ErrorCode { method, code } => write!(f, "{method} failed: error code {code}"),
            Self::UnsupportedVersion => {
                f.write_str("the server selected an unsupported protocol version")
            }
            Self::FrameOverCap => PipeFailure::FrameOverCap.fmt(f),
            Self::OverBudget => PipeFailure::OverBudget.fmt(f),
            Self::Killed(cause) => write!(f, "the preview was killed: {cause}"),
            Self::TeardownOverdue => write!(
                f,
                "the preview did not finish tearing down within {} s",
                TEARDOWN.as_secs()
            ),
            Self::EndUnconfirmed => f.write_str("the preview's end could not be confirmed"),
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
    run(busy, name, target, protected(state), configured, described).await
}

/// What `state`'s gateway asks the sandbox to hide beyond its own list.
pub(super) fn protected(state: &crate::gateway::router::AppState) -> Vec<PathBuf> {
    let config_path = state
        .meta_mcp
        .reload_context()
        .map(|context| context.config_path.clone());
    protected_dir(config_path.as_deref())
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
/// first, then the host (D1, D2), asked with the `protected` paths a start
/// would get. No token is minted on a refusal.
pub(super) async fn admit(target: &Target, protected: Vec<PathBuf>) -> Result<(), Refusal> {
    crate::preview_sandbox::check(target)?;
    host(protected).await
}

async fn host(protected: Vec<PathBuf>) -> Result<(), Refusal> {
    #[cfg(all(test, unix))]
    if let Some(answer) = seam::host(&protected) {
        return answer;
    }
    crate::preview_sandbox::availability(protected).await
}

/// One confirmed command preview, on one 30 s clock (D1).
///
/// The start is never cancelled from outside: a dropped start could leave a
/// launched child nobody reaps. So the run is a task that holds `busy` to the
/// end, and this request waits for it with the deadline only until the start
/// returns (504 there; the task goes on and keeps Busy until its process is
/// reaped). From then on the task bounds itself: the handshake and listing
/// stop at the deadline, and the answer waits at most [`TEARDOWN`] more for
/// the preview's end.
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
        let keep = if isolation.os == "macos" {
            Keep::HelperRefusal
        } else {
            Keep::Nothing
        };
        let listed = self.list(stdin, stdout, stderr, &mut preview, keep).await;
        // Teardown before any answer: the kill goes out now and takes the
        // sandbox and everything in it; the reaper holds Busy until the reap.
        let _ = preview.kill();
        let closing = tokio::time::Instant::now();
        let known = preview.known();
        let reaper = spawn_reaper(preview, busy);
        // Only a reap the reaper confirmed counts: a failed wait, a panicked
        // reaper or the cap passing is a teardown not known to be done, and
        // the answer says what the end had told by then. Only the last of them
        // is a matter of time.
        let (ended, open) = match tokio::time::timeout(TEARDOWN, reaper).await {
            Ok(Ok(ended)) if ended.clean => (ended, None),
            Ok(Ok(ended)) => (ended, Some(PreviewFailure::EndUnconfirmed)),
            Ok(Err(_)) => (known.so_far(), Some(PreviewFailure::EndUnconfirmed)),
            Err(_) => (known.so_far(), Some(PreviewFailure::TeardownOverdue)),
        };
        if let Some(failure) = open {
            return with_end(failure, ended.cause, &ended);
        }
        let teardown = closing.elapsed();
        match listed {
            // The watchdog's reason says more than the exit or closed pipe the
            // route saw. A finished listing stands, as after any later exit,
            // and carries the reason.
            Err(failure) => match ended.cause {
                Some(cause) => with_end(PreviewFailure::Killed(cause), None, &ended),
                None => failure.answer(),
            },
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
    /// deadline. Its stderr is drained; `keep` says whether the helper's own
    /// refusal line is kept from it, for a command that exits 97 first.
    async fn list(
        &self,
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: ChildStderr,
        preview: &mut Preview,
        keep: Keep,
    ) -> Result<PreviewListing, Failed> {
        let (drain, mut kept) = spawn_drain(stderr, keep);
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
            Err(_) => Err(Failed::Route(PreviewFailure::Deadline)),
            Ok(Ok(listing)) => Ok(listing),
            Ok(Err(phase)) => match classify(&pipe, phase, preview).await {
                failure @ PreviewFailure::Exited(Some(End::Status(code)))
                    if code == i32::from(REFUSED) && keep == Keep::HelperRefusal =>
                {
                    // A line read already counts at once; one still on its way
                    // gets the exit's grace, never the end of stderr, which a
                    // process that left the group may hold open.
                    let step = tokio::time::timeout(EXIT_GRACE, kept.wait_for(Option::is_some))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .and_then(|step| step.clone());
                    match step {
                        Some(step) => Err(Failed::Helper(step)),
                        None => Err(Failed::Route(failure)),
                    }
                }
                failure => Err(Failed::Route(failure)),
            },
        };
        // The answer is known: the drain has nothing left to look for, and
        // the teardown that follows ends the process.
        drain.abort();
        let _ = pipe.close().await;
        outcome
    }
}

/// What a listing that did not finish answers: one of the route's own
/// failures, or the step a macOS helper refused at, read from its line.
enum Failed {
    Route(PreviewFailure),
    Helper(String),
}

impl Failed {
    fn answer(self) -> Response {
        match self {
            Self::Route(failure) => failure.answer(),
            Self::Helper(step) => refused(&Refusal::Step(step)),
        }
    }
}

/// The longest refusal line kept: 512 bytes, its newline not counted.
const LINE_CAP: usize = 512;

/// What the stderr drain keeps: nothing (Linux: the helper's refusals all
/// come before the start), or the helper's refusal line (macOS: its last
/// steps run after the start).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    Nothing,
    HelperRefusal,
}

/// The step in `line` when it is exactly the helper's refusal line: the
/// prefix, then a step of printable ASCII, then the newline. The helper
/// escapes every control character itself, so its own line always passes.
/// A package can still print the same shape and exit 97 on macOS: it gains
/// only a wrong sentence about its own preview, at most 512 printable
/// characters.
// ponytail: printable ASCII only, so a step naming a non-ASCII path reads as
// a plain exit 97; the helper's own escaping could widen this if it matters.
fn refusal_step(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let step = text.strip_prefix(REFUSED_AT)?;
    let printable = step.bytes().all(|b| (0x20..0x7f).contains(&b));
    (!step.is_empty() && printable).then(|| step.to_owned())
}

/// Which step a failure came from: only the handshake can refuse the
/// server's selected revision.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Handshake,
    Listing,
}

/// How long the answer waits, after a pipe failed, for the command to exit:
/// an exit seen within it wins and is named; once it is over, the pipe
/// failure stays the answer (R5b).
const EXIT_GRACE: Duration = Duration::from_millis(100);

/// The command's exit, when it ended within [`EXIT_GRACE`].
async fn exited_within(preview: &mut Preview) -> Option<PreviewFailure> {
    let status = tokio::time::timeout(EXIT_GRACE, preview.wait()).await;
    Some(PreviewFailure::Exited(End::of(status.ok()?.ok()?)))
}

/// The closed failure for a step that returned an error: the pipe's own kind
/// first (an ended output or a closed input is the exit when the command
/// ended), then a JSON-RPC error's method and code, then the revision check.
async fn classify(pipe: &PreviewPipe, phase: Phase, preview: &mut Preview) -> PreviewFailure {
    match pipe.failure() {
        Some(PipeFailure::OutputEnded) => exited_within(preview)
            .await
            .unwrap_or(PreviewFailure::OutputClosed),
        Some(PipeFailure::InputClosed) => exited_within(preview)
            .await
            .unwrap_or(PreviewFailure::InputClosed),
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

/// `failure` as the answer, then `cause`, why the watchdog killed the preview
/// when `failure` does not say it, then what the end says of the processes.
fn with_end(failure: PreviewFailure, cause: Option<&str>, ended: &Ended) -> Response {
    let mut parts = vec![failure.to_string()];
    parts.extend(cause.map(ToOwned::to_owned));
    parts.extend(ended.unconfirmed());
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

/// Starts a task that reads a child's stderr to its end: the stream is the
/// package's as much as the helper's, so no byte of it is shown (D4, D5),
/// with one exception under [`Keep::HelperRefusal`]: a line that is exactly
/// the helper's refusal (see [`refusal_step`]), published on the returned
/// channel the moment it is read. Lines past [`LINE_CAP`] are skipped whole,
/// so memory stays bounded.
/// It ends when the child's end of the pipe closes, or when the route stops
/// it once its answer is known.
fn spawn_drain(
    mut stderr: tokio::process::ChildStderr,
    keep: Keep,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Receiver<Option<String>>,
) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};
    let (found, kept) = tokio::sync::watch::channel(None);
    let drain = tokio::spawn(async move {
        if keep == Keep::Nothing {
            let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
            return;
        }
        let mut reader = tokio::io::BufReader::new(stderr);
        let mut line = Vec::with_capacity(LINE_CAP + 1);
        // Whether the line being read began past the cap: skipped to its end.
        let mut overlong = false;
        loop {
            line.clear();
            // The cap's bytes and the newline: a longer line ends unread.
            let read = (&mut reader)
                .take(LINE_CAP as u64 + 1)
                .read_until(b'\n', &mut line)
                .await;
            match read {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let ended = line.last() == Some(&b'\n');
            if ended
                && !overlong
                && let Some(step) = refusal_step(&line)
            {
                // Seen at once by a route already waiting on it.
                found.send_replace(Some(step));
            }
            overlong = !ended;
        }
    });
    (drain, kept)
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

// The real sandbox fetches the package. In a folder of its own, so its rows
// are in the part of the macOS fetch rows, which need the same helper and npx.
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "preview_cold_npx/tests.rs"]
mod cold_npx_tests;

#[cfg(tp3)]
#[cfg(test)]
#[cfg(unix)]
#[path = "preview_sandbox_text_tests.rs"]
mod text_tests;
