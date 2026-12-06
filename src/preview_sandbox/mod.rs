// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Start a typed command server once, sandboxed, so the web UI can list its
//! tools before the server is added (ADR-027).
//!
//! A preview runs inside a per-OS sandbox or does not run at all: where the
//! host cannot provide one, [`start`] answers a [`Refusal`] naming the reason
//! and, where one exists, the one-time step that fixes it. There is no
//! unsandboxed fallback and no setting that turns the sandbox off.

#[cfg(unix)]
mod control;
#[cfg(unix)]
mod control_msg;
mod fetch;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(unix)]
mod proxy;
#[cfg(target_os = "linux")]
use linux as os;

/// Every other OS: no sandbox in this release, so every command preview is
/// refused and no helper subcommand exists.
#[cfg(not(target_os = "linux"))]
mod os {
    use super::{Refusal, Started, Target};

    pub(super) fn dispatch(_: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
        None
    }

    pub(super) async fn start(
        _: &std::path::Path,
        _: &Target,
        _: &[std::path::PathBuf],
        _: tokio::time::Instant,
        _: Option<std::ffi::OsString>,
    ) -> Result<Started, Refusal> {
        Err(Refusal::Unsupported)
    }

    pub(super) async fn probe(_: &std::path::Path) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }

    pub(super) async fn start_fetching(
        _: &std::path::Path,
        _: &Target,
        _: &[std::path::PathBuf],
        _: tokio::time::Instant,
        _: Option<std::ffi::OsString>,
        _: Option<std::ffi::OsString>,
    ) -> Result<Started, Refusal> {
        Err(Refusal::Unsupported)
    }
}

mod install;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;
#[cfg(target_os = "linux")]
use tokio::io::AsyncReadExt as _;

/// The command to preview: a program and its arguments, as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

/// A sandboxed preview process. Its stdio is piped: the caller speaks MCP on
/// stdin and stdout, and reads a refusal from stderr. Dropping `child` ends
/// the sandbox and everything in it.
#[derive(Debug)]
pub struct Started {
    pub child: tokio::process::Child,
    pub isolation: Isolation,
}

/// What the sandbox enforced, built from the same table that drove the binds,
/// so the UI cannot describe isolation the host did not provide (SBX.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Isolation {
    pub os: &'static str,
    /// Read-only paths. Anything under `hidden` is empty inside even where
    /// it lies below one of these.
    pub readable: Vec<String>,
    /// Paths covered by an empty read-only mount: system secrets and the
    /// gateway's own state, config and data.
    pub hidden: Vec<String>,
    pub writable: Vec<String>,
    pub network: Network,
    pub cleanup: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Network {
    /// Where the fetch phase may connect; `None` when there is no fetch phase.
    pub fetch: Option<String>,
    pub run: &'static str,
}

impl Isolation {
    #[cfg(target_os = "linux")]
    fn linux(plan: &linux::plan::Plan, fetch: Option<String>) -> Self {
        Self {
            os: "linux",
            readable: plan
                .read_only
                .iter()
                .chain(&plan.bound_back)
                .cloned()
                .collect(),
            hidden: plan.masked.iter().chain(&plan.hidden).cloned().collect(),
            // The fresh home and /tmp, the two writable devices and the PID
            // namespace's own /proc: the mounts the helper leaves writable.
            writable: [linux::plan::HOME, "/tmp", "/dev/null", "/dev/zero", "/proc"]
                .map(ToOwned::to_owned)
                .into(),
            network: Network {
                fetch,
                run: "none",
            },
            cleanup: "process namespace killed",
        }
    }
}

/// Why a command preview cannot run on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Ubuntu 23.10 and later restrict unprivileged user namespaces through
    /// `AppArmor` until a profile allows them for this binary.
    AppArmorRestricted,
    /// `user.max_user_namespaces = 0` (STIG-hardened RHEL and the like).
    UserNamespacesDisabled,
    /// Inside a container, whose seccomp profile denies new namespaces.
    Container,
    /// A tool the sandbox starts is not installed.
    MissingTool(&'static str),
    /// This operating system has no sandbox in this release.
    Unsupported,
    /// A sandbox step failed; the text names the step and the error.
    Step(String),
    /// The typed command is not one a preview runs; the text says why.
    Command(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::AppArmorRestricted => "command previews need unprivileged user namespaces, \
                 which this host's AppArmor restricts \
                 (kernel.apparmor_restrict_unprivileged_userns = 1); the one-time fix, as \
                 root, is the AppArmor profile in SECURITY.md, loaded with apparmor_parser -r"
                .to_owned(),
            Self::UserNamespacesDisabled => "command previews need user namespaces, which this \
                 host's hardening turns off (user.max_user_namespaces = 0)"
                .to_owned(),
            Self::Container => "command previews cannot nest their sandbox inside a container; \
                 preview from a host install"
                .to_owned(),
            Self::MissingTool(tool) => {
                format!("command previews need {tool}, which is not installed")
            }
            Self::Unsupported => {
                "command previews need a sandbox this platform does not have in 4.0.0".to_owned()
            }
            Self::Step(step) => format!("the command preview sandbox failed at {step}"),
            Self::Command(reason) => format!("this command cannot be previewed: {reason}"),
        };
        write!(f, "{text}; the server can still be added without a preview")
    }
}

impl std::error::Error for Refusal {}

/// Run the helper subcommand `args` names, if any. `main` calls this first,
/// before the CLI parser, the main-stack thread and any runtime, so the helper
/// is single-threaded when it changes its own privileges.
#[must_use]
pub fn dispatch_helper(args: &[OsString]) -> Option<ExitCode> {
    os::dispatch(args)
}

/// The refusal every uvx command answers until the uv fetch is enabled.
pub(crate) const UV_NOT_ENABLED: &str = "uvx previews are not enabled in this build";

/// Whether the route may offer `target` a preview at all, before any token
/// or start: the command plan's own refusals, and the uv gate.
///
/// # Errors
///
/// The plan's [`Refusal::Command`], or the uv gate's.
#[cfg_attr(not(test), expect(dead_code, reason = "the preview route calls it"))]
pub(crate) fn check(target: &Target) -> Result<(), Refusal> {
    let phases = fetch::plan(target)?;
    if matches!(phases.fetch, Some(fetch::Fetch::Uv(_))) {
        return Err(Refusal::Command(UV_NOT_ENABLED.to_owned()));
    }
    Ok(())
}

/// How long a refused start waits for its killed `unshare` to be reaped
/// before it hands the process back unreaped.
#[cfg(target_os = "linux")]
pub(crate) const TEARDOWN_CAP: Duration = Duration::from_secs(5);

/// A start refused once `unshare` existed: the refusal, and the killed
/// process when it was not reaped within [`TEARDOWN_CAP`].
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct StartFailed {
    pub(crate) refusal: Refusal,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the preview route keeps a process a refused start could not reap"
        )
    )]
    pub(crate) unreaped: Option<tokio::process::Child>,
}

/// The gateway's own binary, which the sandbox runs as its helper: the one
/// place a preview reads it.
fn gateway() -> Result<PathBuf, Refusal> {
    std::env::current_exe().map_err(|e| Refusal::Step(format!("finding the gateway binary ({e})")))
}

/// Start `target` in the sandbox. `protected` adds the gateway's own config
/// paths (the loaded config file's directory) to those it hides itself. It
/// returns once the helper has reported its setup over the control
/// connection, by `deadline`.
///
/// # Errors
///
/// A [`Refusal`] when the sandbox cannot be set up on this host or a step of
/// its setup failed; [`probe`] names a host that refuses before any step.
pub async fn start(
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Refusal> {
    let runtime_dir = ambient_runtime_dir(|name| std::env::var_os(name));
    os::start(&gateway()?, target, protected, deadline, runtime_dir).await
}

/// [`start`] with the gateway binary named, for integration tests, whose own
/// executable is the test harness rather than the gateway.
///
/// # Errors
///
/// As [`start`].
#[doc(hidden)]
pub async fn start_with_helper(
    gateway: &Path,
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Refusal> {
    os::start(gateway, target, protected, deadline, None).await
}

/// [`start`] after the helper's fetch step: the gateway serves the helper's
/// control connection and the preview's own proxy until the fetch's
/// credential has expired, and returns only then, so the run never overlaps
/// a live credential. `deadline` is the preview's shared deadline.
///
/// # Errors
///
/// As [`start`], plus any refusal of the fetch step.
pub async fn start_fetching(
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Refusal> {
    let gateway = gateway()?;
    // A closure: `var_os` is generic, so its path alone is not a `Fn(&str)`.
    let ca_bundle = ambient_ca_bundle(|name| std::env::var_os(name));
    let runtime_dir = ambient_runtime_dir(|name| std::env::var_os(name));
    os::start_fetching(
        &gateway,
        target,
        protected,
        deadline,
        ca_bundle,
        runtime_dir,
    )
    .await
}

/// The `SSL_CERT_FILE` value `lookup` gives, passed on as given (a value that
/// is not UTF-8 included): the one place the fetch's CA choice reads the
/// gateway's environment.
fn ambient_ca_bundle(lookup: impl Fn(&str) -> Option<OsString>) -> Option<OsString> {
    lookup("SSL_CERT_FILE")
}

/// The `XDG_RUNTIME_DIR` value `lookup` gives, passed on as given: where the
/// fetch proxy's private directory goes when it is absolute.
fn ambient_runtime_dir(lookup: impl Fn(&str) -> Option<OsString>) -> Option<OsString> {
    lookup("XDG_RUNTIME_DIR")
}

/// [`start_fetching`] with the gateway binary named, for integration tests,
/// as [`start_with_helper`] is for [`start`]; `ca_bundle` and `runtime_dir`
/// stand for the `SSL_CERT_FILE` and `XDG_RUNTIME_DIR` values, so no test
/// changes the process environment.
///
/// # Errors
///
/// As [`start_fetching`].
#[doc(hidden)]
pub async fn start_fetching_with_helper(
    gateway: &Path,
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
    ca_bundle: Option<OsString>,
    runtime_dir: Option<OsString>,
) -> Result<Started, Refusal> {
    os::start_fetching(gateway, target, protected, deadline, ca_bundle, runtime_dir).await
}

/// How long the probe's `/bin/true` may take through the whole setup.
const PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// Run the real setup once with `/bin/true` as the target. Any failure is the
/// refusal every command preview answers.
async fn probe() -> Result<(), Refusal> {
    probe_with_helper(&gateway()?).await
}

/// [`probe`] with the gateway binary named, for integration tests, as
/// [`start_with_helper`] is for [`start`].
///
/// # Errors
///
/// As [`probe`].
#[doc(hidden)]
pub async fn probe_with_helper(gateway: &Path) -> Result<(), Refusal> {
    os::probe(gateway).await
}

/// What the probe's sandbox printed, from its untouched stderr: at most
/// 64 KiB, read within 1 s.
#[cfg(target_os = "linux")]
async fn probe_stderr(stderr: Option<tokio::process::ChildStderr>) -> String {
    let mut text = String::new();
    if let Some(stderr) = stderr {
        let mut capped = stderr.take(64 * 1024);
        let read = capped.read_to_string(&mut text);
        let _ = tokio::time::timeout(Duration::from_secs(1), read).await;
    }
    text
}

/// The probe that got no answer by its deadline.
fn probe_unanswered() -> Refusal {
    Refusal::Step(format!(
        "the probe (no answer within {} s)",
        PROBE_DEADLINE.as_secs()
    ))
}

/// Whether this host runs command previews, asked by the route before each
/// preview. A success is kept for the life of the process; a refusal is not,
/// so the next call probes again. One probe runs at a time.
pub(crate) struct Availability {
    available: std::sync::atomic::AtomicBool,
    probing: tokio::sync::Mutex<()>,
}

/// A probe run: it answers through the sender, then returns once its own
/// cleanup is done.
type ProbeAnswer = tokio::sync::oneshot::Sender<Result<(), Refusal>>;

impl Availability {
    const fn new() -> Self {
        Self {
            available: std::sync::atomic::AtomicBool::new(false),
            probing: tokio::sync::Mutex::const_new(()),
        }
    }

    /// Ok once any probe has succeeded; otherwise probe, one at a time. The
    /// whole call, the wait for a running probe included, is bounded by
    /// [`PROBE_DEADLINE`]. The probe runs in its own task, which holds the
    /// lock until the probe has cleaned up, so a caller that gives up never
    /// leaves a second probe running beside the first.
    async fn check_with<F, P>(&'static self, probe: P) -> Result<(), Refusal>
    where
        P: FnOnce(ProbeAnswer) -> F,
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        use std::sync::atomic::Ordering;
        if self.available.load(Ordering::Acquire) {
            return Ok(());
        }
        let call = async {
            let guard = self.probing.lock().await;
            // A probe that finished while this caller queued may have answered.
            if self.available.load(Ordering::Acquire) {
                return Ok(());
            }
            let (answer, answered) = tokio::sync::oneshot::channel();
            let (sent, sent_to) = tokio::sync::oneshot::channel();
            let probing = probe(sent);
            tokio::spawn(async move {
                let reply = async {
                    let got = tokio::time::timeout(PROBE_DEADLINE, sent_to).await;
                    let got = got.ok().and_then(Result::ok);
                    let got = got.unwrap_or_else(|| Err(probe_unanswered()));
                    if got.is_ok() {
                        self.available.store(true, Ordering::Release);
                    }
                    let _ = answer.send(got);
                };
                // The answer goes out at once; the lock stays until cleanup.
                tokio::join!(probing, reply);
                drop(guard);
            });
            answered.await.unwrap_or_else(|_| Err(probe_unanswered()))
        };
        tokio::time::timeout(PROBE_DEADLINE, call)
            .await
            .unwrap_or_else(|_| Err(probe_unanswered()))
    }
}

static AVAILABILITY: Availability = Availability::new();

/// The host's answer: see [`Availability`].
#[cfg_attr(not(test), expect(dead_code, reason = "the preview route calls it"))]
pub(crate) async fn availability() -> Result<(), Refusal> {
    AVAILABILITY
        .check_with(|answer| async move {
            let _ = answer.send(probe().await);
        })
        .await
}

#[cfg(tp1)]
#[cfg(test)]
mod availability_rows;
#[cfg(tp1)]
#[cfg(test)]
mod check_tests;
mod fetch_output;
#[cfg(tp1)]
#[cfg(test)]
mod seam_tests;
#[cfg(tp1)]
#[cfg(test)]
mod staged_tests;

/// Off Linux a fetching preview is refused as unsupported, like every other
/// preview there (the non-Linux `os` stub).
#[cfg(tp1)]
#[cfg(all(test, not(target_os = "linux")))]
#[tokio::test]
async fn start_fetching_is_unsupported_off_linux() {
    let target = Target {
        program: PathBuf::from("/bin/true"),
        args: Vec::new(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let started =
        start_fetching_with_helper(Path::new("/bin/true"), &target, &[], deadline, None, None)
            .await;
    assert!(matches!(started, Err(Refusal::Unsupported)));
}

/// Kills "the ambient value is dropped" and "a value that is not UTF-8 is
/// treated as unset".
#[cfg(tp1)]
#[cfg(all(test, unix))]
#[test]
fn ambient_ca_bundle_passes_the_value_through() {
    use std::os::unix::ffi::OsStrExt as _;
    let odd = OsString::from(std::ffi::OsStr::from_bytes(b"/etc/\xffbundle.pem"));
    let given = odd.clone();
    let lookup = move |name: &str| (name == "SSL_CERT_FILE").then(|| given.clone());
    assert_eq!(ambient_ca_bundle(lookup), Some(odd));
    assert_eq!(ambient_ca_bundle(|_| None), None);
}

/// Kills "the gateway's `XDG_RUNTIME_DIR` is dropped", which would move the
/// proxy's private directory to the temp dir.
#[cfg(tp1)]
#[cfg(all(test, unix))]
#[test]
fn ambient_runtime_dir_passes_the_value_through() {
    let lookup = |name: &str| (name == "XDG_RUNTIME_DIR").then(|| OsString::from("/run/user/7"));
    assert_eq!(
        ambient_runtime_dir(lookup),
        Some(OsString::from("/run/user/7"))
    );
    assert_eq!(ambient_runtime_dir(|_| None), None);
}
