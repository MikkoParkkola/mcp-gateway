// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Start a typed command server once, sandboxed, so the web UI can list its
//! tools before the server is added (ADR-027).
//!
//! A preview runs inside a per-OS sandbox or does not run at all: where the
//! host cannot provide one, `start_preview` answers a [`Refusal`] naming the reason
//! and, where one exists, the one-time step that fixes it. There is no
//! unsandboxed fallback and no setting that turns the sandbox off.

#[cfg(unix)]
mod control;
#[cfg(unix)]
mod control_client;
#[cfg(unix)]
mod control_msg;
mod fetch;
// Its users' conditions together: the Linux helper, and the macOS module,
// which every unix test build compiles too.
#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
mod helper_args;
#[cfg(unix)]
mod launch;
#[cfg(target_os = "linux")]
mod linux;
// The Linux sandbox, and the macOS probe, which only its test door reaches
// until the macOS flip.
#[cfg(any(
    target_os = "linux",
    all(unix, any(test, feature = "sandbox-fixtures"))
))]
mod own_paths;
// Compiled in every unix test build too, so its pure rows (test part 1)
// run on Linux CI as well as on macOS.
#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos;
#[cfg(unix)]
mod proxy;
#[cfg(target_os = "linux")]
use linux as os;
/// The web UI route rows' cold npx start (test builds with the web UI only;
/// no release item).
#[cfg(all(test, target_os = "linux", feature = "webui"))]
pub(crate) use linux::route_seam_tests as cold_npx;

/// Every other OS: no sandbox in this release, so every command preview is
/// refused. macOS has the helper subcommand already, dark: nothing starts it
/// until the macOS flip.
#[cfg(not(target_os = "linux"))]
mod os {
    use super::{Refusal, StartFailed, Started, Target};

    #[cfg(target_os = "macos")]
    pub(super) fn dispatch(args: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
        super::macos::dispatch(args)
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) fn dispatch(_: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
        None
    }

    pub(super) async fn start(
        _: std::path::PathBuf,
        _: Target,
        _: Vec<std::path::PathBuf>,
        _: tokio::time::Instant,
        _: (Option<std::ffi::OsString>, Option<std::ffi::OsString>),
    ) -> Result<Started, Box<StartFailed>> {
        Err(Box::new(StartFailed {
            refusal: Refusal::Unsupported,
            unreaped: None,
        }))
    }

    pub(super) async fn probe(_: &std::path::Path) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ca_bundle;
mod install;
// Descriptor-relative reads; previews run on Linux and macOS only.
#[cfg(unix)]
mod npm;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;

/// The command to preview: a program and its arguments, as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

/// A sandboxed preview. Its stdio is piped: the caller speaks MCP on `stdin`
/// and `stdout`. Its `stderr` belongs to the previewed package as much as to
/// the sandbox, so nothing on it is a refusal: the sandbox's own refusals
/// arrive authenticated before `Started` exists. `preview` is the sandbox
/// itself: [`Preview::end`] tears it down, and dropping it does too.
#[derive(Debug)]
pub struct Started {
    pub stdin: tokio::process::ChildStdin,
    pub stdout: tokio::process::ChildStdout,
    pub stderr: tokio::process::ChildStderr,
    pub isolation: Isolation,
    pub preview: Preview,
}

impl Started {
    /// A started preview from its process, whose stdin, stdout and stderr
    /// were piped; the process back, boxed, when one of them is missing.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            dead_code,
            reason = "only the Linux launch and the route's rows make one until the macOS launch"
        )
    )]
    pub(crate) fn new(
        mut child: tokio::process::Child,
        isolation: Isolation,
    ) -> Result<Self, Box<tokio::process::Child>> {
        match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => Ok(Self {
                stdin,
                stdout,
                stderr,
                isolation,
                preview: Preview::new(child),
            }),
            (stdin, stdout, stderr) => {
                (child.stdin, child.stdout, child.stderr) = (stdin, stdout, stderr);
                Err(Box::new(child))
            }
        }
    }
}

/// The running sandbox of one preview, by its end of life. On Linux the
/// process is `unshare`, whose kill takes the namespace's PID 1 and
/// everything in it; dropping a `Preview` kills it too (`kill_on_drop`). On
/// macOS it is the launch's guard, which holds the home image, the helper's
/// process group and the memory watchdog; dropping it runs the same teardown
/// on a thread of its own.
#[derive(Debug)]
pub struct Preview {
    inner: Inner,
}

#[derive(Debug)]
enum Inner {
    Child(tokio::process::Child),
    #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
    Guard(Box<macos::launch::Guard>),
}

/// How often a macOS preview's natural end is looked for: its leader is
/// read without being reaped, so there is no exit to wait on.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
const EXIT_POLL: Duration = Duration::from_millis(20);

impl Preview {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            dead_code,
            reason = "only the Linux launch and the route's rows make one from a process"
        )
    )]
    pub(crate) fn new(child: tokio::process::Child) -> Self {
        Self {
            inner: Inner::Child(child),
        }
    }

    /// A macOS preview, held by its launch's guard.
    #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
    pub(crate) fn guarded(guard: macos::launch::Guard) -> Self {
        Self {
            inner: Inner::Guard(Box::new(guard)),
        }
    }

    /// Waits for the preview's natural end and gives its exit status.
    ///
    /// # Errors
    ///
    /// The wait's own error.
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match &mut self.inner {
            Inner::Child(child) => child.wait().await,
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            // ponytail: a poll, as the leader must stay unreaped; a blocking
            // waitid on the blocking pool if the 20 ms matters.
            Inner::Guard(guard) => loop {
                if let Some(status) = guard.try_wait()? {
                    return Ok(status);
                }
                tokio::time::sleep(EXIT_POLL).await;
            },
        }
    }

    /// The exit status if the preview has ended, without waiting.
    ///
    /// # Errors
    ///
    /// The check's own error.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match &mut self.inner {
            Inner::Child(child) => child.try_wait(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.try_wait(),
        }
    }

    /// The preview's own process id while it runs (Linux: `unshare`'s;
    /// macOS: its group leader's).
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        match &self.inner {
            Inner::Child(child) => child.id(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.id(),
        }
    }

    /// Sends the kill now, without waiting: the teardown starts before any
    /// task that reaps the preview has run.
    ///
    /// # Errors
    ///
    /// The kill's own error, for one that has already been reaped.
    pub fn kill(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            Inner::Child(child) => child.start_kill(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.kill(),
        }
    }

    /// Ends the preview: kills it (again, if [`Preview::kill`] already did:
    /// harmless before the reap, the pid is not yet free) and waits for it
    /// to be reaped, so the kill cannot reach a reused pid. Whether the reap
    /// was confirmed; on macOS, whether the whole teardown was clean.
    pub async fn end(self) -> bool {
        match self.inner {
            Inner::Child(mut child) => {
                let _ = child.start_kill();
                child.wait().await.is_ok()
            }
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(mut guard) => tokio::task::spawn_blocking(move || guard.finish())
                .await
                .unwrap_or(false),
        }
    }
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
    /// How the 4 GiB memory bound is held on this system, in fixed words.
    pub(crate) memory: &'static str,
}

/// The Linux memory bound, as the report states it.
#[cfg(target_os = "linux")]
pub(crate) const LINUX_MEMORY: &str =
    "a hard limit: no process of the preview can map more than 4 GiB (RLIMIT_AS)";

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
            network: Network { fetch, run: "none" },
            cleanup: "process namespace killed",
            memory: LINUX_MEMORY,
        }
    }
}

/// Why a command preview cannot run on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Ubuntu 24.04 and later restrict unprivileged user namespaces through
    /// `AppArmor` until a profile allows them for this binary (23.10 brought
    /// the restriction in, off by default). Detected by its sysctl, not by version.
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
pub(crate) fn check(target: &Target) -> Result<(), Refusal> {
    let phases = fetch::plan(target)?;
    if matches!(phases.fetch, Some(fetch::Fetch::Uv(_))) {
        return Err(Refusal::Command(UV_NOT_ENABLED.to_owned()));
    }
    Ok(())
}

/// How long a refused start waits for its killed `unshare` to be reaped
/// before it hands the process back unreaped.
#[cfg(unix)]
#[cfg_attr(
    not(any(
        target_os = "linux",
        all(target_os = "macos", any(test, feature = "sandbox-fixtures"))
    )),
    expect(
        dead_code,
        reason = "the macOS flip uses it; until then only the dark launch"
    )
)]
pub(crate) const TEARDOWN_CAP: Duration = Duration::from_secs(5);

/// A start refused once `unshare` existed: the refusal, and the killed
/// process when it was not reaped within `TEARDOWN_CAP` (Linux).
#[derive(Debug)]
pub(crate) struct StartFailed {
    // Read by the Linux start and probe, and by the helper-taking start that
    // only tests and fixtures build; off Linux nothing else reads it.
    #[cfg_attr(
        not(any(
            target_os = "linux",
            test,
            feature = "sandbox-fixtures",
            feature = "webui"
        )),
        expect(
            dead_code,
            reason = "only the Linux sandbox, the fixtures and the preview route read it"
        )
    )]
    pub(crate) refusal: Refusal,
    // Read by the Linux probe and the preview route, which reap it; off Linux
    // without the web UI nothing reads it.
    #[cfg_attr(
        not(any(target_os = "linux", feature = "webui")),
        expect(
            dead_code,
            reason = "only the Linux sandbox and the preview route read it"
        )
    )]
    pub(crate) unreaped: Option<Preview>,
}

/// The gateway's own binary, which the sandbox runs as its helper: the one
/// place a preview reads it.
fn gateway() -> Result<PathBuf, Refusal> {
    std::env::current_exe().map_err(|e| Refusal::Step(format!("finding the gateway binary ({e})")))
}

/// Start `target` in the sandbox, after [`check`]: the fetch phase when the
/// command plan fetches a package, the run alone otherwise. `protected` adds
/// the gateway's own config paths (the loaded config file's directory) to
/// those it hides itself. It answers `Started` only once the helper has
/// reported its setup over the control connection by `deadline`. A refusal
/// can come later: the prepare is never cut short, so one that overran the
/// deadline is refused when it returns, and a refused launch first gives its
/// killed `unshare` up to `TEARDOWN_CAP` to be reaped. A refusal after
/// `unshare` existed carries the killed process when it was not reaped.
// The web UI's preview route calls it; its one other caller is the Linux
// tp4 uv row.
#[cfg_attr(
    not(any(feature = "webui", all(test, target_os = "linux"))),
    expect(dead_code, reason = "only the web UI's preview route calls it")
)]
pub(crate) async fn start_preview(
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
) -> Result<Started, Box<StartFailed>> {
    // Closures: `var_os` is generic, so its path alone is not a `Fn(&str)`.
    let ca_bundle = ambient_ca_bundle(|name| std::env::var_os(name));
    let runtime_dir = ambient_runtime_dir(|name| std::env::var_os(name));
    start_checked(gateway, target, protected, deadline, ca_bundle, runtime_dir).await
}

/// `start_preview` with the gateway binary named, for integration tests,
/// whose own executable is the test harness; `ca_bundle` and `runtime_dir`
/// stand for `SSL_CERT_FILE` and `XDG_RUNTIME_DIR`, so no test changes the
/// process environment. Test builds only: the `sandbox-fixtures` feature,
/// which a release build refuses.
///
/// # Errors
///
/// The [`Refusal`] of `start_preview`, after its command check.
#[cfg(any(test, feature = "sandbox-fixtures"))]
#[doc(hidden)]
pub async fn start_preview_with_helper(
    gateway: &std::path::Path,
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
    ca_bundle: Option<OsString>,
    runtime_dir: Option<OsString>,
) -> Result<Started, Refusal> {
    let gateway = || Ok(gateway.to_owned());
    start_checked(gateway, target, protected, deadline, ca_bundle, runtime_dir)
        .await
        .map_err(|failed| failed.refusal)
}

/// [`check`], then the gateway binary, then the OS's start.
async fn start_checked(
    gateway: impl FnOnce() -> Result<PathBuf, Refusal>,
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
    ca_bundle: Option<OsString>,
    runtime_dir: Option<OsString>,
) -> Result<Started, Box<StartFailed>> {
    let refused = |refusal| {
        Box::new(StartFailed {
            refusal,
            unreaped: None,
        })
    };
    check(target).map_err(refused)?;
    let gateway = gateway().map_err(refused)?;
    let ambient = (ca_bundle, runtime_dir);
    os::start(
        gateway,
        target.clone(),
        protected.to_vec(),
        deadline,
        ambient,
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

/// How long the probe's `/bin/true` may take through the whole setup.
const PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// The probe with the gateway binary named, for integration tests, as
/// [`start_preview_with_helper`] is for `start_preview`. Test builds only:
/// the `sandbox-fixtures` feature, which a release build refuses.
///
/// # Errors
///
/// The [`Refusal`] naming the step that failed.
#[cfg(any(test, feature = "sandbox-fixtures"))]
#[doc(hidden)]
pub async fn probe_with_helper(gateway: &std::path::Path) -> Result<(), Refusal> {
    os::probe(gateway).await
}

/// What the probe's sandbox printed, from its untouched stderr: at most
/// 64 KiB, read within 1 s.
#[cfg(target_os = "linux")]
async fn probe_stderr(stderr: Option<tokio::process::ChildStderr>) -> String {
    let mut text = String::new();
    let read = read_capped_into(stderr, &mut text);
    let _ = tokio::time::timeout(Duration::from_secs(1), read).await;
    text
}

/// Up to 64 KiB of `reader` into `text`; what was read stays there if the
/// caller gives up first. The one cap every probe reads its sandbox with.
/// True when the reader held more than the cap, so a caller that judges the
/// text can refuse a capture that was cut instead of judging part of it.
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", any(test, feature = "sandbox-fixtures"))
))]
async fn read_capped_into<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    text: &mut String,
) -> bool {
    use tokio::io::AsyncReadExt as _;
    const CAP: u64 = 64 * 1024;
    let Some(reader) = reader else {
        return false;
    };
    // One byte past the cap tells a full capture from one that was cut: the
    // read used the whole limit only if the reader held more than the cap.
    let mut capped = reader.take(CAP + 1);
    let _ = capped.read_to_string(text).await;
    capped.limit() == 0
}

/// The macOS probe with the gateway binary, the launcher seam, the canary's
/// place and the route's extra protected paths named, for the macOS
/// integration rows. Test builds only.
///
/// # Errors
///
/// The [`Refusal`] the probe answers.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
#[doc(hidden)]
pub async fn probe_macos_with_helper(
    gateway: &std::path::Path,
    launcher: Launcher,
    place: CanaryPlace,
    extra: &[PathBuf],
) -> Result<(), Refusal> {
    macos::probe_run::probe_with(gateway, launcher, place, extra).await
}

/// The macOS launch with the gateway binary named, for the macOS
/// integration rows: the command check, then the launch, which nothing else
/// starts until the macOS flip. Test builds only.
///
/// # Errors
///
/// The [`Refusal`] the launch answers.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
#[doc(hidden)]
pub async fn start_macos_with_helper(
    gateway: &std::path::Path,
    target: &Target,
    extra: &[PathBuf],
    deadline: tokio::time::Instant,
    ca_bundle: Option<OsString>,
) -> Result<Started, Refusal> {
    check(target)?;
    let request = macos::launch::Request {
        gateway: gateway.to_owned(),
        target: target.clone(),
        extra: extra.to_vec(),
        deadline,
        ca_bundle,
    };
    macos::launch::start(request)
        .await
        .map_err(|failed| failed.refusal)
}

/// The macOS probe's seams: where its canary lies, and whether it finds the
/// launcher.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
#[doc(hidden)]
pub use macos::probe_run::{CanaryPlace, Launcher};

/// The shell step that starts the macOS helper with descriptors 0 to 2
/// alone, for the macOS rows, which start the helper the same way.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
#[doc(hidden)]
pub use macos::probe_run::HELPER_START;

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

/// The host's answer: see [`Availability`]. The web UI's preview route asks
/// it before each describe; its rows ask [`ask`] on their own instances.
#[cfg_attr(
    not(feature = "webui"),
    expect(dead_code, reason = "only the web UI's preview route calls it")
)]
pub(crate) async fn availability() -> Result<(), Refusal> {
    ask(&AVAILABILITY, gateway).await
}

/// `on`'s answer, probing (the real setup once, with `/bin/true` as the
/// target) with the gateway binary `gateway` names. Any failure is the
/// refusal every command preview answers.
async fn ask(
    on: &'static Availability,
    gateway: impl FnOnce() -> Result<PathBuf, Refusal> + Send + 'static,
) -> Result<(), Refusal> {
    on.check_with(|answer| async move {
        let probed = match gateway() {
            Ok(gateway) => os::probe(&gateway).await,
            Err(refusal) => Err(refusal),
        };
        let _ = answer.send(probed);
    })
    .await
}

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

/// The one place each refusal's user-facing text is pinned as a literal; the
/// route's rows compare against these values, not a second copy.
#[cfg(tp1)]
#[cfg(test)]
#[test]
fn every_refusal_reads_its_pinned_text() {
    let addable = "; the server can still be added without a preview";
    let table = [
        (
            Refusal::AppArmorRestricted,
            "command previews need unprivileged user namespaces, which this host's AppArmor \
             restricts (kernel.apparmor_restrict_unprivileged_userns = 1); the one-time fix, \
             as root, is the AppArmor profile in SECURITY.md, loaded with apparmor_parser -r",
        ),
        (
            Refusal::UserNamespacesDisabled,
            "command previews need user namespaces, which this host's hardening turns off \
             (user.max_user_namespaces = 0)",
        ),
        (
            Refusal::Container,
            "command previews cannot nest their sandbox inside a container; preview from a \
             host install",
        ),
        (
            Refusal::MissingTool("util-linux unshare"),
            "command previews need util-linux unshare, which is not installed",
        ),
        (
            Refusal::Unsupported,
            "command previews need a sandbox this platform does not have in 4.0.0",
        ),
        (
            Refusal::Step("binding".to_owned()),
            "the command preview sandbox failed at binding",
        ),
        (
            Refusal::Command("its quoting does not parse".to_owned()),
            "this command cannot be previewed: its quoting does not parse",
        ),
    ];
    for (refusal, text) in table {
        assert_eq!(refusal.to_string(), format!("{text}{addable}"));
    }
}

/// Off Linux every preview is refused as unsupported, fetching or not (the
/// non-Linux `os` stub).
#[cfg(tp1)]
#[cfg(all(test, not(target_os = "linux")))]
#[tokio::test]
async fn a_preview_is_unsupported_off_linux() {
    let target = Target {
        program: PathBuf::from("/bin/true"),
        args: Vec::new(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let gateway = std::path::Path::new("/bin/true");
    let started = start_preview_with_helper(gateway, &target, &[], deadline, None, None).await;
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
