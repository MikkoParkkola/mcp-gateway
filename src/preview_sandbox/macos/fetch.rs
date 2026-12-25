// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS fetch (ADR-027): npm downloads the package inside the sandbox,
//! in two steps with the lock check between them, before the run phase. Each
//! step runs under the fetch profile, whose one way out is the gateway's
//! proxy, and ends like every phase: group kill, escapee scan, reap. The
//! credential is refused again before anything of the package runs.
//!
//! The gateway reads what npm wrote only while no process of the preview is
//! left, and never through a link (`npm.rs`).

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{CWD, Mode, mkdirat};
use tokio::io::AsyncWriteExt as _;
use tokio::runtime::Handle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::launch::{Frame, Guard, Request, Scanner, encoded, host_scan, spawn, text};
use super::node::Node;
use crate::preview_sandbox::Refusal;
use crate::preview_sandbox::ca_bundle::HostBundle;
use crate::preview_sandbox::control_msg::FetchStep;
use crate::preview_sandbox::fetch_output::{drain, last_line};
use crate::preview_sandbox::install::check_lock;
use crate::preview_sandbox::npm::{self, Install, Run, Start};
use crate::preview_sandbox::preview::Ended;
use crate::preview_sandbox::proxy::{
    AllowlistProxy, Attached, Connect, Credential, FRONT, Front, Holder, Resolve, System,
};

/// The folder in the home that npm installs into.
const PKG: &str = "pkg";
/// The folder in the home for the files the fetch trusts, which no phase may
/// write.
const TRUST: &str = ".trust";
/// How often a running step is looked at.
const POLL: Duration = Duration::from_millis(20);

/// The parts of a fetch that rows replace.
pub(super) struct Seams {
    pub(super) front: &'static Holder,
    pub(super) resolve: Arc<dyn Resolve>,
    pub(super) connect: Arc<dyn Connect>,
    pub(super) scanner: Scanner,
}

impl Seams {
    /// Production's: the gateway's one front, the system's own resolver and
    /// dialer, the host's process table.
    pub(super) fn system() -> Self {
        Self {
            front: &FRONT,
            resolve: Arc::new(System),
            connect: Arc::new(System),
            scanner: host_scan,
        }
    }
}

/// The package a preview fetches, and the node and npm that fetch it.
pub(super) struct Npx {
    pub(super) node: Node,
    /// npm's script, which `node` runs.
    pub(super) npm: PathBuf,
    pub(super) spec: String,
    /// The server's own arguments: the run's alone, never a fetch step's.
    pub(super) run_args: Vec<String>,
}

/// A fetch's hold on the proxy. The slot's guard goes first: its drop ends
/// the credential and shuts the tunnels before the next fetch gets the slot.
pub(super) struct Access {
    _attached: Attached,
    _proxy: AllowlistProxy,
}

/// What a finished fetch leaves for the run.
pub(super) struct Fetched {
    pub(super) run: Run,
    /// The trust folder, still closed to writes during the run.
    pub(super) trust: String,
    /// Where the fetch could connect, for the report.
    pub(super) allowlist: String,
}

/// `step`'s refusal, `detail` in brackets.
fn refused(step: FetchStep, detail: &str) -> Refusal {
    Refusal::Step(format!("{} ({detail})", step.describe()))
}

/// The refusal of a fetch whose caller went away; nobody reads it.
fn dropped_by_caller(step: FetchStep) -> Refusal {
    refused(step, "the request was dropped")
}

/// Fetch `npx`'s package into the guard's home, blocking. On `Ok` no process
/// of the fetch is left and its credential is refused; on `Err` the caller's
/// teardown of the guard does both.
pub(super) fn fetch(
    guard: &mut Guard,
    frame: &Frame,
    npx: &Npx,
    request: &Request,
    seams: &Seams,
    dropped: &CancellationToken,
) -> Result<Fetched, Refusal> {
    let home_path = Path::new(&frame.home);
    let home = npm::open_dir(CWD, home_path)
        .map_err(|e| refused(FetchStep::Setup, &format!("opening the home: {e}")))?;
    let trust = trust_files(&home, home_path, request.ca_bundle.as_deref())?;
    mkdirat(&home, PKG, Mode::RWXU)
        .map_err(|e| refused(FetchStep::Setup, &format!("making the install folder: {e}")))?;

    let runtime = Handle::current();
    let (access, credential, port, allowlist) =
        runtime.block_on(open_access(seams, request.deadline, dropped))?;
    guard.hold(access);

    let node = text(&npx.node.binary)?;
    let node_dir = text(npx.node.binary.parent().unwrap_or(Path::new("/")))?;
    let npm_dir = text(npx.npm.parent().unwrap_or(Path::new("/")))?;
    let npm = text(&npx.npm)?;
    let pkg = home_path.join(PKG);
    let prefix = text(&pkg)?;
    let env = npm::fetch_env(
        credential.secret(),
        port,
        // A script needs a shell on the PATH, which npm's own steps do not.
        &mutant!(
            "scripts-run",
            format!("{node_dir}:{npm_dir}:/usr/bin:/bin"),
            format!("{node_dir}:{npm_dir}")
        ),
        &frame.home,
        &trust,
    );
    let mut step = |step: FetchStep, args: &[&str]| {
        let target = [node.as_str(), npm.as_str()]
            .iter()
            .chain(args)
            .map(|arg| (*arg).to_owned())
            .collect();
        let plan = frame.plan(target, env.clone(), Some(trust.clone()), Some(port));
        let pipes = spawn(guard, &request.gateway, &plan)?;
        let ran = follow(guard, pipes, &encoded(&plan)?, request.deadline, dropped);
        judge(step, &ran, credential.secret())
    };
    step(
        FetchStep::NpmInstall,
        &[
            "install",
            "--package-lock-only",
            mutant!("scripts-run", "--ignore-scripts=false", "--ignore-scripts"),
            "--prefix",
            &prefix,
            &npx.spec,
        ],
    )?;
    Install::open(&home, Path::new(PKG), pkg.clone())
        .map_err(|e| format!("opening the install folder: {e}"))
        .and_then(|install| install.lock())
        .and_then(|lock| check_lock(&lock).map_err(|refusal| reason(&refusal)))
        .map_err(|why| refused(FetchStep::LockCheck, &why))?;
    step(
        FetchStep::NpmCi,
        &[
            "ci",
            mutant!("scripts-run", "--ignore-scripts=false", "--ignore-scripts"),
            "--prefix",
            &prefix,
        ],
    )?;
    mutant!("credential-kept", (), guard.close_access());

    let install = Install::open(&home, Path::new(PKG), pkg)
        .map_err(|e| Refusal::Step(format!("opening the install ({e})")))?;
    let run = npm::run_after(
        &install,
        &npx.spec,
        &npx.run_args,
        &node_dir,
        Start::ByNode(&npx.node.binary),
    )?;
    if dropped.is_cancelled() {
        return Err(dropped_by_caller(FetchStep::NpmCi));
    }
    Ok(Fetched {
        run,
        trust,
        allowlist,
    })
}

/// A refusal's own reason, without the words every refusal ends with.
fn reason(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Step(why) | Refusal::Command(why) => why.clone(),
        other => other.to_string(),
    }
}

/// The trust folder, made and filled before any process of the preview
/// exists: the one CA bundle and the two empty npm configuration files.
fn trust_files(
    home: &OwnedFd,
    home_path: &Path,
    ca_bundle: Option<&OsStr>,
) -> Result<String, Refusal> {
    let bundle = HostBundle::choose(ca_bundle, Path::new("/"))?;
    let folder = home_path.join(TRUST);
    let written = || -> std::io::Result<()> {
        mkdirat(home, TRUST, Mode::RWXU)?;
        bundle.snapshot(&folder)?;
        for empty in ["empty-user.npmrc", "empty-global.npmrc"] {
            std::fs::File::create_new(folder.join(empty))?;
        }
        Ok(())
    };
    written().map_err(|e| {
        let from = bundle.source.display();
        refused(
            FetchStep::Setup,
            &format!("writing the CA bundle of {from} and npm's configuration: {e}"),
        )
    })?;
    text(&folder)
}

/// Take the fetch slot, attach a proxy of this fetch's own and issue its
/// credential: the hold on both, the credential, the port, and what the
/// proxy admits. The wait for the slot ends at `deadline` or with the caller.
async fn open_access(
    seams: &Seams,
    deadline: Instant,
    dropped: &CancellationToken,
) -> Result<(Access, Credential, u16, String), Refusal> {
    let front = seams.front.get(Front::bind).await?;
    let proxy = AllowlistProxy::bind(
        None,
        Arc::clone(&seams.resolve),
        Arc::clone(&seams.connect),
        Arc::new(System),
    )
    .map_err(|e| Refusal::Step(format!("starting the fetch proxy ({e})")))?;
    let attached = tokio::select! {
        attached = front.attach(&proxy, deadline) => attached?,
        () = dropped.cancelled(), if mutant!("drop-unseen-queue", false, true) => {
            return Err(dropped_by_caller(FetchStep::Setup));
        }
    };
    let credential = proxy.begin_fetch(deadline)?;
    let allowlist = proxy.allowlist();
    let access = Access {
        _attached: attached,
        _proxy: proxy,
    };
    Ok((access, credential, front.port(), allowlist))
}

/// How a step's leader was last seen.
enum Seen {
    Exited(ExitStatus),
    PastDeadline,
    Dropped,
    Failed(std::io::Error),
}

/// A step that is over: how its leader was last seen, how the phase ended,
/// and the last bytes of its stdout and stderr.
struct Ran {
    seen: Seen,
    end: Ended,
    out: Vec<u8>,
    err: Vec<u8>,
}

/// Hand the step its plan, drain its output, wait for its leader, and end
/// the phase whatever happened.
fn follow(
    guard: &mut Guard,
    (stdin, stdout, stderr): super::launch::Pipes,
    plan: &str,
    deadline: Instant,
    dropped: &CancellationToken,
) -> Ran {
    let drains = stdout
        .into_owned_fd()
        .and_then(|out| Ok((out, stderr.into_owned_fd()?)))
        .map(|(out, err)| drain(std::fs::File::from(out), std::fs::File::from(err)));
    // A failed write needs no word here: a helper that ended before it read
    // the plan says why itself.
    Handle::current().block_on(send(stdin, plan, deadline, dropped));
    let seen = match &drains {
        Ok(_) => watch(guard, deadline, dropped),
        Err(e) => Seen::Failed(std::io::Error::new(e.kind(), "its output has no pipe")),
    };
    let end = guard.end_phase();
    // A survivor may hold a pipe open: its output is then left to the drains'
    // own threads, which end when it does.
    let (out, err) = match drains {
        Ok(drains) if end.clean => drains.join(),
        _ => (Vec::new(), Vec::new()),
    };
    Ran {
        seen,
        end,
        out,
        err,
    }
}

/// Write `plan` and close the pipe, so the helper reads to its end and the
/// target finds nothing there.
async fn send(
    mut stdin: tokio::process::ChildStdin,
    plan: &str,
    deadline: Instant,
    dropped: &CancellationToken,
) {
    tokio::select! {
        _ = tokio::time::timeout_at(deadline, stdin.write_all(plan.as_bytes())) => {}
        () = dropped.cancelled() => {}
    }
}

/// Look at the leader until it exits, the deadline passes or the caller goes.
fn watch(guard: &Guard, deadline: Instant, dropped: &CancellationToken) -> Seen {
    loop {
        match guard.try_wait() {
            Ok(Some(status)) => return Seen::Exited(status),
            Ok(None) => {}
            Err(e) => return Seen::Failed(e),
        }
        if mutant!("drop-unseen-watch", false, dropped.is_cancelled()) {
            return Seen::Dropped;
        }
        if Instant::now() >= deadline {
            return Seen::PastDeadline;
        }
        std::thread::sleep(POLL);
    }
}

/// The step's verdict. A process that may still run comes first, whatever the
/// step's own result: nothing may follow it.
fn judge(step: FetchStep, ran: &Ran, credential: &str) -> Result<(), Refusal> {
    if mutant!("survivor-ignored", false, !ran.end.clean) {
        return Err(refused(FetchStep::Sweep, &survivors(&ran.end.left)));
    }
    if let Some(cause) = ran.end.cause {
        return Err(refused(step, cause));
    }
    match &ran.seen {
        Seen::Exited(status) if status.success() => Ok(()),
        Seen::Exited(_) => {
            let quiet = ran.err.is_empty();
            let said = if quiet { &ran.out } else { &ran.err };
            Err(refused(step, &last_line(said, credential)))
        }
        Seen::PastDeadline => Err(refused(step, "the fetch passed its deadline")),
        Seen::Dropped => Err(dropped_by_caller(step)),
        Seen::Failed(e) => Err(refused(step, &e.to_string())),
    }
}

/// What the scan left, by pid.
fn survivors(left: &[u32]) -> String {
    if left.is_empty() {
        return "its processes could not all be confirmed ended".to_owned();
    }
    let pids: Vec<String> = left.iter().map(u32::to_string).collect();
    let pids = pids.join(", ");
    format!("not confirmed ended after the scan: pid {pids}")
}

#[cfg(test)]
#[path = "fetch_tests/mod.rs"]
mod rows;
