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

use std::ffi::{OsStr, OsString};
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

use super::launch::{Guard, Scanner, host_scan, spawn, text};
use super::node;
use super::plan::Plan;
use crate::preview_sandbox::ca_bundle::HostBundle;
use crate::preview_sandbox::control_msg::FetchStep;
use crate::preview_sandbox::fetch::{Fetch, plan as phases_of};
use crate::preview_sandbox::fetch_output::{drain, last_line};
use crate::preview_sandbox::install::check_lock;
use crate::preview_sandbox::npm::{self, Install, Run};
use crate::preview_sandbox::preview::Ended;
use crate::preview_sandbox::proxy::{
    AllowlistProxy, Attached, Connect, Credential, FRONT, Front, Holder, Resolve, System,
};
use crate::preview_sandbox::{Refusal, Target, UV_NOT_ENABLED};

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

/// What a start brings along for its fetch.
pub(crate) struct Order {
    deadline: Instant,
    /// The gateway's `SSL_CERT_FILE`, if it is set.
    ca_bundle: Option<OsString>,
    seams: Seams,
    /// Cancelled when the caller of the start went away.
    pub(super) dropped: CancellationToken,
}

impl Order {
    /// Production's order.
    pub(crate) fn new(deadline: Instant, ca_bundle: Option<OsString>) -> Self {
        Self::with(deadline, ca_bundle, Seams::system())
    }

    fn with(deadline: Instant, ca_bundle: Option<OsString>, seams: Seams) -> Self {
        Self {
            deadline,
            ca_bundle,
            seams,
            dropped: CancellationToken::new(),
        }
    }

    /// Whether the start is still wanted: asked before each thing it makes
    /// or starts, as a caller that has left gets nothing started.
    ///
    /// # Errors
    ///
    /// The caller went away; nobody reads the refusal.
    pub(super) fn wanted(&self) -> Result<(), Refusal> {
        if self.dropped.is_cancelled() {
            return Err(Refusal::Step(
                "starting the preview (the request was dropped)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Whether a step that was refused may be tried once more: the start is
    /// still wanted and its deadline has not passed.
    pub(super) fn in_time(&self) -> bool {
        self.wanted().is_ok() && Instant::now() < self.deadline
    }
}

/// The package a preview fetches, and the node and npm that fetch it.
pub(super) struct Npx {
    /// The supported node beside `npx`, by its canonical path.
    pub(super) node: PathBuf,
    /// npm's script, which `node` runs.
    npm: PathBuf,
    spec: String,
    /// The server's own arguments: the run's alone, never a fetch step's.
    run_args: Vec<String>,
}

/// What `target` fetches: `None` for a command that is not `npx`.
///
/// # Errors
///
/// A package that is no plain registry spec, any `uvx`, or an `npx` with no
/// supported node or no npm beside it.
pub(super) fn npx(target: &Target, user_home: &Path) -> Result<Option<Npx>, Refusal> {
    let phases = phases_of(target)?;
    let spec = match phases.fetch {
        None => return Ok(None),
        Some(Fetch::Uv(_)) => return Err(Refusal::Command(UV_NOT_ENABLED.to_owned())),
        Some(Fetch::Npm(spec)) => spec,
    };
    // Where npx was found counts, not where its link leads: that is npm's own
    // package, with no node beside it.
    let place = std::env::var_os("PATH");
    let npx = crate::capability::resolve_command(&text(&target.program)?, place.as_deref(), None)
        .map_err(|e| refused(FetchStep::Setup, &format!("finding npx: {e}")))?;
    let node = node::beside(&npx, user_home)?;
    let run_args = phases.run_args.iter().map(|arg| text(Path::new(arg)));
    Ok(Some(Npx {
        npm: node.npm_cli()?,
        node: node.binary,
        spec,
        run_args: run_args.collect::<Result<_, _>>()?,
    }))
}

/// A fetch's hold on the proxy. The slot's guard goes first: its drop ends
/// the credential and shuts the tunnels before the next fetch gets the slot.
pub(super) struct Access {
    _attached: Attached,
    _proxy: AllowlistProxy,
}

/// What a finished fetch leaves for the answer; empty when there was none.
#[derive(Default)]
pub(super) struct Fetched {
    /// Where the fetch could connect, for the report.
    pub(super) allowlist: Option<String>,
    /// The processes outside a step's group that its end killed.
    pub(super) killed: Vec<u32>,
}

/// `step`'s refusal, `detail` in brackets.
fn refused(step: FetchStep, detail: &str) -> Refusal {
    Refusal::Step(format!("{} ({detail})", step.describe()))
}

/// The refusal of a fetch whose caller went away; nobody reads it.
fn dropped_by_caller(step: FetchStep) -> Refusal {
    refused(step, "the request was dropped")
}

/// Fetch `npx`'s package into the home of `guard`, blocking, and make `plan`
/// the plan of its run. When this returns the fetch's credential is refused,
/// whatever came of it, and no process of it is left, unless the refusal
/// names some: the home is then kept attached.
pub(super) fn fetch(
    guard: &mut Guard,
    gateway: &Path,
    npx: &Npx,
    plan: &mut Plan,
    order: &Order,
) -> Result<Fetched, Refusal> {
    let home_text = plan.profile.home.clone();
    let home_path = Path::new(&home_text);
    let home = npm::open_dir(CWD, home_path)
        .map_err(|e| refused(FetchStep::Setup, &format!("opening the home: {e}")))?;
    let trust = trust_files(&home, home_path, order.ca_bundle.as_deref())?;
    plan.profile.trust = Some(trust.clone());
    mkdirat(&home, PKG, Mode::RWXU)
        .map_err(|e| refused(FetchStep::Setup, &format!("making the install folder: {e}")))?;

    let runtime = Handle::current();
    let (access, credential, port, allowlist) = runtime.block_on(open_access(order))?;

    let node = text(&npx.node)?;
    let node_dir = text(npx.node.parent().unwrap_or(Path::new("/")))?;
    let npm_dir = text(npx.npm.parent().unwrap_or(Path::new("/")))?;
    let npm = text(&npx.npm)?;
    let pkg = home_path.join(PKG);
    let prefix = text(&pkg)?;
    let env = npm::fetch_env(
        credential.secret(),
        port,
        &format!("{node_dir}:{npm_dir}"),
        &home_text,
        &trust,
    );
    let mut fetching = plan.clone();
    fetching.env = env;
    fetching.profile.proxy = Some(port);
    let mut killed = Vec::new();
    let mut step = |step: FetchStep, args: &[&str]| {
        order.wanted()?;
        fetching.target = [node.as_str(), npm.as_str()]
            .iter()
            .chain(args)
            .map(|arg| (*arg).to_owned())
            .collect();
        let mut ran = follow(guard, gateway, &fetching, order);
        // One list, whichever step's end killed them.
        killed.append(&mut ran.end.killed);
        ran.end.killed.clone_from(&killed);
        judge(step, &ran, credential.secret())
    };
    step(
        FetchStep::NpmInstall,
        &[
            "install",
            "--package-lock-only",
            "--ignore-scripts",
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
        &["ci", "--ignore-scripts", "--prefix", &prefix],
    )?;
    // From here the credential is refused and every tunnel it opened is shut;
    // a return above does the same.
    drop(access);

    let install = Install::open(&home, Path::new(PKG), pkg)
        .map_err(|e| Refusal::Step(format!("opening the install ({e})")))?;
    let Run { argv, path, .. } = npm::run_after(
        &install,
        &npx.spec,
        &npx.run_args,
        &node_dir,
        Some(&npx.node),
    )?;
    plan.target = argv;
    for (name, value) in &mut plan.env {
        if name == "PATH" {
            value.clone_from(&path);
        }
    }
    Ok(Fetched {
        allowlist: Some(allowlist),
        killed,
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
async fn open_access(order: &Order) -> Result<(Access, Credential, u16, String), Refusal> {
    let Order {
        seams,
        deadline,
        dropped,
        ..
    } = order;
    let deadline = *deadline;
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
        () = dropped.cancelled() => return Err(dropped_by_caller(FetchStep::Setup)),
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
    /// It never started, or not under its watchdog.
    Refused(Refusal),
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

/// Run one step under a guard of its own: start it, hand it its plan, drain
/// its output, wait for its leader, and end it whatever happened. An end that
/// is not clean keeps the home of `guard` attached, and says so.
fn follow(guard: &mut Guard, gateway: &Path, plan: &Plan, order: &Order) -> Ran {
    let mut phase = guard.phase(order.seams.scanner);
    let started = encoded(plan).and_then(|text| Ok((text, spawn(&mut phase, gateway, plan)?)));
    let (seen, drains) = match started {
        Err(refusal) => (Seen::Refused(refusal), None),
        Ok((text, (stdin, stdout, stderr))) => {
            let pipes = stdout
                .into_owned_fd()
                .and_then(|out| Ok((out, stderr.into_owned_fd()?)));
            match pipes {
                Err(e) => {
                    let e = std::io::Error::new(e.kind(), "its output has no pipe");
                    (Seen::Failed(e), None)
                }
                Ok((out, err)) => {
                    let drains = drain(std::fs::File::from(out), std::fs::File::from(err));
                    // A failed write needs no word here: a helper that ended
                    // before it read the plan says why itself.
                    Handle::current().block_on(send(stdin, &text, order));
                    (watch(&phase, order), Some(drains))
                }
            }
        }
    };
    let mut end = phase.finish();
    if !end.clean {
        guard.keep_home();
        end.home_unconfirmed = true;
    }
    // A survivor may hold a pipe open: its output is then left to the drains'
    // own threads, which end when it does.
    let (out, err) = match drains {
        Some(drains) if end.clean => drains.join(),
        _ => (Vec::new(), Vec::new()),
    };
    Ran {
        seen,
        end,
        out,
        err,
    }
}

/// `plan` as the helper reads it. An error gives its kind alone: this plan
/// holds the proxy credential.
fn encoded(plan: &Plan) -> Result<String, Refusal> {
    serde_json::to_string(plan).map_err(|e| {
        let kind = e.classify();
        refused(FetchStep::Setup, &format!("writing its plan: {kind:?}"))
    })
}

/// Write `plan` and close the pipe, so the helper reads to its end and the
/// target finds nothing there.
async fn send(mut stdin: tokio::process::ChildStdin, plan: &str, order: &Order) {
    tokio::select! {
        _ = tokio::time::timeout_at(order.deadline, stdin.write_all(plan.as_bytes())) => {}
        () = order.dropped.cancelled() => {}
    }
}

/// Look at the leader until it exits, the deadline passes or the caller goes.
fn watch(phase: &Guard, order: &Order) -> Seen {
    loop {
        match phase.try_wait() {
            Ok(Some(status)) => return Seen::Exited(status),
            Ok(None) => {}
            Err(e) => return Seen::Failed(e),
        }
        if order.dropped.is_cancelled() {
            return Seen::Dropped;
        }
        if Instant::now() >= order.deadline {
            return Seen::PastDeadline;
        }
        std::thread::sleep(POLL);
    }
}

/// The step's verdict. A process that may still run comes first, whatever the
/// step's own result: nothing may follow it. The words are those of any
/// preview whose end was not clean.
fn judge(step: FetchStep, ran: &Ran, credential: &str) -> Result<(), Refusal> {
    if !ran.end.clean {
        let cause = ran.end.cause.map(ToOwned::to_owned);
        let said: Vec<String> = cause.into_iter().chain(ran.end.unconfirmed()).collect();
        return Err(refused(FetchStep::Sweep, &said.join("; ")));
    }
    if let Some(cause) = ran.end.cause {
        return Err(refused(step, cause));
    }
    match &ran.seen {
        Seen::Refused(refusal) => Err(refusal.clone()),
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

#[cfg(test)]
#[path = "fetch_tests/mod.rs"]
pub(in crate::preview_sandbox) mod rows;
