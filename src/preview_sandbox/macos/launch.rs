// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS launch (ADR-027), dark: only the rows' door starts it until the
//! macOS flip. One preview is the prepared root, a fresh folder with its
//! 1 GiB home image, the helper under the run profile leading its own
//! process group, and the memory watchdog over that group. [`Guard`] takes
//! each over as it is made and ends exactly what it holds, in one order.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::fetch::{self, Access, Npx, Seams};
use super::home::{PreviewDir, Root};
use super::home_image::root_acl::{Prepared, prepare_root};
use super::home_image::{Detached, Image};
use super::node;
use super::plan::{FROM_STDIN, Plan, ProfilePlan};
use super::probe::plan_processes;
use super::probe_run::{HELPER_START, protected_list};
use super::profile::{self, ProfileInputs, Reach};
use super::scan::{self, Host, Scanned};
use super::watchdog::{self, Group as _, Kill, Killing, Leader, ProcessGroup, Watchdog};
use crate::preview_sandbox::fetch::Fetch;
use crate::preview_sandbox::helper_args::SANDBOX;
use crate::preview_sandbox::preview::Ended;
use crate::preview_sandbox::{
    Isolation, Network, Preview, Refusal, StartFailed, Started, TEARDOWN_CAP, Target,
    UV_NOT_ENABLED,
};

/// CPU seconds each preview process may use: the preview's own 30 s.
const CPU_SECONDS: u64 = 30;

/// How the report states the macOS cleanup: what the teardown does and what
/// it cannot find, never that anything is gone.
const CLEANUP: &str = "process group killed, then marked escapees; a process the scan cannot \
     find stays inside the sandbox; the home image detached";

/// One preview, by what has been made of it so far. Each stage is taken
/// over the moment it exists, so every early return drops into the one
/// teardown: [`Guard::finish`].
pub(crate) struct Guard {
    prepared: Arc<Prepared>,
    /// The preview id, the marker's value.
    mark: String,
    image: Option<Image>,
    /// The helper's process group, read from its handle at the spawn.
    group: Option<ProcessGroup>,
    /// The leader's pid and unique id, read at the spawn.
    pid: Option<u32>,
    root: Option<u64>,
    /// The leader's handle until the watchdog takes it.
    leader: Option<Leader>,
    watchdog: Option<Watchdog<Leader>>,
    /// The fetch's hold on the gateway's proxy, while there is a fetch.
    access: Option<Access>,
    /// The escapee scan: the host's in production, a row's own in rows.
    scanner: Scanner,
    /// How the phases that are over ended, taken together: a fetch's two
    /// steps, then the run.
    ended: Ended,
    /// The teardown ran: the drop has nothing left to do.
    finished: bool,
}

/// An escapee scan for the preview marked `mark`, and what it found.
pub(super) type Scanner = fn(mark: &str, kill: Kill, who: scan::Preview) -> Scanned;

/// The host's escapee scan, named at WARN when it did not settle.
pub(super) fn host_scan(mark: &str, kill: Kill, who: scan::Preview) -> Scanned {
    let scanned = scan::scan(&mut Host::new(mark), kill, who);
    if !scanned.clean {
        tracing::warn!(
            mark,
            reported = ?scanned.reported,
            "a command preview's processes could not all be confirmed ended"
        );
    }
    scanned
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("mark", &self.mark)
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl Guard {
    fn new(prepared: Arc<Prepared>, mark: String) -> Self {
        Self {
            prepared,
            mark,
            image: None,
            group: None,
            pid: None,
            root: None,
            leader: None,
            watchdog: None,
            access: None,
            scanner: host_scan,
            ended: Ended {
                clean: true,
                ..Ended::default()
            },
            finished: false,
        }
    }

    /// Hold the fetch's way to the proxy until [`Self::close_access`] or the
    /// teardown, whichever comes first.
    pub(super) fn hold(&mut self, access: Access) {
        self.access = Some(access);
    }

    /// End the fetch's way to the proxy: when this returns its credential is
    /// refused and every tunnel opened with it is shut.
    pub(super) fn close_access(&mut self) {
        self.access = None;
    }

    /// The leader's pid, group and unique id, read from its handle at once.
    fn read_leader(&mut self, leader: &Leader) {
        self.pid = leader.id();
        self.group = ProcessGroup::of(leader);
        self.root = self
            .pid
            .and_then(|pid| match crate::transport::identity(pid) {
                crate::transport::procargs::Ident::Known { uniqueid, .. } => Some(uniqueid),
                _ => None,
            });
    }

    /// The leader's pid while the preview runs.
    pub(crate) fn id(&self) -> Option<u32> {
        self.pid
    }

    /// The group kill, sent now: legal while the leader is unreaped, as only
    /// the teardown reaps it.
    ///
    /// # Errors
    ///
    /// No group yet, or a kill that did not take.
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        match self.group.as_mut().map(ProcessGroup::kill) {
            Some(Kill::Signalled | Kill::SeenEmpty) => Ok(()),
            Some(Kill::NotTaken) => Err(io::Error::other("the preview's group kill did not take")),
            None => Err(io::Error::other("the preview has no process group yet")),
        }
    }

    /// The leader's exit status once it has exited, read without reaping it:
    /// the watchdog holds the leader, and its pid, the group id, must stay
    /// taken until the teardown.
    ///
    /// # Errors
    ///
    /// No leader yet, or the read's own error.
    pub(crate) fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        let pid = self
            .pid
            .ok_or_else(|| io::Error::other("the preview has no leader yet"))?;
        exited(pid)
    }
}

/// `pid`'s exit status if it has exited, left waitable (`WNOWAIT`).
fn exited(pid: u32) -> io::Result<Option<ExitStatus>> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    use std::os::unix::process::ExitStatusExt as _;
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::other("the leader's pid is not a pid"))?;
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let Some(status) = waitid(WaitId::Pid(pid), options)? else {
        return Ok(None);
    };
    Ok(status
        .exit_status()
        .map(|code| ExitStatus::from_raw(code << 8))
        .or_else(|| status.terminating_signal().map(ExitStatus::from_raw)))
}

impl Guard {
    /// The teardown, blocking: a fetch's way to the proxy closed first, then
    /// the running phase ended, then the home image detached and its folder
    /// removed, if every phase ended clean; one that did not keeps the home
    /// (MACOS.6). What is returned covers every phase: the pids each one's
    /// scan names, and why the watchdog ended one, if it did.
    pub(crate) fn finish(&mut self) -> Ended {
        self.finished = true;
        self.close_access();
        self.end_phase();
        let mut ended = std::mem::take(&mut self.ended);
        ended.clean = self.home(ended.clean);
        ended
    }

    /// End the running phase, blocking, if there is one: (a) the watchdog's
    /// last pass, which hands the leader back; (b) one group kill, and the
    /// leader's own; (c) the escapee scan; (d) the leader's reap, bounded by
    /// [`TEARDOWN_CAP`]. The guard forgets the phase's pid with the reap,
    /// which frees it, and adds how this phase ended to the preview's own end.
    pub(super) fn end_phase(&mut self) -> Ended {
        let mut ended = Ended {
            clean: true,
            ..Ended::default()
        };
        let leader = match self.watchdog.take() {
            Some(watchdog) => {
                let finished = watchdog.finish();
                ended.cause = finished.stop.map(watchdog::Stop::words);
                ended.clean = finished.killing != Killing::Survived;
                Some(finished.leader)
            }
            None => self.leader.take(),
        };
        if let Some(mut leader) = leader {
            let kill = self
                .group
                .as_mut()
                .map_or(Kill::NotTaken, ProcessGroup::kill);
            // The leader once more, through its own handle: when no group
            // kill reached it, it would otherwise only be waited for and
            // could outlive the preview. It is unreaped, so its pid is still
            // its own; one that has ended already is not harmed.
            let _ = leader.start_kill();
            let scanned = self.scanned(kill);
            ended.clean &= scanned.clean;
            // A settled scan knows what it killed is gone, a refused kill's
            // process too; an unsettled one knows it of nobody it names.
            if scanned.clean {
                ended.killed = scanned.killed;
            } else {
                let left = scanned.signalled.into_iter().chain(scanned.reported);
                ended.left = left.collect::<BTreeSet<_>>().into_iter().collect();
            }
            ended.clean &= reap(leader);
        }
        (self.pid, self.group, self.root) = (None, None, None);
        self.ended.clean &= ended.clean;
        self.ended.killed.extend(&ended.killed);
        self.ended.left.extend(&ended.left);
        self.ended.cause = self.ended.cause.or(ended.cause);
        ended
    }

    /// The escapee scan after the group kill; clean only when it settled.
    fn scanned(&self, kill: Kill) -> Scanned {
        let Some(root) = self.root else {
            return Scanned::default();
        };
        let who = scan::Preview {
            root,
            own: std::process::id(),
            uid: rustix::process::getuid().as_raw(),
        };
        (self.scanner)(&self.mark, kill, who)
    }

    /// The home's end: the image is detached after a clean end, and after
    /// any other kept attached, named, and left with the guard. A folder
    /// whose image never attached was already settled by [`Image::make`].
    fn home(&mut self, clean: bool) -> bool {
        let Some(image) = self.image.as_ref() else {
            return clean;
        };
        if !clean {
            tracing::warn!(
                home = %image.home().path().display(),
                "a command preview's home image was kept attached: its end was not clean"
            );
            return false;
        }
        // `detach` names an image it could not detach itself.
        let detached = image.detach(self.prepared.tool()) != Detached::Failed;
        if detached {
            self.image = None;
        }
        detached
    }
}

/// Reap `leader` within [`TEARDOWN_CAP`]: whether it was reaped.
fn reap(mut leader: Leader) -> bool {
    let until = Instant::now() + TEARDOWN_CAP;
    loop {
        match leader.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                // ponytail: an unreaped leader is leaked, never dropped: a
                // drop hands it to tokio's orphan reaper, which would free
                // its pid, the group id, under a later kill. One zombie per
                // such preview, until the gateway exits.
                std::mem::forget(leader);
                return false;
            }
        }
    }
}

impl Drop for Guard {
    /// A preview dropped before its end: the same teardown, on a thread of
    /// its own, so no async worker waits on it.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut rest = Self::new(Arc::clone(&self.prepared), String::new());
        rest.finished = true;
        let mut taken = std::mem::replace(self, rest);
        // Set before the move: a thread that cannot start drops `taken`
        // without coming back here.
        taken.finished = true;
        let spawned = std::thread::Builder::new()
            .name("preview-teardown".to_owned())
            .spawn(move || {
                taken.finish();
            });
        if spawned.is_err() {
            tracing::error!("a dropped command preview's teardown could not start");
        }
    }
}

/// What a launch is asked for.
pub(crate) struct Request {
    pub(crate) gateway: PathBuf,
    pub(crate) target: Target,
    /// The route's own paths to protect, beside the gateway's.
    pub(crate) extra: Vec<PathBuf>,
    /// When a fetch must be over; a launch that fetches nothing has no wait
    /// it bounds.
    pub(crate) deadline: tokio::time::Instant,
    /// `SSL_CERT_FILE`, for the fetch's one CA bundle.
    pub(crate) ca_bundle: Option<OsString>,
}

/// Start the request's target, after its fetch when it names an npm package.
/// The work is on the blocking pool. A refusal comes only after whatever was
/// made has been torn down; one whose teardown was not clean leaves the home
/// and a warning in the log.
pub(crate) async fn start(request: Request) -> Result<Started, Box<StartFailed>> {
    start_with(request, Seams::system()).await
}

/// [`start`] with the fetch's parts given. A caller that drops this future
/// ends the fetch it started: the launch sees the token at its next look and
/// takes the ordinary refusal path, teardown included.
pub(super) async fn start_with(
    request: Request,
    seams: Seams,
) -> Result<Started, Box<StartFailed>> {
    let dropped = CancellationToken::new();
    let _on_drop = dropped.clone().drop_guard();
    let launched = tokio::task::spawn_blocking(move || launch(&request, &seams, &dropped)).await;
    let refusal = match launched {
        Ok(Ok(started)) => return Ok(started),
        Ok(Err(refusal)) => refusal,
        Err(_) => Refusal::Step("starting the preview (its task ended)".to_owned()),
    };
    Err(Box::new(StartFailed {
        refusal,
        unreaped: None,
    }))
}

/// What a target comes to, checked before anything is made.
enum Command {
    /// A system tool or a script run by a supported node, as typed.
    Plain {
        program: PathBuf,
        node: Option<node::Node>,
    },
    /// An npm package, fetched and then run.
    Npx(Npx),
}

/// The target's command: the plan's own refusals first, then where its
/// program is.
fn command_of(target: &Target, user_home: &Path) -> Result<Command, Refusal> {
    let phases = crate::preview_sandbox::fetch::plan(target)?;
    let spec = match phases.fetch {
        Some(Fetch::Uv(_)) => return Err(Refusal::Command(UV_NOT_ENABLED.to_owned())),
        Some(Fetch::Npm(spec)) => spec,
        None => {
            let program = std::fs::canonicalize(found(target)?).map_err(|e| {
                Refusal::Step(format!("finding {} ({e})", target.program.display()))
            })?;
            let node = node::program(&program, user_home)?;
            return Ok(Command::Plain { program, node });
        }
    };
    let node = node::beside(&found(target)?, user_home)?;
    Ok(Command::Npx(Npx {
        npm: node.npm_cli()?,
        node,
        spec,
        run_args: arguments(&phases.run_args)?,
    }))
}

/// What every phase's plan of one preview shares.
pub(super) struct Frame {
    /// The home's canonical path, as the plan carries it.
    pub(super) home: String,
    protected: Vec<String>,
    mark: String,
    processes: u64,
}

impl Frame {
    /// The plan of one phase; `proxy` is a fetch step's port.
    pub(super) fn plan(
        &self,
        target: Vec<String>,
        env: Vec<(String, String)>,
        trust: Option<String>,
        proxy: Option<u16>,
    ) -> Plan {
        Plan {
            target,
            env,
            mark: self.mark.clone(),
            profile: ProfilePlan {
                home: self.home.clone(),
                protected: self.protected.clone(),
                trust,
                proxy,
            },
            cpu: CPU_SECONDS,
            processes: self.processes,
        }
    }
}

impl Command {
    /// The node this command runs by, if it does.
    fn node(&self) -> Option<&node::Node> {
        match self {
            Self::Plain { node, .. } => node.as_ref(),
            Self::Npx(npx) => Some(&npx.node),
        }
    }
}

/// Everything from the request to a running preview, on a blocking thread.
/// The refusals that need nothing made come first: a Mac that cannot end a
/// preview, a command no preview runs, a home where the profile denies one.
fn launch(
    request: &Request,
    seams: &Seams,
    dropped: &CancellationToken,
) -> Result<Started, Refusal> {
    can_end(crate::transport::kill_available())?;
    let command = command_of(&request.target, &user_home()?)?;
    let protected = protected_list(&request.extra)?;
    let processes =
        plan_processes(rustix::process::getrlimit(rustix::process::Resource::Nproc).current)?;
    let temp = std::env::temp_dir();
    outside_denied(&Root::place(&temp)?, &protected, command.node())?;
    let prepared = prepare_root(&temp)?;
    let mark = crate::ids::new_v4().simple().to_string();
    let mut guard = Guard::new(Arc::clone(&prepared), mark.clone());
    guard.scanner = seams.scanner;
    let dir = PreviewDir::make(prepared.root(), prepared.folder().path(), &mark)?;
    let image = guard.image.insert(Image::make(prepared.tool(), dir)?);
    let started = text(image.home().path()).and_then(|home| {
        let frame = Frame {
            home,
            protected,
            mark,
            processes,
        };
        phases(&mut guard, &frame, command, request, seams, dropped)
    });
    match started {
        Ok(((stdin, stdout, stderr), isolation)) => Ok(Started {
            stdin,
            stdout,
            stderr,
            isolation,
            preview: Preview::guarded(guard),
        }),
        Err(refusal) => {
            guard.finish();
            Err(refusal)
        }
    }
}

/// The fetch, when the command has one, then the run: its pipes, and the
/// report of what holds it.
fn phases(
    guard: &mut Guard,
    frame: &Frame,
    command: Command,
    request: &Request,
    seams: &Seams,
    dropped: &CancellationToken,
) -> Result<(Pipes, Isolation), Refusal> {
    let (target, path, node, fetched) = match command {
        Command::Plain { program, node } => {
            let target = argv(&program, &request.target)?;
            (target, run_path(node.as_ref())?, node, None)
        }
        Command::Npx(npx) => {
            let fetched = fetch::fetch(guard, frame, &npx, request, seams, dropped)?;
            let run = fetched.run;
            let held = (fetched.trust, fetched.allowlist);
            (run.argv, run.path, Some(npx.node), Some(held))
        }
    };
    let (trust, reached) = fetched.unzip();
    let Frame {
        home, protected, ..
    } = frame;
    let mut isolation = isolation(home, protected, trust.as_deref(), node.as_ref())?;
    isolation.network.fetch = reached;
    let plan = frame.plan(target, env(&frame.home, path), trust, None);
    Ok((spawn(guard, &request.gateway, &plan)?, isolation))
}

/// A helper's stdin, stdout and stderr.
pub(super) type Pipes = (
    tokio::process::ChildStdin,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
);

/// The helper's three pipes, once it runs leading its own group under the
/// watchdog; each part is the guard's the moment it exists. A fetch step's
/// plan is not sent here: its argument says it comes on standard input, for
/// the caller to write.
pub(super) fn spawn(guard: &mut Guard, gateway: &Path, plan: &Plan) -> Result<Pipes, Refusal> {
    let plan = if plan.profile.proxy.is_some() {
        FROM_STDIN.to_owned()
    } else {
        encoded(plan)?
    };
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(HELPER_START)
        .arg(gateway)
        .arg(SANDBOX)
        .arg(plan)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // The watchdog and the group kill need the target to lead its own
        // group: sh, the helper, sandbox-exec and the target are one pid.
        .process_group(0)
        .kill_on_drop(true);
    let mut child = crate::transport::spawn_alone(|| command.spawn())
        .map_err(|e| Refusal::Step(format!("starting the preview's helper ({e})")))?;
    guard.read_leader(&child);
    let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    if guard.group.is_none() || guard.root.is_none() {
        guard.leader = Some(child);
        return Err(Refusal::Step(
            "starting the preview's helper (it does not lead its own process group)".to_owned(),
        ));
    }
    match Watchdog::over(child, watchdog::BOUND, watchdog::EVERY) {
        Ok(watching) => guard.watchdog = Some(watching),
        Err(refused) => {
            let (leader, e) = *refused;
            guard.leader = Some(leader);
            return Err(Refusal::Step(format!(
                "starting the preview's memory watchdog ({e})"
            )));
        }
    }
    match pipes {
        (Some(stdin), Some(stdout), Some(stderr)) => Ok((stdin, stdout, stderr)),
        _ => Err(Refusal::Step(
            "launching the preview (its stdio was not piped)".to_owned(),
        )),
    }
}

/// `plan` as the helper reads it. An error names its kind alone, as a plan
/// may hold the proxy credential.
pub(super) fn encoded(plan: &Plan) -> Result<String, Refusal> {
    serde_json::to_string(plan)
        .map_err(|e| Refusal::Step(format!("writing the preview's plan ({:?})", e.classify())))
}

/// The target's program where the gateway would find it, links not followed.
fn found(target: &Target) -> Result<PathBuf, Refusal> {
    let requested = target
        .program
        .to_str()
        .ok_or_else(|| Refusal::Step("finding the program (not UTF-8)".to_owned()))?;
    let path = std::env::var_os("PATH");
    crate::capability::resolve_command(requested, path.as_deref(), None)
        .map_err(|e| Refusal::Step(format!("finding {requested} ({e})")))
}

/// The user's own home, canonical, for the nvm layout.
fn user_home() -> Result<PathBuf, Refusal> {
    crate::home_dir::home_dir()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .ok_or_else(|| Refusal::Step("finding the user's home folder".to_owned()))
}

/// UTF-8 text of `path`, as the plan carries it.
pub(super) fn text(path: &Path) -> Result<String, Refusal> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| Refusal::Step("a preview path that is not UTF-8".to_owned()))
}

/// The argv: the canonical program, then the target's arguments.
fn argv(program: &Path, target: &Target) -> Result<Vec<String>, Refusal> {
    let mut argv = vec![text(program)?];
    argv.extend(arguments(&target.args)?);
    Ok(argv)
}

/// `args` as the plan carries them.
fn arguments(args: &[OsString]) -> Result<Vec<String>, Refusal> {
    args.iter()
        .map(|arg| arg.to_str().map(ToOwned::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| Refusal::Step("reading an argument (not UTF-8)".to_owned()))
}

/// The `PATH` of a run that fetched nothing: node's own folder first when
/// node runs, then the system's two.
fn run_path(node: Option<&node::Node>) -> Result<String, Refusal> {
    let mut path = Vec::new();
    if let Some(dir) = node.and_then(|node| node.binary.parent()) {
        path.push(text(dir)?);
    }
    path.extend(["/usr/bin", "/bin"].map(ToOwned::to_owned));
    Ok(path.join(":"))
}

/// The run's whole environment, none of it the gateway's: `path`, and the
/// home as `HOME` and `TMPDIR`.
fn env(home: &str, path: String) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), path),
        ("HOME".to_owned(), home.to_owned()),
        ("TMPDIR".to_owned(), home.to_owned()),
    ]
}

/// Refuse a Mac without the kernel's kill by identity (`available`): there an
/// escaped process could only be killed by a pid that may be another's by
/// then. The function's presence decides, never a version number; the text
/// names the version that is promised.
fn can_end(available: bool) -> Result<(), Refusal> {
    if available {
        return Ok(());
    }
    Err(Refusal::Step(
        "checking that this Mac can end a preview's processes safely (it needs macOS 15 or later)"
            .to_owned(),
    ))
}

/// Refuse, by name, a `root` for the homes that lies in any path the profile
/// denies, or in a tree it makes readable, both from the profile's own
/// lists. A protected path would win over the home and the preview would
/// fail at its first write; a system path would be reopened by the home's
/// own allow; in a readable tree one preview could read another's home.
fn outside_denied(
    root: &Path,
    protected: &[String],
    node: Option<&node::Node>,
) -> Result<(), Refusal> {
    let report = isolation(&text(root)?, protected, None, node)?;
    for (paths, why) in [
        (&report.hidden, "no preview may reach"),
        (&report.readable, "every preview may read"),
    ] {
        if let Some(path) = paths.iter().find(|path| root.starts_with(path)) {
            return Err(Refusal::Step(format!(
                "placing the preview's home (the temporary folder puts it in {path}, which \
                 {why}; start the gateway with TMPDIR set to a folder outside it)"
            )));
        }
    }
    Ok(())
}

/// The run's report, from the same builder the helper runs the profile from.
/// `trust` is the folder a fetch before it trusted.
fn isolation(
    home: &str,
    protected: &[String],
    trust: Option<&str>,
    node: Option<&node::Node>,
) -> Result<Isolation, Refusal> {
    let protected: Vec<PathBuf> = protected.iter().map(PathBuf::from).collect();
    let built = profile::build(&ProfileInputs {
        home: Path::new(home),
        protected: &protected,
        reach: Reach::Nothing,
        trust: trust.map(Path::new),
        node,
    })?;
    Ok(Isolation {
        os: "macos",
        readable: built.readable,
        stat_only: built.stat_only,
        hidden: built.hidden,
        writable: built.writable,
        network: Network {
            fetch: None,
            run: "none",
        },
        cleanup: CLEANUP,
        memory: watchdog::MEMORY,
    })
}

#[cfg(test)]
#[path = "launch_fixture_tests.rs"]
pub(crate) mod fixture;

#[cfg(tp1)]
#[cfg(test)]
#[path = "launch_tests.rs"]
mod tests;
