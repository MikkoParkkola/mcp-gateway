// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS launch (ADR-027). One preview is the prepared root, a fresh folder with its
//! 1 GiB home image, the helper under the run profile leading its own
//! process group, and the memory watchdog over that group. [`Guard`] takes
//! each over as it is made and ends exactly what it holds, in one order.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::fetch::{self, Fetched, Order};
use super::home::{PreviewDir, Root};
use super::home_image::make::make_home;
use super::home_image::root_acl::{Prepared, prepare_root};
use super::home_image::{Detached, Image};
use super::node;
use super::plan::{FROM_STDIN, Plan, ProfilePlan};
use super::probe::plan_processes;
use super::probe_run::{HELPER_START, protected_list};
use super::profile::{self, ProfileInputs, Reach};
use super::scan::{self, Host, Scanned};
use super::watchdog::{self, Group as _, Kill, Killing, Leader, ProcessGroup, Watchdog};
use crate::preview_sandbox::helper_args::SANDBOX;
use crate::preview_sandbox::preview::{Ended, GroupKill, Known};
use crate::preview_sandbox::{
    Isolation, Network, Preview, Refusal, StartFailed, Started, TEARDOWN_CAP, Target,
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
    /// A kill of that group was sent, by [`Guard::kill`] or the watchdog.
    sent: bool,
    /// The leader's pid and unique id, read at the spawn.
    pid: Option<u32>,
    root: Option<u64>,
    /// The leader's handle until the watchdog takes it.
    leader: Option<Leader>,
    watchdog: Option<Watchdog<Leader>>,
    /// The escapee scan: the host's in production, a row's own in rows.
    scanner: Scanner,
    /// What the teardown knows, before and after it detaches the home image.
    known: Known,
    /// The teardown ran: the drop has nothing left to do.
    finished: bool,
}

/// An escapee scan for the preview marked `mark`, and what it found.
pub(super) type Scanner = fn(mark: &str, kill: Kill, who: scan::Preview) -> Scanned;

/// The host's escapee scan, named at WARN when it was not clean.
pub(super) fn host_scan(mark: &str, kill: Kill, who: scan::Preview) -> Scanned {
    told(mark, scan::scan(&mut Host::new(mark), kill, who))
}

/// `scanned`, with a WARN if it was not clean: whether it settled, whether its
/// last process list was whole, why each of the preview's processes is named, and only how many others
/// kept it open, since those may be strangers.
fn told(mark: &str, scanned: Scanned) -> Scanned {
    if !scanned.clean {
        tracing::warn!(
            mark,
            settled = scanned.settled,
            limit = ?scan::DEADLINE,
            list_failed_or_cut = scanned.doubt,
            signalled = ?scanned.signalled,
            reported = ?scanned.why,
            unnamed = ?scanned.unnamed,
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
            sent: false,
            pid: None,
            root: None,
            leader: None,
            watchdog: None,
            scanner: host_scan,
            known: Known::default(),
            finished: false,
        }
    }

    /// Where [`Guard::finish`] puts what it knows, before the detach and at
    /// its end.
    pub(crate) fn known(&self) -> Known {
        self.known.clone()
    }

    /// A second guard for one step of this preview's fetch. It carries the
    /// same marker, so `scanner` looks for the step's processes, and owns no
    /// home, so ending it leaves this guard's image alone.
    pub(super) fn phase(&self, scanner: Scanner) -> Self {
        let mut step = Self::new(Arc::clone(&self.prepared), self.mark.clone());
        step.scanner = scanner;
        step
    }

    /// Let go of the home without detaching it, since a fetch step that was
    /// not seen to end may be using it. The log names the folder, and the
    /// left-over clean-up of a later gateway run takes it from there.
    pub(super) fn keep_home(&mut self) {
        self.home(false);
        self.image = None;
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

    /// Let the helper start, over its `stdin`: refused until the watchdog
    /// holds the leader, so no target ever runs unwatched.
    fn let_go(&self, stdin: &tokio::process::ChildStdin) -> Result<(), Refusal> {
        if self.watchdog.is_none() {
            return Err(Refusal::Step(
                "starting the preview (nothing watches its memory)".to_owned(),
            ));
        }
        rustix::io::write(stdin, b"\n")
            .map(drop)
            .map_err(|e| Refusal::Step(format!("starting the preview ({e})")))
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
            Some(Kill::Signalled) => {
                self.sent = true;
                Ok(())
            }
            Some(Kill::SeenEmpty) => Ok(()),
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
    /// The teardown, blocking: (a) the watchdog's last pass, which hands the
    /// leader back; (b) one group kill, and the leader's own; (c) the escapee scan; (d) the
    /// leader's reap, bounded by [`TEARDOWN_CAP`]; (e) the home image
    /// detached and its folder removed, after a clean end only. Whether the
    /// end was clean, why the watchdog ended it if it did, and the pids of the
    /// group kill and the scan: an unclean end keeps the home (MACOS.6).
    pub(crate) fn finish(&mut self) -> Ended {
        self.finished = true;
        let mut clean = true;
        let mut ended = Ended::default();
        let leader = match self.watchdog.take() {
            Some(watchdog) => {
                let finished = watchdog.finish();
                ended.cause = finished.stop.map(watchdog::Stop::words);
                match finished.killing {
                    Killing::NotNeeded => {}
                    Killing::Emptied => self.sent = true,
                    Killing::Survived => clean = false,
                }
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
            let pid = self.group.as_ref().and(self.pid);
            ended.group = group_kill(pid, self.sent, kill);
            let scanned = self.scanned(kill);
            clean &= scanned.clean;
            // A settled scan leaves nobody, a refused kill's process
            // included; an unsettled one still lists some it sent a kill to.
            if scanned.clean {
                ended.killed = scanned.killed;
            } else {
                let killed: BTreeSet<u32> = scanned.signalled.into_iter().collect();
                let left: BTreeSet<u32> = scanned.reported.into_iter().collect();
                ended.left = left.difference(&killed).copied().collect();
                ended.killed = killed.into_iter().collect();
            }
            clean &= reap(leader);
        }
        ended.unsettled = !clean;
        ended.home_unconfirmed = self.image.is_some();
        // The detach can outlast the route's limit: what is known by now is
        // told first, so that answer still names the processes.
        self.known.tell(&ended);
        ended.clean = self.home(clean);
        ended.home_unconfirmed &= !ended.clean;
        self.known.tell(&ended);
        ended
    }

    /// The end of a dropped preview, which has no caller left to report to:
    /// one that was not clean is logged.
    fn finish_dropped(&mut self) {
        let ended = self.finish();
        if !ended.clean {
            let said = said_of(&ended).join("; ");
            tracing::warn!("a command preview was dropped; its end was not clean: {said}");
        }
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

/// What the end reports of group `pid`: killed if a kill was `sent` before or
/// `last` sent one, not killed if none took, nothing for a group that was
/// already empty.
fn group_kill(pid: Option<u32>, sent: bool, last: Kill) -> Option<GroupKill> {
    let killed = sent || matches!(last, Kill::Signalled);
    if !killed && matches!(last, Kill::SeenEmpty) {
        return None;
    }
    pid.map(|pid| GroupKill { pid, killed })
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
    /// A preview dropped before its end: the group kill at once, then the
    /// same teardown on a thread of its own, so no async worker waits on it;
    /// here, if that thread cannot start.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // The teardown sends its own kill as well, and reports what it did.
        let _ = self.kill();
        let mut rest = Self::new(Arc::clone(&self.prepared), String::new());
        rest.finished = true;
        let mut taken = std::mem::replace(self, rest);
        // Set before the move, so no drop of `taken` comes back here.
        taken.finished = true;
        // Handed over once the thread runs: one that cannot start has let go
        // of its end of the channel, and the send gives `taken` back.
        let (give, take) = std::sync::mpsc::channel::<Self>();
        let spawned = std::thread::Builder::new()
            .name("preview-teardown".to_owned())
            .spawn(move || {
                if let Ok(mut taken) = take.recv() {
                    taken.finish_dropped();
                }
            });
        if let Err(e) = spawned {
            tracing::error!("a dropped command preview's teardown has no thread of its own: {e}");
        }
        if let Err(std::sync::mpsc::SendError(mut taken)) = give.send(taken) {
            taken.finish_dropped();
        }
    }
}

/// Start `target` under the run profile, with the route's `extra` paths
/// protected too. Every step runs on the blocking pool. A refusal after
/// anything was made comes after that thing's teardown; a teardown that was
/// not clean keeps the home and says so in the log.
pub(crate) async fn start(
    gateway: PathBuf,
    target: Target,
    extra: Vec<PathBuf>,
    order: Order,
) -> Result<Started, Box<StartFailed>> {
    // A caller that drops this start ends its fetch, which looks for that.
    let _caller = order.dropped.clone().drop_guard();
    let launching = move || launch(&gateway, &target, &extra, &order);
    let launched = tokio::task::spawn_blocking(launching).await;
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

/// The launch, blocking: whether this Mac can end a preview, the command
/// check, the home's place, the root, the home, the plan, then the helper and
/// its watchdog.
fn launch(
    gateway: &Path,
    target: &Target,
    extra: &[PathBuf],
    order: &Order,
) -> Result<Started, Refusal> {
    can_end(crate::transport::kill_available())?;
    let npx = fetch::npx(target, &user_home()?)?;
    let program = match &npx {
        Some(npx) => npx.node.clone(),
        None => program_of(target)?,
    };
    let node = node::program(&program, &user_home()?)?;
    let (protected, temp) = home_place(extra, node.as_ref())?;
    let prepared = prepare_root(&temp)?;
    let mark = crate::ids::new_v4().simple().to_string();
    order.wanted()?;
    let mut guard = Guard::new(Arc::clone(&prepared), mark.clone());
    let place = |name: &str| PreviewDir::make(prepared.root(), prepared.folder().path(), name);
    let made = make_home(prepared.tool(), &mark, place, || order.in_time())?;
    let image = guard.image.insert(made);
    // From here the home exists: whatever is refused, its teardown comes first.
    let home = text(image.home().path());
    let in_home = |guard: &mut Guard| {
        let home = home?;
        let mut plan = Plan {
            target: argv(&program, target)?,
            env: env(&home, node.as_ref())?,
            mark,
            profile: ProfilePlan {
                home: home.clone(),
                protected: protected.clone(),
                trust: None,
                proxy: None,
            },
            cpu: CPU_SECONDS,
            processes: plan_processes(
                rustix::process::getrlimit(rustix::process::Resource::Nproc).current,
            )?,
        };
        // An npx command's package comes in first, and the plan is then its run's.
        let fetched = match npx {
            Some(npx) => fetch::fetch(guard, gateway, &npx, &mut plan, order)?,
            None => Fetched::default(),
        };
        let trust = plan.profile.trust.as_deref();
        let mut isolation = isolation(&home, &protected, trust, node.as_ref())?;
        isolation.network.fetch = fetched.allowlist;
        order.wanted()?;
        let pipes = spawn(guard, gateway, &plan)?;
        Ok::<_, Refusal>((pipes, isolation, fetched.killed))
    };
    let ((stdin, stdout, stderr), isolation, killed) =
        in_home(&mut guard).map_err(|refusal| torn_down(&mut guard, refusal))?;
    Ok(Started {
        stdin,
        stdout,
        stderr,
        isolation,
        preview: Preview::guarded(guard).after_fetch(killed),
    })
}

/// `refusal`, once all that `guard` holds is torn down, with why its watchdog
/// ended it, if it did, and what an end that was not clean left open. A fetch
/// step whose own end was not clean has said so in its refusal and let go of
/// the home, so nothing is said twice.
fn torn_down(guard: &mut Guard, refusal: Refusal) -> Refusal {
    let said = said_of(&guard.finish());
    if said.is_empty() {
        return refusal;
    }
    let said = said.join("; ");
    match refusal {
        Refusal::Step(why) => Refusal::Step(format!("{why}; {said}")),
        Refusal::Command(why) => Refusal::Command(format!("{why}; {said}")),
        // The host's own refusals all come before a home exists.
        other => Refusal::Step(format!("{other}; {said}")),
    }
}

/// Why the watchdog ended a preview, if it did, and what an end that was not
/// clean left open.
fn said_of(ended: &Ended) -> Vec<String> {
    let mut said: Vec<String> = ended.cause.map(ToOwned::to_owned).into_iter().collect();
    if !ended.clean {
        said.extend(ended.unconfirmed());
    }
    said
}

/// The helper's three pipes, once it runs leading its own group under the
/// watchdog; each part is the guard's the moment it exists.
pub(super) fn spawn(
    guard: &mut Guard,
    gateway: &Path,
    plan: &Plan,
) -> Result<
    (
        tokio::process::ChildStdin,
        tokio::process::ChildStdout,
        tokio::process::ChildStderr,
    ),
    Refusal,
> {
    // Only a fetch step's plan has a proxy, and its environment the proxy's
    // credential: every user can list arguments, so its caller writes that
    // plan to the pipe and the argument just says so.
    let over_stdin = plan.profile.proxy.map(|_| FROM_STDIN.to_owned());
    let plan = over_stdin
        .map_or_else(|| serde_json::to_string(plan), Ok)
        .map_err(|e| Refusal::Step(format!("writing the preview's plan ({e})")))?;
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(held_start())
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
        (Some(stdin), Some(stdout), Some(stderr)) => {
            guard.let_go(&stdin)?;
            Ok((stdin, stdout, stderr))
        }
        _ => Err(Refusal::Step(
            "launching the preview (its stdio was not piped)".to_owned(),
        )),
    }
}

/// [`HELPER_START`] behind a wait for the one line [`Guard::let_go`] sends;
/// end of input, as when the gateway died, starts nothing. The shell reads a
/// pipe byte by byte, so what follows that line is left for the target.
fn held_start() -> String {
    format!("read -r held || exit 1; {HELPER_START}")
}

/// The target's program, found as the gateway would run it and canonical:
/// what the command check, the profile and the helper all read.
fn program_of(target: &Target) -> Result<PathBuf, Refusal> {
    let requested = target
        .program
        .to_str()
        .ok_or_else(|| Refusal::Step("finding the program (not UTF-8)".to_owned()))?;
    let path = std::env::var_os("PATH");
    let found = crate::capability::resolve_command(requested, path.as_deref(), None)
        .map_err(|e| Refusal::Step(format!("finding {requested} ({e})")))?;
    std::fs::canonicalize(&found).map_err(|e| Refusal::Step(format!("finding {requested} ({e})")))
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
    for arg in &target.args {
        argv.push(
            arg.to_str()
                .ok_or_else(|| Refusal::Step("reading an argument (not UTF-8)".to_owned()))?
                .to_owned(),
        );
    }
    Ok(argv)
}

/// The run environment: `PATH` led by node's own folder when node runs,
/// then the system's, and the home as `HOME` and `TMPDIR`; nothing of the
/// gateway's.
fn env(home: &str, node: Option<&node::Node>) -> Result<Vec<(String, String)>, Refusal> {
    let mut path = Vec::new();
    if let Some(dir) = node.and_then(|node| node.binary.parent()) {
        path.push(text(dir)?);
    }
    path.extend(["/usr/bin", "/bin"].map(ToOwned::to_owned));
    Ok(vec![
        ("PATH".to_owned(), path.join(":")),
        ("HOME".to_owned(), home.to_owned()),
        ("TMPDIR".to_owned(), home.to_owned()),
    ])
}

/// Refuse a Mac without the kernel's kill by identity (`available`): there an
/// escaped process could only be killed by a pid that may be another's by
/// then. The function's presence decides, never a version number; the text
/// names the version that is promised.
pub(super) fn can_end(available: bool) -> Result<(), Refusal> {
    if available {
        return Ok(());
    }
    Err(Refusal::Step(
        "checking that this Mac can end a preview's processes safely (it needs macOS 15 or later)"
            .to_owned(),
    ))
}

/// What a start protects, with the route's `extra` paths, and the temporary
/// folder its home goes in; refused where the first cannot be resolved or the
/// second lies in a place no home may.
pub(super) fn home_place(
    extra: &[PathBuf],
    node: Option<&node::Node>,
) -> Result<(Vec<String>, PathBuf), Refusal> {
    let protected = protected_list(extra)?;
    let temp = std::env::temp_dir();
    outside_denied(&Root::place(&temp)?, &protected, node)?;
    Ok((protected, temp))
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

/// The report, from the same builder the helper runs the profile from.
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
        listed_only: built.listed_only,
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

#[cfg(tp2)]
#[cfg(test)]
#[path = "launch_tests.rs"]
mod tests;
