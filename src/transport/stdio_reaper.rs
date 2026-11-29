// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One reaper thread per process for stdio process trees (MIK-7923, design P4).
//!
//! A retired or closed child's tree is handed over here and ended without any
//! Tokio runtime: the thread steps every tree it holds with
//! [`ChildTree::reap_step`] every [`TICK`], so a retire on an idle runtime still
//! ends the tree, and one stuck leader delays no other. The thread is created
//! before any child is spawned ([`ensure_started`]); after that a handover is a
//! channel send that cannot fail while the thread lives.

use std::process::ExitStatus;
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::error;

use super::child_tree::{ChildTree, Ending, REAP_DEADLINE, Reap};

/// What a stop leaves a backend's tree after its stdin closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopKind {
    /// A backend that may still save on its way out: the MCP stdio order,
    /// within the caller's stop deadline.
    Graceful,
    /// A backend judged dead or unresponsive (a failed start or handshake):
    /// the kill at once.
    Dead,
}

/// What a graceful stop keeps back for the kill and the reap after its
/// waits: the reap deadline, plus the margin the close waits beyond it.
pub(crate) const KILL_RESERVE: Duration = Duration::from_secs(REAP_DEADLINE.as_secs() + 1);

/// After a hurry, backends get SIGTERM about 100 ms before their kill, so a
/// nested gateway still sees SIGTERM and can hurry its own backends.
pub(crate) const HURRY_WINDOW: Duration = Duration::from_millis(300);

/// A wait shorter than this is skipped rather than sent for nothing.
pub(super) const MIN_PHASE: Duration = Duration::from_millis(100);

tokio::task_local! {
    /// The deadline by which the caller's stop must be over, waits included.
    static STOP_DEADLINE: tokio::time::Instant;
}

/// Run `stop` (a transport's close) under the caller's stop deadline: a
/// graceful stop splits what is left of it into its waits and the kill, so
/// it ends by then.
/// A plain function, not an `async fn`: an `async fn` would hold `stop` twice
/// (the argument beside the task-local future that owns it).
pub(crate) fn within_stop_deadline<F: std::future::Future>(
    deadline: tokio::time::Instant,
    stop: F,
) -> impl std::future::Future<Output = F::Output> {
    STOP_DEADLINE.scope(deadline, stop)
}

/// A gateway's stop deadline, shared with every tree its backends hand over,
/// so a tree already in its exit waits when the gateway stop begins is cut to
/// end by then too. Unset until the stop; after that it only moves earlier.
#[derive(Debug)]
pub(crate) struct StopDeadline {
    /// Keep a useful SIGTERM phase even after hurry setup consumes a few ms.
    hurried: std::sync::atomic::AtomicBool,
    /// The deadline and when it was last moved earlier, as one pair:
    /// nanoseconds after [`STOP_EPOCH`], `u64::MAX` while unset. A SIGTERM a
    /// tree's plan had due before the set-time is still owed, so the two are
    /// written and read together, never one without the other. A leaf lock:
    /// held only to read or write the pair, never while taking another lock.
    cut: parking_lot::Mutex<(u64, u64)>,
    /// Every graceful handover under this deadline, so the stop can wait for
    /// their kills before it returns; finished ones are pruned on each add.
    handed: parking_lot::Mutex<Vec<watch::Receiver<Reaped>>>,
    participant: participant::Participant,
    /// Every handover's ending, for the kill at the stop's return.
    #[cfg(unix)]
    published: parking_lot::Mutex<super::tree_end::Published>,
    /// Test-only: the report of the last return.
    #[cfg(all(test, unix))]
    last_report: parking_lot::Mutex<Option<super::tree_end::Report>>,
    /// Test-only: a hold every tree spawned under this deadline carries, so a
    /// row keeps all of one registry's trees unstepped in the reaper.
    #[cfg(all(test, unix))]
    tree_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>,
}

#[path = "stdio_reaper_participant.rs"]
mod participant;

#[path = "stdio_reaper_plan.rs"]
mod plan;
#[cfg(test)]
use plan::DEFAULT_STOP_BUDGET;
// Production plans through `ending_around_snapshot`; the rows still call it.
#[cfg(test)]
pub(super) use plan::graceful_ending;
use plan::{ending_around_snapshot, stop_budget};

/// The fixed origin [`StopDeadline`] counts from.
static STOP_EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

impl Default for StopDeadline {
    fn default() -> Self {
        Self {
            hurried: std::sync::atomic::AtomicBool::new(false),
            cut: parking_lot::Mutex::new((u64::MAX, u64::MAX)),
            handed: parking_lot::Mutex::default(),
            participant: participant::Participant::default(),
            #[cfg(unix)]
            published: parking_lot::Mutex::default(),
            #[cfg(all(test, unix))]
            last_report: parking_lot::Mutex::new(None),
            #[cfg(all(test, unix))]
            tree_hold: parking_lot::Mutex::new(None),
        }
    }
}

impl StopDeadline {
    /// Whether a signal has shortened this stop's graceful waits.
    pub(crate) fn is_hurried(&self) -> bool {
        self.hurried.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Shorten the stop while reserving a minimum SIGTERM phase when it fits.
    pub(crate) fn hurry(&self, now: Instant) -> Instant {
        self.hurried
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let target = now + KILL_RESERVE + HURRY_WINDOW;
        self.move_earlier(target);
        self.get().unwrap_or(target)
    }

    /// Ordinary stops keep their last third; a hurry keeps at least the
    /// minimum phase if it fits, without moving the kill later.
    pub(super) fn term_phase(&self, waits: Duration) -> Duration {
        if self.hurried.load(std::sync::atomic::Ordering::SeqCst) && waits >= MIN_PHASE {
            (waits / 3).max(MIN_PHASE)
        } else {
            waits / 3
        }
    }

    /// Set the deadline, or move it earlier; a later one changes nothing, so
    /// a second stop can shorten a first one's waits, never extend them.
    pub(crate) fn move_earlier(&self, deadline: Instant) {
        let nanos = deadline.saturating_duration_since(*STOP_EPOCH).as_nanos();
        let nanos = u64::try_from(nanos).unwrap_or(u64::MAX - 1);
        let mut cut = self.cut.lock();
        if nanos < cut.0 {
            let set = Instant::now()
                .saturating_duration_since(*STOP_EPOCH)
                .as_nanos();
            *cut = (nanos, u64::try_from(set).unwrap_or(u64::MAX - 1));
        }
    }

    /// Track a graceful handover, so [`Self::wait_handed`] covers it.
    pub(super) fn track(&self, handed: watch::Receiver<Reaped>) {
        let mut all = self.handed.lock();
        all.retain(|receiver| *receiver.borrow() == Reaped::Pending);
        all.push(handed);
    }

    /// Publish a handover's ending; `true` when the stop's return has begun.
    #[cfg(unix)]
    pub(super) fn publish(
        &self,
        pid: rustix::process::Pid,
    ) -> (
        std::sync::Arc<std::sync::Mutex<super::tree_end::TreeEnd>>,
        bool,
    ) {
        self.published.lock().publish(pid)
    }

    /// A published handover has run its first step.
    #[cfg(unix)]
    pub(super) fn landed(&self, end: &std::sync::Arc<std::sync::Mutex<super::tree_end::TreeEnd>>) {
        self.published.lock().landed(end);
    }

    /// When a stop under `deadline` begins its return: `FINAL_RESERVE` before
    /// it on Unix, kept for the kill at the return out of the stage's own
    /// budget; at the deadline elsewhere, where a tree's Job ends it.
    pub(crate) fn return_at(deadline: tokio::time::Instant) -> tokio::time::Instant {
        #[cfg(unix)]
        {
            deadline
                .checked_sub(super::tree_end::FINAL_RESERVE)
                .unwrap_or(deadline)
        }
        #[cfg(not(unix))]
        {
            deadline
        }
    }

    /// The kill at the stop's return, run from `deadline - FINAL_RESERVE`: see
    /// `tree_end::end_at_return`. Never waits past `deadline`.
    #[cfg(unix)]
    pub(crate) async fn end_at_return(&self, deadline: tokio::time::Instant) {
        let report = super::tree_end::end_at_return(&self.published, deadline).await;
        #[cfg(test)]
        {
            *self.last_report.lock() = Some(report);
        }
        #[cfg(not(test))]
        let _ = report;
    }

    /// Test-only: the report of the last return.
    #[cfg(all(test, unix))]
    pub(super) fn last_report(&self) -> Option<super::tree_end::Report> {
        self.last_report.lock().clone()
    }

    /// How many handovers are tracked, finished or not.
    #[cfg(all(test, unix))]
    pub(crate) fn handed_len(&self) -> usize {
        self.handed.lock().len()
    }

    /// Test-only: every tree spawned under this deadline from now on is never
    /// stepped while `hold` is set, the first step on the handing thread
    /// included (the tree's own `hold_for_test`).
    #[cfg(all(test, unix))]
    pub(crate) fn hold_trees_for_test(&self, hold: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        *self.tree_hold.lock() = Some(hold);
    }

    /// Whether every tracked handover's tree has been reaped with an exit
    /// status: after [`Self::wait_handed`] up to a deadline, the kill landed
    /// and the leader was collected before it. An unreaped give-up
    /// (`Done(None)`) does not count, and neither does an empty list: no
    /// handover is no evidence of a reap.
    #[cfg(all(test, unix))]
    pub(crate) fn handed_all_reaped(&self) -> bool {
        let handed = self.handed.lock();
        !handed.is_empty()
            && handed
                .iter()
                .all(|receiver| matches!(*receiver.borrow(), Reaped::Done(Some(_))))
    }

    /// Wait, up to `deadline`, for every tracked handover to be ended: a tree
    /// an earlier close handed over may still be in its waits, and its kill
    /// must land before the gateway returns.
    pub(crate) async fn wait_handed(&self, deadline: tokio::time::Instant) {
        let all = self.handed.lock().clone();
        wait_reaped(all, None, deadline).await;
    }

    /// The deadline, once set.
    pub(crate) fn get(&self) -> Option<Instant> {
        self.get_with_set_at().map(|(at, _)| at)
    }

    /// The deadline, once set, and when it was last moved earlier.
    pub(super) fn get_with_set_at(&self) -> Option<(Instant, Instant)> {
        match *self.cut.lock() {
            (u64::MAX, _) => None,
            (at, set) => Some((
                *STOP_EPOCH + Duration::from_nanos(at),
                *STOP_EPOCH + Duration::from_nanos(set),
            )),
        }
    }
}

/// What a backend does to a live stdio transport's tree without a runtime,
/// through a trait object so the backend's types stay shallow.
pub(crate) trait LiveTree: Send + Sync {
    /// End the tree at once (a dead backend, a revocation).
    fn kill_now(&self);
    /// Hand the tree to the reaper with the graceful order fitted to `budget`.
    fn hand_over_gracefully(&self, budget: Duration);
}

impl LiveTree for super::StdioTransport {
    fn kill_now(&self) {
        self.retire_tree_now();
    }

    fn hand_over_gracefully(&self, budget: Duration) {
        self.hand_over_gracefully_now(budget);
    }
}

/// The caller's stop deadline, when this runs inside [`within_stop_deadline`].
pub(crate) fn stop_deadline() -> Option<tokio::time::Instant> {
    STOP_DEADLINE.try_with(|deadline| *deadline).ok()
}

/// How often the reaper steps the trees it holds.
const TICK: Duration = Duration::from_millis(10);

/// A handed-over tree's progress, as its waiters see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reaped {
    Pending,
    Done(Option<ExitStatus>),
}

struct Job {
    tree: ChildTree,
    done: watch::Sender<Reaped>,
}

static REAPER: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
static START: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Start the reaper thread if it is not running yet. Called by every stdio
/// start before it spawns a child, so no child exists that the reaper could
/// not take.
///
/// # Errors
///
/// The OS refused the thread; the start must spawn nothing.
pub(super) fn ensure_started() -> std::io::Result<()> {
    start_once(&REAPER, |receiver| {
        std::thread::Builder::new()
            .name("stdio reaper".to_string())
            .spawn(move || run(&receiver))
            .map(drop)
    })
}

/// Fill `cell` once, with a sender whose receiver `spawn` hands to a new
/// thread. A failed spawn leaves `cell` empty, so a later start tries again.
fn start_once(
    cell: &OnceLock<mpsc::Sender<Job>>,
    spawn: impl FnOnce(mpsc::Receiver<Job>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if cell.get().is_some() {
        return Ok(());
    }
    let _starting = START.lock();
    if cell.get().is_some() {
        return Ok(());
    }
    let (sender, receiver) = mpsc::channel();
    spawn(receiver)?;
    let _ = cell.set(sender);
    Ok(())
}

/// Hand `tree` to the reaper; the receiver turns `Done` once it is ended.
/// Needs no runtime and never blocks.
pub(super) fn hand_over(tree: ChildTree) -> watch::Receiver<Reaped> {
    let (done, receiver) = watch::channel(Reaped::Pending);
    // A graceful handover joins its gateway stop deadline before its first
    // step, so no stop's snapshot can miss a tree already in its waits.
    if let Some(deadline) = tree.graceful_deadline() {
        deadline.track(receiver.clone());
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut tree = tree;
    // A handover that did not publish its ending before its snapshot (a
    // close, a refused start) does it now, before its first step.
    #[cfg(unix)]
    tree.publish_under_own_deadline();
    let mut job = Job { tree, done };
    // The first step runs here, on the caller's thread, not on the reaper's:
    // for an `Ending::Now` tree it sends the ownership-checked group signal
    // now, so a gateway that exits right after dropping a transport has
    // already signalled the backend's group. A graceful ending only starts
    // its waits here; its caller waits for the reap. The reaper takes the
    // rest of the order.
    let more = step(&mut job);
    #[cfg(unix)]
    job.tree.first_step_ran();
    if !more {
        return receiver;
    }
    let refused = match REAPER.get() {
        Some(sender) => sender.send(job).err().map(|mpsc::SendError(job)| job),
        None => Some(job),
    };
    if let Some(job) = refused {
        // A bug, not a runtime condition: `ensure_started` ran before the
        // spawn and the thread never exits. Drop the tree (its Drop sends the
        // gated group signal) and say so.
        error!("stdio reaper unavailable; a child tree was dropped unreaped");
        let _ = job.done.send(Reaped::Done(None));
        drop(job.tree);
    }
    receiver
}

fn run(receiver: &mpsc::Receiver<Job>) {
    let mut jobs: Vec<Job> = Vec::new();
    loop {
        if jobs.is_empty() {
            match receiver.recv() {
                Ok(job) => jobs.push(job),
                Err(mpsc::RecvError) => return,
            }
        }
        match receiver.recv_timeout(TICK) {
            Ok(job) => jobs.push(job),
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {}
        }
        jobs.extend(receiver.try_iter());
        pass(&mut jobs);
    }
}

/// One pass over every job. Each step reads its own clock, never one reading
/// for the pass: a tree stepped late in a long pass is judged at its own
/// instant, so its SIGTERM keeps the minimum phase before its kill.
fn pass(jobs: &mut Vec<Job>) {
    jobs.retain_mut(step);
}

/// One step of one job; `false` once it is done (the tree is then dropped).
fn step(job: &mut Job) -> bool {
    let stepped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        job.tree.reap_step_clocked(&Instant::now)
    }));
    match stepped {
        Ok(Reap::Pending) => true,
        Ok(Reap::Done(status)) => {
            #[cfg(all(test, unix))]
            FINISHED.lock().push(job.tree.counts(status));
            let _ = job.done.send(Reaped::Done(status));
            false
        }
        Err(_) => {
            error!("stdio reaper step panicked; the tree is dropped");
            let _ = job.done.send(Reaped::Done(None));
            false
        }
    }
}

/// Test record of every tree the reaper finished: its signal counts and
/// status by leader pid, since the tree itself is dropped once done.
#[cfg(all(test, unix))]
pub(super) static FINISHED: parking_lot::Mutex<Vec<super::child_tree::Counts>> =
    parking_lot::Mutex::new(Vec::new());

/// A transport's child tree and the reaps it started (MIK-7923, design P2).
/// Every hold of its lock is sync and spans no await. The tree leaves the slot
/// only for the reaper, so a retire can always reach a live tree: it is either
/// here or already being ended.
#[derive(Default)]
pub(super) struct ChildSlot {
    pub(super) tree: Option<ChildTree>,
    /// Set by a retire: a start that finishes later must not install its tree.
    pub(super) retired: bool,
    /// Every handover's receiver, pruned once finished. A later handover
    /// never replaces an earlier one, so a close waits for all of them.
    reaping: Vec<watch::Receiver<Reaped>>,
    /// The status the last finished reap recorded, for callers that read it
    /// after another path already ended the tree.
    last_status: Option<ExitStatus>,
}

impl ChildSlot {
    /// Take the tree, if any, and hand it to the reaper. Returns its receiver,
    /// which also joins `reaping`.
    pub(super) fn take_for_reaper(&mut self) -> Option<watch::Receiver<Reaped>> {
        let tree = self.tree.take()?;
        Some(self.track(tree))
    }

    /// Hand over a tree that never entered the slot (a refused start).
    pub(super) fn track(&mut self, tree: ChildTree) -> watch::Receiver<Reaped> {
        let receiver = hand_over(tree);
        self.reaping.push(receiver.clone());
        receiver
    }

    /// Clones of every reap still running, pruning finished ones and keeping
    /// the newest finished status.
    pub(super) fn outstanding(&mut self) -> Vec<watch::Receiver<Reaped>> {
        let mut last = self.last_status;
        self.reaping.retain(|receiver| match *receiver.borrow() {
            Reaped::Pending => true,
            Reaped::Done(status) => {
                last = status.or(last);
                false
            }
        });
        self.last_status = last;
        self.reaping.clone()
    }

    pub(super) fn last_status(&self) -> Option<ExitStatus> {
        self.last_status
    }
}

/// Wait, up to `deadline`, for every receiver to finish. Returns `mine`'s
/// status when it finished in time.
pub(super) async fn wait_reaped(
    all: Vec<watch::Receiver<Reaped>>,
    mine: Option<watch::Receiver<Reaped>>,
    deadline: tokio::time::Instant,
) -> Option<ExitStatus> {
    for mut receiver in all {
        let _ = tokio::time::timeout_at(
            deadline,
            receiver.wait_for(|state| matches!(state, Reaped::Done(_))),
        )
        .await;
    }
    mine.and_then(|receiver| match *receiver.borrow() {
        Reaped::Done(status) => status,
        Reaped::Pending => None,
    })
}

impl super::StdioTransport {
    /// Record the tree's descendants before the first signal of a stop, which
    /// is the stdin close: a backend that exits on EOF would otherwise
    /// reparent its descendants before anything recorded them. A snapshot
    /// spends at most `limit`, the time the stop has left.
    fn snapshot_descendants(&self, limit: Duration) {
        if let Some(tree) = self.child.lock().tree.as_mut() {
            tree.sweep_snapshot(limit);
        }
    }

    /// Close the child's stdin now, unless a write holds it: one stuck on a
    /// peer that stopped reading. SIGTERM or the kill ends that one, and the
    /// child never sees EOF. `true` when stdin was closed.
    fn close_stdin_now(&self) -> bool {
        match self.writer.try_lock() {
            Ok(mut writer) => {
                *writer = None;
                true
            }
            Err(_) => false,
        }
    }

    /// The handover of a graceful stop, synchronous and without a runtime:
    /// retire the slot (a start finishing later installs nothing), close
    /// stdin, and hand the tree to the reaper with the MCP stdio order
    /// planned to fit `budget`. A later `close` waits for that reap.
    fn hand_over_gracefully_now(&self, budget: Duration) {
        // First, before the snapshot: the tree's ending is published, so the
        // stop's return either finds it or this handover kills it at once.
        #[cfg(unix)]
        self.publish_tree();
        self.connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // `budget` was fixed before the snapshot: plan only what it leaves.
        let ending = ending_around_snapshot(
            budget,
            |limit| self.snapshot_descendants(limit),
            || self.close_stdin_now(),
            self.stop_deadline.get().map(AsRef::as_ref),
        );
        {
            let mut slot = self.child.lock();
            slot.retired = true;
            self.start.trip_eof();
            if let Some(tree) = slot.tree.as_mut() {
                tree.set_ending(ending, self.stop_deadline.get().cloned());
            }
            let _ = slot.take_for_reaper();
        }
        self.shutdown.lock().cancel();
        self.pending.clear();
    }

    /// Join the gateway stop deadline of the backend that owns this
    /// transport; set once, before its first start.
    pub(crate) fn attach_stop_deadline(&self, deadline: std::sync::Arc<StopDeadline>) {
        let _ = self.stop_deadline.set(deadline);
    }

    /// Publish the live tree's ending under this transport's stop deadline: a
    /// handover's first action. A tree with no deadline (no gateway stop owns
    /// it) has nothing to publish to.
    #[cfg(unix)]
    fn publish_tree(&self) {
        if let Some(deadline) = self.stop_deadline.get()
            && let Some(tree) = self.child.lock().tree.as_mut()
        {
            tree.publish_to(deadline);
        }
    }

    /// The tree for a freshly spawned `child`, carrying this transport's
    /// test-only reap deadline (MIK-8360).
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    pub(super) fn new_tree(&self, child: Box<dyn process_wrap::tokio::ChildWrapper>) -> ChildTree {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut tree = ChildTree::new(child);
        #[cfg(test)]
        {
            tree.reap_deadline_for_test = *self.slow_host_bound.lock();
        }
        #[cfg(all(test, unix))]
        {
            tree.hold_for_test = self
                .stop_deadline
                .get()
                .and_then(|deadline| deadline.tree_hold.lock().clone());
        }
        tree
    }

    /// How long a handed-over tree may take: [`REAP_DEADLINE`], or the
    /// test-only slow-host bound (MIK-8360), the value each tree this
    /// transport spawned also carries.
    ///
    /// [`REAP_DEADLINE`]: super::child_tree::REAP_DEADLINE
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    fn reap_deadline(&self) -> Duration {
        #[cfg(test)]
        if let Some(bound) = *self.slow_host_bound.lock() {
            return bound;
        }
        super::child_tree::REAP_DEADLINE
    }

    /// Hand the tree over, if any, and wait (bounded, needing no particular
    /// runtime for the work itself) for every reap this slot started. Returns
    /// the handed tree's status, else the newest one an earlier reap recorded.
    pub(super) async fn end_tree(&self) -> Option<ExitStatus> {
        self.end_tree_with(Ending::Now).await
    }

    /// [`Self::end_tree`], ending the handed tree as `ending` says; the wait
    /// covers its waits as well as the reap.
    async fn end_tree_with(&self, ending: Ending) -> Option<ExitStatus> {
        let (mine, all) = {
            let mut slot = self.child.lock();
            if let Some(tree) = slot.tree.as_mut() {
                tree.set_ending(ending, self.stop_deadline.get().cloned());
            }
            let mine = slot.take_for_reaper();
            (mine, slot.outstanding())
        };
        let deadline = tokio::time::Instant::now()
            + ending.waits()
            + self.reap_deadline()
            + Duration::from_secs(1);
        let status = wait_reaped(all, mine, deadline).await;
        let mut slot = self.child.lock();
        let _ = slot.outstanding();
        status.or_else(|| slot.last_status())
    }

    /// Install a freshly spawned tree, unless a retire landed while the start
    /// ran: then the tree is ended, never installed (MIK-7923, design P5).
    ///
    /// # Errors
    ///
    /// `BackendNotFound` (pre-dispatch) when the transport was retired.
    pub(super) fn install_tree(&self, tree: ChildTree) -> crate::Result<()> {
        let mut slot = self.child.lock();
        if slot.retired {
            slot.track(tree);
            return Err(crate::Error::BackendNotFound(
                "stdio backend retired while it started".to_string(),
            ));
        }
        // A tree still in the slot goes to the reaper, never to its Drop.
        if let Some(old) = slot.tree.replace(tree) {
            slot.track(old);
        }
        Ok(())
    }

    /// Wait up to `limit` for the leader to exit, without reaping and without
    /// holding the slot across an await. An empty slot counts as exited.
    pub(super) async fn wait_exited_in_slot(&self, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            {
                let mut slot = self.child.lock();
                if slot.tree.as_mut().is_none_or(ChildTree::exited) {
                    return true;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// What `close` does, which cannot fail: the failed-start path calls it
    /// directly instead of handling an error `close` never returns.
    pub(super) async fn shut(&self, kind: StopKind) {
        self.connected
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let snapshot = |limit| self.snapshot_descendants(limit);
        let close_stdin = || self.close_stdin_now();
        let ending = match kind {
            StopKind::Graceful => ending_around_snapshot(
                stop_budget(),
                snapshot,
                close_stdin,
                self.stop_deadline.get().map(AsRef::as_ref),
            ),
            StopKind::Dead => {
                snapshot(stop_budget());
                close_stdin();
                Ending::Now
            }
        };
        // The per-start stdin token first, then the tree to the reaper,
        // waited for (bounded) with any reap a retire started earlier. No
        // await comes before the handover, so a cancelled close cannot leave
        // the tree unended.
        self.shutdown.lock().cancel();
        self.end_tree_with(ending).await;
        super::tree::clear_writer(&self.writer).await;
    }

    /// Test seam: a retire or a graceful
    /// handover that lands in `start` between the spawn and the install, as
    /// one from another thread can. Fires only for the transport armed by
    /// [`Self::retire_after_spawn_for_test`] or
    /// [`Self::hand_over_after_spawn_for_test`].
    #[cfg(all(test, unix))]
    pub(super) fn after_spawn_for_test(&self) {
        let mut armed = AFTER_SPAWN.lock();
        let Some(at) = armed
            .iter()
            .position(|(it, _)| std::ptr::eq(it.as_ptr(), self))
        else {
            return;
        };
        let (_, action) = armed.swap_remove(at);
        drop(armed);
        match action {
            AfterSpawn::Retire => self.retire_tree_now(),
            AfterSpawn::HandOver(budget) => self.hand_over_gracefully_now(budget),
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn retire_after_spawn_for_test(self: &std::sync::Arc<Self>) {
        arm_after_spawn(self, AfterSpawn::Retire);
    }

    #[cfg(all(test, unix))]
    pub(super) fn hand_over_after_spawn_for_test(self: &std::sync::Arc<Self>, budget: Duration) {
        arm_after_spawn(self, AfterSpawn::HandOver(budget));
    }

    /// End this transport's tree now, synchronously and without a runtime
    /// (MIK-7923, design P5). Under one slot hold: mark it retired (a start
    /// finishing later installs nothing), mark it disconnected, trip the
    /// stdout-closed latch so waiting requests fail at once, and hand the tree
    /// to the reaper. Then cancel the per-start stdin-write token, so a write
    /// stuck on a reader outside the group ends, and drop pending requests.
    /// Nobody waits here; `close` waits for the reap.
    pub(super) fn retire_tree_now(&self) {
        #[cfg(unix)]
        self.publish_tree();
        {
            let mut slot = self.child.lock();
            slot.retired = true;
            self.connected
                .store(false, std::sync::atomic::Ordering::SeqCst);
            self.start.trip_eof();
            slot.take_for_reaper();
        }
        self.shutdown.lock().cancel();
        self.pending.clear();
    }
}

/// What the after-spawn seam does to the transport it is armed for.
#[cfg(all(test, unix))]
#[derive(Clone, Copy)]
enum AfterSpawn {
    /// Retire its tree at once.
    Retire,
    /// Hand its tree over gracefully, the plan fitted to the budget.
    HandOver(Duration),
}

#[cfg(all(test, unix))]
/// Every transport the after-spawn seam is armed for, one entry each, so seam
/// rows running at the same time never overwrite each other's arming.
static AFTER_SPAWN: parking_lot::Mutex<Vec<(std::sync::Weak<super::StdioTransport>, AfterSpawn)>> =
    parking_lot::Mutex::new(Vec::new());

/// Arm the after-spawn seam for `transport`, replacing its own earlier arming
/// and dropping entries whose transport is gone.
#[cfg(all(test, unix))]
fn arm_after_spawn(transport: &std::sync::Arc<super::StdioTransport>, action: AfterSpawn) {
    let mut armed = AFTER_SPAWN.lock();
    armed.retain(|(it, _)| {
        it.strong_count() > 0 && !std::ptr::eq(it.as_ptr(), std::sync::Arc::as_ptr(transport))
    });
    armed.push((std::sync::Arc::downgrade(transport), action));
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_reaper_start_tests.rs"]
mod start_tests;

/// The test-only reap check the nested handover row reads for "reaped
/// before Db". That row always has one handover, so it cannot see the empty
/// case or an any-for-all slip; this row pins no handover, an unreaped
/// give-up, a reap with an exit status, and every handover rather than any.
#[cfg(tp5)]
#[cfg(all(test, unix))]
#[path = "stdio_reaper_handed_reap_tests.rs"]
mod handed_reap_tests;

/// Every caller's stop budget yields a plan that fits it, by construction.
#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_reaper_plan_tests.rs"]
mod plan_tests;

/// One pass reads the clock per step: a tree stepped late in a slow pass still
/// plans its kill a minimum phase after its own SIGTERM.
#[cfg(tp5)]
#[cfg(all(test, unix))]
#[path = "stdio_reaper_step_clock_tests.rs"]
mod step_clock_tests;
