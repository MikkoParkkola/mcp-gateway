// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The stop's return racing the reaper and late handovers, each window opened by
//! parking a thread at a named seam, never by timing: the return never blocks
//! on a held lock, never sends a second first kill, and leaves no handover
//! unsignalled. Each row reads which pass sent a kill from the signal log's
//! sender record and the return's per-pass report.
use super::super::super::reaper::StopDeadline;
use super::super::super::tree_end::seam::{self, At};
use super::*;
use crate::transport::signal_log;

/// A leader that keeps running until its stdin closes.
const STAYS: &str = "while IFS= read -r l; do :; done";

/// A fresh stop deadline the transport's handovers publish under.
fn joined(t: &StdioTransport) -> Arc<StopDeadline> {
    let deadline = Arc::new(StopDeadline::default());
    t.attach_stop_deadline(Arc::clone(&deadline));
    deadline
}

/// The raw pids `list` names in `pass` (0: the kill at the return, 1: the final pass, 2: R as settled) of the last
/// return.
fn listed(deadline: &StopDeadline, pass: usize, list: &str) -> Vec<i32> {
    let passes = deadline
        .last_return_for_test()
        .expect("the return made its report");
    passes[pass]
        .iter()
        .find(|(name, _)| *name == list)
        .map(|(_, pids)| pids.clone())
        .unwrap_or_default()
}

/// Steps `tree` on a thread, as the reaper would, until it is done.
fn stepping(mut tree: ChildTree) -> std::thread::JoinHandle<Option<std::process::ExitStatus>> {
    std::thread::spawn(move || {
        loop {
            match tree.reap_step_clocked(&std::time::Instant::now) {
                Reap::Done(status) => break status,
                Reap::Pending => {
                    // limit-under-test (fires-only): the reaper's own tick between steps; nothing waits on it
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    })
}

/// R-lock-first-step: an exited leader's tree is stepped while the step that
/// reaps it is parked holding the ending's lock. The return never blocks on it:
/// K names the tree busy, the final pass busy (or unvisited past its deadline),
/// and neither sends it anything. Released, the
/// tree is reaped. Sabotage: the reap outside the lock -> the return takes the
/// lock and the tree is not busy -> red.
#[tokio::test]
async fn r_lock_first_step_the_return_counts_a_tree_being_reaped_busy_and_sends_it_nothing() {
    let (_w, t) = started("exit 0", None).await;
    let deadline = joined(&t);
    let pid = leader_exited(&t).await;
    signal_log::arm(pid);
    let park = seam::arm(At::BeforeReap, pid);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.reap_deadline_for_test = Some(HANG_BOUND);
    tree.publish_to(&deadline);
    let reaper = stepping(tree);
    assert!(
        park.wait_reached(),
        "premise: the reap parked holding the ending's lock"
    );
    let stop = tokio::time::Instant::now() + Duration::from_secs(1);
    // The return on its own thread, watched by a bounded receive: a lock wait
    // inside it, which no async timeout can interrupt, still fails by name.
    let (done, ended) = std::sync::mpsc::channel();
    let returning = {
        let deadline = Arc::clone(&deadline);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(deadline.end_at_return(stop));
            let _ = done.send(());
        })
    };
    let finished = ended.recv_timeout(HANG_BOUND);
    // Released before any join, so a failed row never leaves the reaper parked.
    park.release();
    finished.expect("the return ends by its deadline");
    returning.join().expect("the return thread");
    let raw = pid.as_raw_nonzero().get();
    assert_eq!(listed(&deadline, 0, "busy"), [raw], "K names the tree busy");
    // The final pass owns one minimum phase before the deadline: a host stall
    // past it files an entry the pass never reached `unvisited`, which is
    // right too. Either way it is unconfirmed, and nothing is sent to it.
    let passes = deadline
        .last_return_for_test()
        .expect("the return made its report");
    let last = &passes[1];
    let named = |list: &str| listed(&deadline, 1, list).contains(&raw);
    assert!(
        named("busy") || named("unvisited"),
        "the final pass names it busy or unvisited: {last:?}"
    );
    assert!(
        !named("signalled") && !named("failed"),
        "the final pass sent the tree something: {last:?}"
    );
    assert!(
        !signal_log::killed_by_return(pid),
        "the return sent a kill to a tree being reaped"
    );
    park.release();
    let status = reaper.join().expect("the stepping thread");
    assert!(status.is_some(), "the released step reaps the leader");
}

/// R-no-double-kill: the first kill is parked after its check and before its
/// send, holding the ending's lock. The return sends nothing (the tree is busy
/// in both passes); released, the first kill goes out, from the reaper, so the
/// group gets one first-escalation kill, never one from each side. Settle
/// repeats are outside this rule. Sabotage: the check outside the lock -> the
/// return sends too -> red.
#[tokio::test]
async fn r_no_double_kill_the_return_sends_nothing_while_the_first_kill_is_under_way() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let park = seam::arm(At::StartKillBeforeSend, pid);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.reap_deadline_for_test = Some(HANG_BOUND);
    tree.publish_to(&deadline);
    let reaper = stepping(tree);
    assert!(
        park.wait_reached(),
        "premise: the first kill parked after its check, holding the ending's lock"
    );
    let stop = tokio::time::Instant::now() + Duration::from_secs(1);
    deadline.end_at_return(stop).await;
    let raw = pid.as_raw_nonzero().get();
    assert_eq!(listed(&deadline, 0, "busy"), [raw], "K names the tree busy");
    assert!(
        listed(&deadline, 0, "signalled").is_empty()
            && listed(&deadline, 1, "signalled").is_empty(),
        "the return counted a tree it did not signal"
    );
    assert!(
        !signal_log::killed_by_return(pid),
        "the return sent a second first kill"
    );
    park.release();
    let status = reaper.join().expect("the stepping thread");
    let sent = signal_log::take(pid);
    assert!(
        sent.iter()
            .any(|s| matches!(s, signal_log::Sent::Kill | signal_log::Sent::KillGone)),
        "the released first kill went out: {sent:?}"
    );
    assert!(status.is_some(), "the tree is reaped");
}

/// A retire on its own thread, parked after its first step and before it
/// stops counting as in flight; the parked thread holds the transport's slot.
fn parked_in_flight(
    t: &Arc<StdioTransport>,
    pid: rustix::process::Pid,
) -> (seam::Armed, std::thread::JoinHandle<()>) {
    let park = seam::arm(At::BeforeInflightDrop, pid);
    let handing = Arc::clone(t);
    let thread = std::thread::spawn(move || handing.retire_tree_now());
    assert!(
        park.wait_reached(),
        "premise: the handover parked before its in-flight count dropped"
    );
    (park, thread)
}

/// R-inflight, released side: a handover still in flight holds the return's
/// wait until it lands; released once the return's kill has read the list, the
/// return comes after the release. Its tree cannot be reaped before it lands, so
/// the wait for the reaps holds the return here too: this side pins the order,
/// and its mutant is a return that waits for nothing. Sabotage: no wait -> red.
#[tokio::test]
async fn r_inflight_the_return_waits_for_a_handover_in_flight() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    let (park, handing) = parked_in_flight(&t, pid);
    let stop = tokio::time::Instant::now() + Duration::from_secs(3);
    let released_at = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (returned_at, ()) = tokio::join!(
        async {
            deadline.end_at_return(stop).await;
            std::time::Instant::now()
        },
        async {
            kill_has_read(&deadline).await;
            *released_at.lock().expect("lock") = Some(std::time::Instant::now());
            park.release();
        }
    );
    handing.join().expect("the handing thread");
    let released_at = released_at
        .lock()
        .expect("lock")
        .expect("premise: the handover was released");
    assert!(
        returned_at >= released_at,
        "the return came before the handover in flight landed"
    );
}

/// R-inflight, held side: a handover never released before the deadline does
/// not hold the return past it (bounded, so a hang fails as this assertion),
/// and R names its pid in `in_flight`, in the pass and in the warn line the
/// return logs. Sabotage: the wait without its cap, or the line built without
/// the final pass's `in_flight` -> red.
#[tokio::test]
async fn r_inflight_a_handover_parked_past_the_deadline_is_named_and_does_not_hold_the_return() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    let (park, handing) = parked_in_flight(&t, pid);
    let named: &'static str =
        Box::leak(format!("in_flight=[{}]", pid.as_raw_nonzero().get()).into_boxed_str());
    let (capture, seen) = crate::test_log_capture::live_count(named);
    let stop = tokio::time::Instant::now() + Duration::from_secs(1);
    let returned =
        tokio::time::timeout(Duration::from_secs(30), deadline.end_at_return(stop)).await;
    drop(capture);
    assert!(
        returned.is_ok(),
        "the return waited past its deadline for a parked handover"
    );
    assert_eq!(
        listed(&deadline, 1, "in_flight"),
        [pid.as_raw_nonzero().get()],
        "R names the handover still in flight"
    );
    assert_eq!(
        *seen.borrow(),
        1,
        "the return's warn line names the handover still in flight"
    );
    park.release();
    handing.join().expect("the handing thread");
}

/// A graceful handover on its own thread, with a long budget.
fn handing_over(t: &Arc<StdioTransport>) -> std::thread::JoinHandle<()> {
    let handing = Arc::clone(t);
    std::thread::spawn(move || {
        crate::transport::LiveTree::hand_over_gracefully(&*handing, Duration::from_secs(60));
    })
}

/// Waits (hang bound) until the return's kill has read the published list.
async fn kill_has_read(deadline: &StopDeadline) {
    poll_until("the return's kill reads the list", || {
        deadline.returning_for_test()
    })
    .await;
}

/// R-scan-race, and R-handover-race (a): a handover parked inside its snapshot
/// has already published its ending, so the kill at the return finds it and
/// kills it (sender: the return, K's pass), and R names its pid; never "nothing
/// on record". Sabotage: publication after the snapshot -> red.
#[tokio::test]
async fn r_scan_race_a_handover_parked_in_its_snapshot_is_killed_by_the_return() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let park = seam::arm(At::InSnapshot, pid);
    let handing = handing_over(&t);
    assert!(
        park.wait_reached(),
        "premise: the handover parked in its snapshot"
    );
    let stop = tokio::time::Instant::now() + Duration::from_secs(1);
    deadline.end_at_return(stop).await;
    assert!(
        signal_log::killed_by_return(pid),
        "the return left a published handover unsignalled"
    );
    assert_eq!(
        listed(&deadline, 0, "signalled"),
        [pid.as_raw_nonzero().get()],
        "K's pass names it signalled"
    );
    park.release();
    handing.join().expect("the handing thread");
}

/// R-handover-race (b): a handover that publishes after the return's kill read
/// the list, and is then let go, is killed by its own first step, before its
/// sweep: the record has the kill before the sweep's kill of the root, and the
/// return sent nothing. Sabotage: publication ignores the return -> red.
#[tokio::test]
async fn r_handover_race_published_after_the_read_its_own_first_step_kills_it_first() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let park = seam::arm(At::BeforePublish, pid);
    let handing = handing_over(&t);
    assert!(
        park.wait_reached(),
        "premise: the handover parked before it published"
    );
    let stop = tokio::time::Instant::now() + Duration::from_secs(2);
    let ((), ()) = tokio::join!(deadline.end_at_return(stop), async {
        kill_has_read(&deadline).await;
        park.release();
    });
    handing.join().expect("the handing thread");
    let sent = signal_log::take(pid);
    let kill = sent
        .iter()
        .position(|s| matches!(s, signal_log::Sent::Kill | signal_log::Sent::KillGone));
    let sweep = sent.iter().position(|s| *s == signal_log::Sent::SweepKill);
    assert!(
        kill.is_some() && sweep.is_none_or(|sweep| kill < Some(sweep)),
        "the first step's kill comes before its sweep: {sent:?}"
    );
    assert!(
        !signal_log::killed_by_return(pid),
        "the return, not the first step, sent the kill"
    );
}

/// R-handover-race (c): a handover that publishes after the return's kill read
/// the list and then never gets further (parked in its snapshot) is killed by
/// the final pass: the return sent the kill, in its second pass. Sabotage: no
/// final pass -> red.
#[tokio::test]
async fn r_handover_race_published_after_the_read_and_parked_the_final_pass_kills_it() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let before = seam::arm(At::BeforePublish, pid);
    let inside = seam::arm(At::InSnapshot, pid);
    let final_copy = seam::arm_keyed(At::BeforeFinalCopy, deadline.seam_key_for_test());
    let handing = handing_over(&t);
    assert!(
        before.wait_reached(),
        "premise: the handover parked before it published"
    );
    let stop = tokio::time::Instant::now() + Duration::from_secs(2);
    // The return parks on a blocking wait, so it runs on its own thread.
    let returning = Arc::clone(&deadline);
    let stopping = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(returning.end_at_return(stop));
    });
    kill_has_read(&deadline).await;
    before.release();
    assert!(
        inside.wait_reached(),
        "premise: it published, then parked in its snapshot"
    );
    assert!(
        final_copy.wait_reached(),
        "premise: the return reached its final copy"
    );
    final_copy.release();
    stopping.join().expect("the stopping thread");
    let raw = pid.as_raw_nonzero().get();
    assert!(
        listed(&deadline, 0, "signalled").is_empty(),
        "K could not have seen it"
    );
    assert_eq!(
        listed(&deadline, 1, "signalled"),
        [raw],
        "the final pass killed the late handover"
    );
    assert!(
        signal_log::killed_by_return(pid),
        "the return sent the kill"
    );
    inside.release();
    handing.join().expect("the handing thread");
}

/// D2''''.1, admission closes with the final copy: once the return has taken
/// it, nothing looks at the list again, so a handover published after it kills
/// at once, on the handing thread, before any other work. Parked in its
/// snapshot (its next work), it already has the kill on record, sent by the
/// handover, not the return. Sabotage: a closed list treated like one the
/// return only read (kill on the first step) -> no kill while parked -> red.
#[tokio::test]
async fn r_admission_closed_a_handover_after_the_final_copy_kills_before_its_snapshot() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    signal_log::arm(pid);
    // Nothing published: the return reads, copies and closes at once.
    deadline
        .end_at_return(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    let inside = seam::arm(At::InSnapshot, pid);
    let handing = handing_over(&t);
    assert!(
        inside.wait_reached(),
        "premise: the handover published, then parked in its snapshot"
    );
    let sent = signal_log::take(pid);
    let killed = sent
        .iter()
        .any(|s| matches!(s, signal_log::Sent::Kill | signal_log::Sent::KillGone));
    inside.release();
    handing.join().expect("the handing thread");
    assert!(
        killed,
        "a handover published after the final copy was not killed before its snapshot: {sent:?}"
    );
    assert!(
        !signal_log::killed_by_return(pid),
        "the return sent the kill, not the handover"
    );
}

/// R-K-hurried, the real half: a tree that ignores SIGTERM has its SIGTERM on
/// record at an instant the step's fixed clock gives; the return's kill reads
/// the live clock. A SIGTERM recorded ahead of now is always under a minimum
/// phase before the kill, so the tree is hurried in R; one 150 ms before now is
/// never, however the host stalls (both sides, neither a race against the
/// clock). Sabotage: the return ignores the SIGTERM time -> red.
#[tokio::test]
async fn r_k_hurried_the_return_marks_a_tree_it_kills_too_soon_after_its_sigterm() {
    // limit-under-test (injected-clock): staged SIGTERM instants, ahead and behind, no wait
    for (ahead, hurried) in [(true, true), (false, false)] {
        let (_w, t) = started(&format!("trap '' TERM\n{STAYS}"), None).await;
        let deadline = joined(&t);
        let pid = leader(&t).await;
        let mut tree = t.child.lock().tree.take().expect("a started tree");
        tree.reap_deadline_for_test = Some(HANG_BOUND);
        tree.publish_to(&deadline);
        tree.set_ending(
            Ending::Graceful {
                eof: Duration::ZERO,
                term: Duration::from_secs(60),
            },
            None,
        );
        let now = std::time::Instant::now();
        let sent_at = if ahead {
            now + Duration::from_secs(30)
        } else {
            // limit-under-test (injected-clock): a staged instant handed to the step, never waited on
            now.checked_sub(Duration::from_millis(150))
                .expect("the clock is past the gap")
        };
        assert!(
            matches!(tree.reap_step(sent_at), Reap::Pending),
            "premise: SIGTERM went out and the tree waits"
        );
        assert_eq!(tree.term_signals_sent, 1, "premise: SIGTERM was sent");
        let stop = tokio::time::Instant::now() + Duration::from_secs(1);
        deadline.end_at_return(stop).await;
        let raw = pid.as_raw_nonzero().get();
        assert_eq!(
            listed(&deadline, 0, "signalled"),
            [raw],
            "premise: the return killed it"
        );
        let named: &[i32] = if hurried { &[raw] } else { &[] };
        assert_eq!(
            listed(&deadline, 0, "hurried"),
            named,
            "a kill is hurried only under the minimum phase after its SIGTERM (ahead: {ahead})"
        );
        drop(tree);
    }
}

/// R-late-closed: a handover published once admission has closed (after the final pass's copy) is killed on the
/// handing thread and is in neither pass, yet R, assembled after it, names its never-recorded leader `unvisited`.
/// The return is parked right before it assembles R, on its own thread. Sabotage: R settles over the final pass's
/// copy only -> red.
#[tokio::test]
async fn r_late_closed_r_names_a_handover_published_after_the_final_copy() {
    let (_wa, a) = started(STAYS, None).await;
    let deadline = joined(&a);
    let _ = leader(&a).await;
    let mut kept = a.child.lock().tree.take().expect("a started tree");
    kept.publish_to(&deadline);
    let (_wb, b) = started(STAYS, None).await;
    let late = leader(&b).await;
    let mut tree = b.child.lock().tree.take().expect("a started tree");
    let parked = seam::arm_keyed(At::BeforeReport, deadline.seam_key_for_test());
    let (done, ended) = std::sync::mpsc::channel();
    let returning = {
        let deadline = Arc::clone(&deadline);
        let stop = tokio::time::Instant::now() + Duration::from_secs(1);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(deadline.end_at_return(stop));
            let _ = done.send(());
        })
    };
    assert!(parked.wait_reached(), "premise: the return reached R");
    tree.publish_to(&deadline);
    parked.release();
    // Bounded, as the lock row's return: a hang fails by name, never by the harness.
    ended
        .recv_timeout(HANG_BOUND)
        .expect("the return ends by its deadline");
    returning.join().expect("the return thread");
    let raw = late.as_raw_nonzero().get();
    let r = listed(&deadline, 2, "unvisited");
    assert!(r.contains(&raw), "R missed the late handover: {r:?}");
    drop((kept, tree));
}

/// R-after-report: a handover published once the return has assembled R is killed at once and names itself in its
/// own warn line (R's prefix, `unvisited`), since no report will read it. "After R" is certain here: the return
/// has ended. Sabotage: no self-warn in the Closed arm -> red.
#[tokio::test]
async fn r_after_report_a_late_handover_names_itself() {
    let (_w, t) = started(STAYS, None).await;
    let deadline = joined(&t);
    let pid = leader(&t).await;
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    let stop = tokio::time::Instant::now() + Duration::from_secs(1);
    tokio::time::timeout(HANG_BOUND, deadline.end_at_return(stop))
        .await
        .expect("an empty return ends at once");
    let raw = pid.as_raw_nonzero().get();
    let named: &'static str = Box::leak(format!("unvisited=[{raw}]").into_boxed_str());
    let (capture, seen) = crate::test_log_capture::live_count(named);
    tree.publish_to(&deadline);
    let count = *seen.borrow();
    drop(capture);
    assert_eq!(count, 1, "a handover published after R did not name itself");
}
