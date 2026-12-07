// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Stranger safety in the sweep, on the in-memory table of the parent module:
//! whatever a stray SIGSTOP touched is resumed, and a zombie never receives a
//! Kill sent by bare pid.

use super::*;

/// Builds the in-memory table for `tree` with no pidfds (every signal goes by
/// pid), lets `stage` arrange the case, then sweeps from pid 10.
fn swept_by_pid(tree: &[(u32, u32)], stage: impl FnOnce(&mut Fake)) -> (Fake, SweepReport) {
    let mut table = Fake::new(tree);
    table.pidfd = false;
    stage(&mut table);
    let outcome = run(&mut table, 10);
    (table, outcome)
}

/// How many Kills the table delivered to `pid`.
fn kills_delivered(table: &Fake, pid: u32) -> usize {
    table
        .log
        .iter()
        .filter(|(to, sig, _)| *to == pid && *sig == Sig::Kill)
        .count()
}

/// S-H1. Pid 11 is taken over just before our SIGSTOP reaches it, and the stop
/// only lands on the newcomer much later, so when the rescue looks the newcomer
/// is still Running. It must get a SIGCONT anyway: that drops the pending stop.
/// Red under the old rule (resume a newcomer only once it reads Stopped).
#[test]
fn a_stray_stop_still_pending_on_a_running_stranger_is_undone() {
    let lag = 10_000;
    let (mut table, outcome) = swept_by_pid(&[(10, 1), (11, 10)], |t| {
        t.reuse_after_stop = Some((11, 999_999));
        t.reuser_stop_lag = lag;
    });
    assert_eq!(
        table.wrong,
        [(11, Sig::Stop)],
        "premise: our stop went astray"
    );
    assert_eq!(
        table.rescue_conts,
        [11],
        "the running stranger with a stop pending was not resumed"
    );
    assert_eq!(outcome.rescued, 1, "{outcome:?}");
    for _ in 0..=lag {
        table.operate();
    }
    assert_eq!(
        table.state_of(11),
        ProcState::Running,
        "the stop still pending on the stranger was not dropped"
    );
}

/// S-H2. Pid 12 never stops, so its Kill is refused; the Cont that should then
/// undo our stop answers Mismatch, meaning the pid now belongs to someone else,
/// who may be carrying our stop. The rescue must be asked, and nothing is
/// reported stuck. Red under the old code, which only counts it stuck.
#[test]
fn a_cleanup_cont_that_finds_the_pid_changed_hands_is_rescued() {
    let (table, outcome) = swept_by_pid(&[(10, 1), (11, 10), (12, 10)], |t| {
        t.proc(12).ignores_stop = true;
        t.fail = Some((12, Sig::Cont, SignalError::Mismatch));
    });
    assert_eq!(
        table.attempted(12).last(),
        Some(&Sig::Cont),
        "premise: the undoing Cont went out: {:?}",
        table.attempts
    );
    assert_eq!(
        table.rescues,
        [12],
        "a Cont Mismatch after our stop was not rescued"
    );
    assert_eq!(outcome.stuck_stopped, 0, "{outcome:?}");
}

/// S-H4. Pid 12 is already a zombie when the terminal kills come. Nothing goes
/// to it: it is dead, and the pid of an unreaped zombie may be recycled at any
/// moment, so a Kill could only hit a stranger. It is not reported unconfirmed.
/// Red under the old gate, which let a Kill through to a zombie.
#[test]
fn a_zombie_member_is_sent_no_by_pid_kill() {
    let (table, outcome) = swept_by_pid(&[(10, 1), (11, 10), (12, 10)], |t| {
        t.proc(12).state = ProcState::Zombie;
    });
    assert_eq!(
        kills_delivered(&table, 12),
        0,
        "a by-pid Kill was sent to a zombie: {:?}",
        table.log
    );
    assert_eq!(outcome.unconfirmed, 0, "{outcome:?}");
    assert_eq!(
        table.state_of(11),
        ProcState::Gone,
        "its sibling still dies"
    );
}

/// One member through `kill_one_member` on `table`, with `slots` pidfd slots
/// free and `left` of the caller's time.
fn end_one(table: &mut Fake, pid: u32, slots: usize, left: Duration) -> Result<(), NotKilled> {
    kill_one_member(table, &PidfdBudget::new(slots), id(pid), left)
}

/// M2. A member with no handle that never stops is never sent a Kill: only our
/// Stop, then the Cont that undoes it, and it is reported failed. The polling
/// gives up at the per-member budget, not at the caller's whole second.
/// Red when a Kill goes out without a Stopped read, or the wait is unbounded.
#[test]
fn m2_no_kill_without_a_confirmed_stop() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    table.proc(11).ignores_stop = true;
    let began = table.clock;
    let answer = end_one(&mut table, 11, 0, Duration::from_secs(1));
    assert_eq!(answer, Err(NotKilled::Failed));
    assert_eq!(
        table.attempted(11),
        [Sig::Stop, Sig::Cont],
        "a Kill was asked for a member never seen stopped"
    );
    let spent = table.clock.saturating_sub(began);
    assert!(
        spent >= PAUSE_CAP && spent <= PAUSE_CAP + ms(4),
        "the polling did not end at the per-member budget: {spent:?}"
    );
    assert!(table.idles.iter().all(|pause| *pause == PAUSE_FLOOR));
}

/// M2b. As M2, but the undoing Cont finds the pid in other hands: the rescue is
/// asked, and with nothing of ours left there the answer is an identity loss.
/// Red when that Mismatch ends the call with no rescue.
#[test]
fn m2b_a_cont_mismatch_after_our_stop_goes_to_the_rescue() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    table.proc(11).ignores_stop = true;
    table.fail = Some((11, Sig::Cont, SignalError::Mismatch));
    let answer = end_one(&mut table, 11, 0, Duration::from_secs(1));
    assert_eq!(table.rescues, [11], "no rescue after the Cont Mismatch");
    assert_eq!(answer, Err(NotKilled::Identity));
}

/// M3. The pid is taken over just before our Stop lands: the next look finds
/// our member gone, so no Kill follows, and the rescue resumes the newcomer.
/// Red when a Kill follows the identity loss, or the newcomer stays stopped.
#[test]
fn m3_a_pid_reused_under_our_stop_is_resumed_not_killed() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    table.reuse_after_stop = Some((11, 999_999));
    let answer = end_one(&mut table, 11, 0, Duration::from_secs(1));
    assert_eq!(table.attempted(11), [Sig::Stop], "a Kill followed the loss");
    assert_eq!(table.rescue_conts, [11], "the newcomer was not resumed");
    assert!(table.stopped().is_empty(), "{:?}", table.stopped());
    assert_eq!(answer, Err(NotKilled::Identity));
}

/// M3b. As M3, but the resume fails: the newcomer may stay stopped, so the
/// answer is failed, never an identity loss. Red when that failure is silent.
#[test]
fn m3b_a_failed_resume_is_reported_failed() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    table.reuse_after_stop = Some((11, 999_999));
    table.cont_fails = Some(11);
    let answer = end_one(&mut table, 11, 0, Duration::from_secs(1));
    assert_eq!(answer, Err(NotKilled::Failed));
    assert_eq!(
        table.stopped(),
        [11],
        "premise: the newcomer is still stopped"
    );
}

/// Z1. A member that is a zombie gets no Kill, whether it reads Zombie at the
/// first look or turns into one only as the Kill arrives (after our last read,
/// before the table's own); either way it is done. Red under the old gate.
#[test]
fn z1_a_zombie_member_gets_no_kill_at_either_read() {
    let mut early = Fake::new(&[(10, 1), (11, 10)]);
    early.pidfd = false;
    early.proc(11).state = ProcState::Zombie;
    assert_eq!(end_one(&mut early, 11, 0, Duration::from_secs(1)), Ok(()));
    assert!(early.attempted(11).is_empty(), "{:?}", early.attempts);

    let mut late = Fake::new(&[(10, 1), (11, 10)]);
    late.pidfd = false;
    late.proc(11).state = ProcState::Stopped;
    late.dies_at_signal = Some(11);
    assert_eq!(end_one(&mut late, 11, 0, Duration::from_secs(1)), Ok(()));
    assert_eq!(
        kills_delivered(&late, 11),
        0,
        "a Kill reached a member that died as it was sent: {:?}",
        late.log
    );
}

/// M4. A member someone else stopped, whose Kill is refused: we never stopped
/// it, so we never continue it either, and it is reported failed.
/// Red when the cleanup continues a stop that was not ours.
#[test]
fn m4_a_stop_that_is_not_ours_is_never_continued() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    table.proc(11).state = ProcState::Stopped;
    table.fail = Some((11, Sig::Kill, SignalError::Denied));
    let answer = end_one(&mut table, 11, 0, Duration::from_secs(1));
    assert_eq!(
        table.attempted(11),
        [Sig::Kill],
        "we sent it more than a Kill"
    );
    assert_eq!(answer, Err(NotKilled::Failed));
}

/// M5. With a slot and a pidfd the member is killed through the handle at once,
/// running or not: no Stop. Red when the stop route is taken regardless.
#[test]
fn m5_a_held_handle_needs_no_stop() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    let answer = end_one(&mut table, 11, 1, Duration::from_secs(1));
    assert_eq!(answer, Ok(()));
    assert_eq!(table.log, [(11, Sig::Kill, Handle::Held)]);
}

/// M5b. A slot is free but no pidfd can be had, and the member runs: the first
/// Kill comes back `NotStopped`, which is not the answer; the stop route follows
/// and ends in a by-pid Kill of a stopped member.
/// Red when that `NotStopped` is taken as a failure.
#[test]
fn m5b_no_pidfd_despite_a_slot_falls_through_to_the_stop() {
    let mut table = Fake::new(&[(10, 1), (11, 10)]);
    table.pidfd = false;
    let answer = end_one(&mut table, 11, 1, Duration::from_secs(1));
    assert_eq!(answer, Ok(()));
    assert_eq!(table.attempted(11), [Sig::Kill, Sig::Stop, Sig::Kill]);
    assert_eq!(table.state_of(11), ProcState::Gone);
}

/// M6. Three members that never stop, one after another out of one second:
/// each gives up at its own budget, so the third still gets its full turn.
/// Red when one member may wait out the caller's whole time.
#[test]
fn m6_each_member_gives_up_at_its_own_budget() {
    let mut table = Fake::new(&[(10, 1), (11, 10), (12, 10), (13, 10)]);
    table.pidfd = false;
    let deadline = table.clock + Duration::from_secs(1);
    for pid in [11, 12, 13] {
        table.proc(pid).ignores_stop = true;
    }
    for pid in [11, 12, 13] {
        let began = table.clock;
        let left = deadline.saturating_sub(began);
        assert_eq!(end_one(&mut table, pid, 0, left), Err(NotKilled::Failed));
        let spent = table.clock.saturating_sub(began);
        assert!(
            spent <= PAUSE_CAP + ms(4),
            "pid {pid} held the walk for {spent:?}"
        );
        assert_eq!(table.attempted(pid), [Sig::Stop, Sig::Cont], "pid {pid}");
    }
}

/// M7. Which answer: a pid now naming another process is an identity loss; one
/// the table cannot read, and one that never stops, are failures (an unreadable
/// process may be ours and alive). Red when every refusal is an identity loss.
#[test]
fn m7_identity_loss_and_failure_are_told_apart() {
    let mut table = Fake::new(&[(10, 1), (11, 10), (12, 10), (13, 10)]);
    table.pidfd = false;
    table.proc(11).id.start += 1;
    table.unreadable = Some(12);
    table.proc(13).ignores_stop = true;
    let left = Duration::from_secs(1);
    assert_eq!(end_one(&mut table, 11, 0, left), Err(NotKilled::Identity));
    assert_eq!(end_one(&mut table, 12, 0, left), Err(NotKilled::Failed));
    assert_eq!(end_one(&mut table, 13, 0, left), Err(NotKilled::Failed));
    assert!(table.attempted(11).is_empty() && table.attempted(12).is_empty());
}

/// What this host's table reads for an exited child not yet waited for, and what a by-pid Kill to it returns.
/// macOS libproc answers ESRCH for an unreaped zombie, so there it reads Gone and the Kill returns Mismatch. A macOS
/// that starts reporting Zombie fails Z2 by name.
#[cfg(target_os = "linux")]
const UNREAPED: (ProcState, Result<Handle, SignalError>) = (ProcState::Zombie, Ok(Handle::ByPid));
#[cfg(target_os = "macos")]
const UNREAPED: (ProcState, Result<Handle, SignalError>) =
    (ProcState::Gone, Err(SignalError::Mismatch));

/// Z2, on this host's real table: a platform state and return-value check. A child that has exited and not been
/// waited for reads as this host's table reads it (`UNREAPED`), and a by-pid Kill to it returns what `UNREAPED`
/// says (Ok on Linux, Mismatch on macOS), never a refusal that would swell the sweep's unconfirmed count. It cannot
/// show that no signal went out: a signal to a process that already exited changes nothing observable. That a
/// zombie is sent no Kill is pinned on the in-memory table, which logs every send:
/// `a_zombie_member_is_sent_no_by_pid_kill` and `z1_a_zombie_member_gets_no_kill_at_either_read`.
/// The child is `cat` on a piped stdin, so it outlives the identity read and exits only when the pipe closes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn z2_the_real_table_reads_and_answers_an_unreaped_zombie() {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    /// Kills and reaps the child, through its own handle, however the row ends before its normal reap.
    struct Reaped(Option<std::process::Child>);
    impl Drop for Reaped {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut guard = Reaped(Some(
        std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn cat"),
    ));
    let child = guard.0.as_mut().expect("the child");
    let who = PlatformTable::identity_of(child.id()).expect("premise: its start time reads");
    // EOF: it exits now, after its identity is on record.
    drop(child.stdin.take());
    let pid = Pid::from_raw(i32::try_from(child.id()).expect("pid fits")).expect("non-zero pid");
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    let by = std::time::Instant::now() + Duration::from_secs(10);
    // Exited and still unreaped, by the kernel's own view: the test is its parent.
    loop {
        match waitid(WaitId::Pid(pid), options) {
            Ok(Some(_)) => break,
            Ok(None) | Err(rustix::io::Errno::INTR) => {}
            Err(errno) => panic!("waitid on our own child: {errno}"),
        }
        assert!(std::time::Instant::now() < by, "premise: it never exited");
        std::thread::sleep(ms(10));
    }
    let mut table = PlatformTable::new();
    let state = table.state(who);
    let answer = table.signal(who, Sig::Kill, false);
    // Reaped before any assert, so a red row leaves no zombie behind; the guard is then empty.
    guard.0.take().expect("the child").wait().expect("reap");
    let (reads, answers) = UNREAPED;
    assert_eq!(
        state, reads,
        "this host's table reads an unreaped zombie differently: update UNREAPED"
    );
    assert_eq!(answer, answers, "a by-pid Kill to a zombie");
}

/// R-member-fresh: a member first found by the freeze loop's collect, never by a snapshot, survives the sweep;
/// its tree is then held before its group kill, so K sees it pending and must kill the member itself. K kills it
/// by identity. Sabotage: the ending updated only at the snapshot -> K never sees the member -> red.
#[test]
fn r_member_fresh_k_kills_a_member_only_the_freeze_loop_found() {
    use crate::transport::stdio::tree_end::{
        Member, MemberRefused, Ports, Probe, TreeEnd, View, kill_published, run_sweep_into,
    };
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// K's calls, with every member kill recorded and none sent.
    struct Witness(std::cell::RefCell<Vec<Member>>);
    impl Ports for Witness {
        fn now(&self) -> Instant {
            Instant::now()
        }
        fn probe(&self, _: rustix::process::Pid) -> Probe {
            Probe::Running
        }
        fn kill_group(&self, _: rustix::process::Pid) -> Result<(), i32> {
            Ok(())
        }
        fn kill_member(&self, member: Member, _: Instant) -> Result<(), MemberRefused> {
            self.0.borrow_mut().push(member);
            Ok(())
        }
    }

    let mut table = Fake::new(&[(10, 1)]);
    let mut sweep = Sweep::new(id(10), cfg());
    sweep.snapshot(&mut table);
    assert_eq!(
        sweep.members().count(),
        0,
        "premise: no snapshot saw a member"
    );
    // The root forks at the sweep's first look, before its stop: only the freeze loop's collect can find 1001.
    let first_look = table.ops + 1;
    table.proc(10).fork_at = Some(first_look);
    table.fail = Some((1001, Sig::Kill, SignalError::Denied));
    let leader = rustix::process::Pid::from_raw(10).expect("non-zero pid");
    let end = Arc::new(Mutex::new(TreeEnd::new(leader)));
    run_sweep_into(
        &mut sweep,
        &mut table,
        &PidfdBudget::new(4),
        Some(&end),
        View::Anchored,
    );
    assert_eq!(
        table.state_of(1001),
        ProcState::Running,
        "premise: the fresh member survived the sweep"
    );
    let witness = Witness(std::cell::RefCell::new(Vec::new()));
    let far = Instant::now() + Duration::from_secs(60);
    let report = kill_published(&[(leader, end)], &witness, far);
    assert_eq!(
        report.signalled,
        [leader],
        "premise: K signalled the held tree"
    );
    let killed: Vec<(i32, u64)> = witness
        .0
        .borrow()
        .iter()
        .map(|member| (member.pid.as_raw_nonzero().get(), member.start_time))
        .collect();
    assert_eq!(
        killed,
        [(1001, id(1001).start)],
        "K did not kill the member only the freeze loop found"
    );
}
