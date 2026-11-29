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
