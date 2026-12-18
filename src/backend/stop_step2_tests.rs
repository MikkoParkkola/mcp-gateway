// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N stdio backends stopped together by the HTTP stop's backend stage, each
//! with a process of its own, and what the stop left behind: whether every
//! backend got the SIGTERM its plan gave it before any kill, whether any ended
//! with no signal on record, and whether any still runs when the stop returns.
//! A small N runs on CI (a host under load may skip a SIGTERM late, which is
//! reported, never a failure); the N=200 row is run by hand on an idle host and
//! is strict. Each run prints one `STEP2` result line (`--nocapture`).

use super::*;
use crate::transport::signal_log::{self, Sent};

/// [`PEER`], but SIGTERM writes a `term` mark and exits, from the start, and a
/// `ready` mark follows once that handler is in place. End of input is still
/// ignored (the peer keeps running after its stdin closes).
fn term_exit_peer() -> String {
    const IGNORE: &str = "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n";
    const HANDLER: &str = "def _on_term(*_):\n    open(\"term\", \"w\").write(\"term\")\n    \
                           os._exit(0)\nsignal.signal(signal.SIGTERM, _on_term)\n\
                           open(\"ready\", \"w\").write(\"ready\")\n";
    assert_eq!(PEER.matches(IGNORE).count(), 1, "premise: one SIG_IGN line");
    let (first, rest) = PEER.split_once('\n').expect("PEER has lines");
    assert!(
        first.contains("signal") && first.contains("os"),
        "premise: imports"
    );
    format!("{first}\n{HANDLER}{}", rest.replace(IGNORE, ""))
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Bucket {
    /// SIGTERM before any kill, or SIGTERM and then the leader's own exit.
    GotTerm,
    /// A kill on record, no SIGTERM before it, and a due SIGTERM skipped late
    /// on record: a loaded host's reaper ran past the kill instant. Reported;
    /// the strict run (an idle host) refuses it.
    SkippedLate,
    /// A kill on record and no SIGTERM before it, with no late skip to explain
    /// it: the failure this row hunts.
    KilledWithoutTerm,
    /// No signal on record at all.
    NothingSent,
    /// Anything else (a skip with no kill, a failed kill).
    Unresolved,
}

/// A SIGKILL to the backend, whoever sent it: the group kill, its already-gone
/// form, or the descendant sweep's kill of the root. A sweep kill is a kill: a
/// SIGTERM must come before it too.
fn is_kill(sent: &Sent) -> bool {
    matches!(sent, Sent::Kill | Sent::KillGone | Sent::SweepKill)
}

/// An entry that is a signal sent (or tried), as against the reaper's
/// bookkeeping about why none was sent.
fn is_signal(sent: &Sent) -> bool {
    is_kill(sent) || matches!(sent, Sent::Term | Sent::KillFailed { .. })
}

fn bucket(sent: &[Sent]) -> Bucket {
    if sent.iter().any(|s| matches!(s, Sent::KillFailed { .. })) {
        return Bucket::Unresolved;
    }
    let term = sent.iter().position(|s| *s == Sent::Term);
    let kill = sent.iter().position(is_kill);
    if sent.is_empty() {
        return Bucket::NothingSent;
    }
    // A skip explains a kill with no SIGTERM only if the reaper ran later than the
    // production threshold allows (strictly, as the signal log's own judge reads
    // it) and the skip came before the kill: a stall happened for that backend.
    let skipped = sent
        .iter()
        .position(|s| matches!(s, Sent::SkipLate { late } if *late > signal_log::skip_threshold()));
    match (term, kill) {
        (Some(t), Some(k)) if t < k => Bucket::GotTerm,
        (Some(_), None) => Bucket::GotTerm,
        (None, Some(k)) if skipped.is_some_and(|s| s < k) => Bucket::SkippedLate,
        (None, Some(_)) => Bucket::KilledWithoutTerm,
        _ => Bucket::Unresolved,
    }
}

/// Linux only: the leaders still running (zombies excluded, since they are dead
/// and only wait for their parent's reap), and how many processes of any kind
/// still run in a leader's process group. An unreadable process table fails the
/// scan; only a process that vanished while it was read is skipped.
fn running(pids: &[Pid]) -> (Vec<i32>, usize) {
    let watched: Vec<i32> = pids.iter().map(|p| p.as_raw_nonzero().get()).collect();
    let mut leaders = Vec::new();
    let mut in_groups = 0;
    for entry in std::fs::read_dir("/proc")
        .expect("the process table lists")
        .flatten()
    {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let stat = match std::fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            // A process that ends while it is read answers ESRCH.
            Err(error) if error.raw_os_error() == Some(3) => continue,
            Err(error) => panic!("the process table cannot be read for {pid}: {error}"),
        };
        // After "pid (comm) " come state, ppid, pgrp.
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields: Vec<&str> = rest.split(' ').collect();
        if fields.first() == Some(&"Z") {
            continue;
        }
        if watched.contains(&pid) {
            leaders.push(pid);
        }
        let group = fields.get(2).and_then(|g| g.parse::<i32>().ok());
        if group.is_some_and(|g| watched.contains(&g)) {
            in_groups += 1;
        }
    }
    (leaders, in_groups)
}

/// Linux only: the watched leaders still running right now, by the kernel's own
/// answer for a child (zombies are exited, not running). The tight reading taken
/// first at the return, before the full scan walks the whole table.
fn leaders_running(pids: &[Pid]) -> Vec<i32> {
    pids.iter()
        .filter(|pid| kernel_view(**pid) == Some(false))
        .map(|pid| pid.as_raw_nonzero().get())
        .collect()
}

fn wall_ms() -> u128 {
    crate::clock::unix_millis().map_or(0, u128::from)
}

/// How a run is judged: an idle host holds every check strictly; CI (a host
/// under load) accepts a SIGTERM skipped late; a report prints the result line
/// and judges nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Judge {
    Idle,
    Ci,
    Report,
}

/// Judges one run. Both judged forms: the buckets cover every backend, none ends
/// with no signal on record or by a kill with no SIGTERM and no stall (a skip
/// late enough, before the kill), and none still runs when the stop returns
/// (`still` is the leaders still running and the count in their groups). The
/// idle form also wants every SIGTERM first, nothing running or signalled 2 s on,
/// and the peer's own mark of each SIGTERM that no kill followed.
fn judge_run(
    judge: Judge,
    n: usize,
    counts: &std::collections::BTreeMap<Bucket, usize>,
    odd: &[String],
    still: (&[i32], usize),
    late: Option<&Late>,
) {
    let get = |b: Bucket| counts.get(&b).copied().unwrap_or(0);
    assert_eq!(
        counts.values().sum::<usize>(),
        n,
        "the buckets cover every backend"
    );
    if judge == Judge::Report {
        return;
    }
    assert_eq!(
        get(Bucket::NothingSent),
        0,
        "a backend has no signal on record: {odd:?}"
    );
    assert_eq!(
        get(Bucket::KilledWithoutTerm),
        0,
        "a backend was killed with no SIGTERM: {odd:?}"
    );
    assert_eq!(
        get(Bucket::Unresolved),
        0,
        "a backend's ending is unresolved: {odd:?}"
    );
    // No share of SIGTERMs is demanded: one stall of the shared reaper can skip
    // every backend's SIGTERM, each with a skip that is late enough and before its
    // kill (SkippedLate). A zero-SIGTERM run therefore passes only when every
    // backend has such a skip; otherwise a backend is GotTerm or fails above.
    let (leaders, in_groups) = still;
    assert!(
        leaders.is_empty() && in_groups == 0,
        "backends still run at the return: {leaders:?}, {in_groups} in their groups"
    );
    if judge == Judge::Idle {
        assert_eq!(
            get(Bucket::GotTerm),
            n,
            "every backend got its SIGTERM first: {odd:?}"
        );
        let late = late.expect("the idle run looks again 2 s on");
        assert!(
            late.alive.is_empty() && late.group == 0 && late.after.is_empty(),
            "something ran or was signalled after the return: {:?}, {} in groups, {:?}",
            late.alive,
            late.group,
            late.after
        );
        assert_eq!(
            late.unconfirmed, 0,
            "a SIGTERM on record left no mark in its backend"
        );
    }
}

/// What the 2 s look after the return finds: leaders and group members still
/// running, signals sent only after the return, the reaper's bookkeeping entries
/// after the return (`LeaderGone` and the like: no signal, printed apart), and
/// backends that the record says got a SIGTERM (and no kill) whose own handler
/// left no `term` mark.
struct Late {
    alive: Vec<i32>,
    group: usize,
    after: Vec<String>,
    notes: Vec<String>,
    unconfirmed: usize,
}

/// The 2 s look: wait, then scan again and take the records, which the caller
/// re-armed at the return. `term_only` are the indices whose record shows a
/// SIGTERM and no kill.
async fn look_two_seconds_on(
    pids: &[Pid],
    dirs: &[tempfile::TempDir],
    term_only: &[usize],
) -> Late {
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (alive, group) = running(pids);
    let mut after = Vec::new();
    let mut notes = Vec::new();
    for pid in pids {
        let sent = signal_log::take(*pid);
        let (signals, other): (Vec<Sent>, Vec<Sent>) = sent.into_iter().partition(is_signal);
        let raw = pid.as_raw_nonzero();
        if !signals.is_empty() {
            after.push(format!("{raw}:{signals:?}"));
        }
        if !other.is_empty() {
            notes.push(format!("{raw}:{other:?}"));
        }
    }
    let unconfirmed = term_only
        .iter()
        .filter(|i| !dirs[**i].path().join("term").exists())
        .count();
    Late {
        alive,
        group,
        after,
        notes,
        unconfirmed,
    }
}

/// Starts `n` backends in one registry, waits for every ready mark, arms each
/// leader's record, stops them all through `stop_all_by` with the HTTP stop's
/// handover and the backend stage's default budget, then buckets each record,
/// prints the result line and judges it as `judge` says.
async fn stop_together(n: usize, judge: Judge) {
    let registry = BackendRegistry::new();
    let mut dirs = Vec::new();
    let mut ends = Vec::new();
    for i in 0..n {
        let dir = tempfile::tempdir().expect("temp dir");
        let backend = stays(dir.path(), &format!("b{i}"), registry.stop_deadline());
        std::fs::write(dir.path().join("peer.py"), term_exit_peer()).expect("write peer");
        ends.push(EndOnDrop(Arc::clone(&backend)));
        assert!(registry.register(Arc::clone(&backend)), "registered");
        backend.ensure_started().await.expect("the backend starts");
        dirs.push(dir);
    }
    let by = std::time::Instant::now() + Duration::from_secs(120);
    for dir in &dirs {
        while !dir.path().join("ready").exists() {
            assert!(
                std::time::Instant::now() < by,
                "every backend is ready in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let pids: Vec<Pid> = dirs.iter().map(|d| leader_pid(d.path())).collect();
    for pid in &pids {
        signal_log::arm(*pid);
    }
    let started_ms = wall_ms();
    let started = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + crate::gateway::BACKEND_RESERVE_FOR_TEST;
    registry
        .stop_all_by(deadline, crate::backend::Handover::AtEntry)
        .await;
    let stop_ms = started.elapsed().as_millis();
    let ended_ms = wall_ms();
    // The reading at the return, in this order and nothing between: the leaders
    // still running (one stat read each), then every record taken and, for the
    // runs that look again, re-armed in the same pass so a later signal is kept
    // apart; the full group scan follows and can only add what still runs.
    let at_return = leaders_running(&pids);
    let mut records = Vec::new();
    for pid in &pids {
        records.push(signal_log::take(*pid));
        if judge != Judge::Ci {
            signal_log::arm(*pid);
        }
    }
    let (mut alive_now, group_now) = running(&pids);
    alive_now.extend(at_return);
    alive_now.sort_unstable();
    alive_now.dedup();
    let mut counts = std::collections::BTreeMap::new();
    let mut odd = Vec::new();
    let mut term_only = Vec::new();
    for (i, (pid, sent)) in pids.iter().zip(&records).enumerate() {
        let b = bucket(sent);
        *counts.entry(b).or_insert(0_usize) += 1;
        if b != Bucket::GotTerm {
            odd.push(format!("{}:{sent:?}", pid.as_raw_nonzero()));
        } else if !sent.iter().any(is_kill) {
            term_only.push(i);
        }
    }
    // The records above are as of the return. The idle run and the report look
    // again 2 s on, as a second number; the CI form skips the wait.
    let late = if judge == Judge::Ci {
        None
    } else {
        Some(look_two_seconds_on(&pids, &dirs, &term_only).await)
    };
    let get = |b| counts.get(&b).copied().unwrap_or(0);
    let two_s = |f: &dyn Fn(&Late) -> String| late.as_ref().map_or("unmeasured".to_owned(), f);
    eprintln!(
        "STEP2 n={n} judge={judge:?} got_term={} skipped_late={} killed_without_term={} unresolved={} \
         nothing_sent={} stop_ms={stop_ms} leaders_running={} group_running={group_now} \
         leaders_running_2s={} group_running_2s={} term_marks_missing_2s={} \
         running_pids={alive_now:?} window_ms={started_ms}..{ended_ms} others=[{}] after_return=[{}] \
         bookkeeping_after_return=[{}]",
        get(Bucket::GotTerm),
        get(Bucket::SkippedLate),
        get(Bucket::KilledWithoutTerm),
        get(Bucket::Unresolved),
        get(Bucket::NothingSent),
        alive_now.len(),
        two_s(&|l| l.alive.len().to_string()),
        two_s(&|l| l.group.to_string()),
        two_s(&|l| l.unconfirmed.to_string()),
        odd.join(" "),
        two_s(&|l| l.after.join(" ")),
        two_s(&|l| l.notes.join(" "))
    );
    judge_run(
        judge,
        n,
        &counts,
        &odd,
        (alive_now.as_slice(), group_now),
        late.as_ref(),
    );
}

/// The small N, on CI: the checks hold on a host under load too.
#[tokio::test]
async fn step2_n10_every_backend_has_a_signal_on_record_and_none_runs_at_the_return() {
    stop_together(10, Judge::Ci).await;
}

/// The strict runs, by hand on an idle host: every backend gets its SIGTERM
/// before any kill, none ends with no signal, none runs at the return. Run ONE
/// row at a time (they share the reaper and the pid-keyed signal log, and each
/// would load the host for the others):
/// `cargo test --lib step2_n200_idle_host -- --ignored --nocapture --test-threads=1`
/// (the row name is unique, so the filter selects that row alone). The per-N
/// table of the three idle runs comes from these.
#[tokio::test]
#[ignore = "an idle-host measurement, run by hand with --nocapture"]
async fn step2_n50_idle_host() {
    stop_together(50, Judge::Idle).await;
}

#[tokio::test]
#[ignore = "an idle-host measurement, run by hand with --nocapture"]
async fn step2_n100_idle_host() {
    stop_together(100, Judge::Idle).await;
}

#[tokio::test]
#[ignore = "an idle-host measurement, run by hand with --nocapture"]
async fn step2_n200_idle_host() {
    stop_together(200, Judge::Idle).await;
}

#[tokio::test]
#[ignore = "a loaded-host run for the record, by hand with --nocapture; evidence only"]
async fn step2_n200_loaded_host() {
    stop_together(200, Judge::Report).await;
}

/// The rule behind the CI form, on records alone (no processes): a stall is a
/// skip later than the production threshold, before the kill.
fn counts_of(pairs: &[(Bucket, usize)]) -> std::collections::BTreeMap<Bucket, usize> {
    pairs.iter().copied().collect()
}

fn skipped_by(late: Duration) -> Sent {
    Sent::SkipLate { late }
}

#[test]
fn a_stall_that_skips_every_sigterm_late_enough_fails_nothing() {
    let stalled = skipped_by(signal_log::skip_threshold() * 2);
    assert_eq!(bucket(&[stalled, Sent::Kill]), Bucket::SkippedLate);
    let all_skipped = counts_of(&[(Bucket::SkippedLate, 10)]);
    judge_run(Judge::Ci, 10, &all_skipped, &[], (&[], 0), None);
}

#[test]
fn without_a_stall_a_kill_with_no_sigterm_is_not_excused() {
    let threshold = signal_log::skip_threshold();
    assert_eq!(bucket(&[Sent::Kill]), Bucket::KilledWithoutTerm);
    // Under the threshold, and exactly at it (the signal log's judge refuses both).
    for late in [threshold / 2, threshold] {
        assert_eq!(
            bucket(&[skipped_by(late), Sent::Kill]),
            Bucket::KilledWithoutTerm
        );
    }
    // A late skip that comes after the kill explains nothing.
    let stalled = skipped_by(threshold * 2);
    assert_eq!(bucket(&[Sent::Kill, stalled]), Bucket::KilledWithoutTerm);
}

#[test]
#[should_panic(expected = "killed with no SIGTERM")]
fn a_stop_that_sends_no_sigterm_and_shows_no_stall_fails_the_ci_form() {
    let none_sent = counts_of(&[(Bucket::KilledWithoutTerm, 10)]);
    judge_run(Judge::Ci, 10, &none_sent, &[], (&[], 0), None);
}
