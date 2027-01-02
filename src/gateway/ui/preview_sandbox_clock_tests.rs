// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command preview route's clock and teardown rows: one 30 s deadline,
//! teardown before the answer, and Busy kept until a confirmed reap. Moved
//! out of `preview_sandbox_tests.rs` unchanged, to keep each file under the
//! line ceiling; the fixtures (F1, the seam helpers) are the parent's.

use super::*;
use crate::gateway::ui::preview::command::{TEARDOWN, spawn_reaper};

/// R10 (asked with), here for the parent's line ceiling: the host check gets
/// the protected paths unchanged.
#[tokio::test(flavor = "current_thread")]
async fn r10a_the_host_check_gets_the_protected_paths() {
    seam::script(Scripted::host(vec![Ok(())]));
    let protected = vec![PathBuf::from("/tmp/r10/cfg")];
    assert_eq!(admit(&f1_target(), protected.clone()).await, Ok(()));
    assert_eq!(seam::asked_with(), protected);
}

// ── One clock, teardown before the answer, Busy until the reap (D1, D4) ─────

/// A start refused before the deadline answers 422 with that refusal.
#[tokio::test(flavor = "current_thread")]
async fn a_start_refusal_answers_422_with_its_text() {
    let refusal = Refusal::Step("binding".to_owned());
    seam::script(Scripted::refused_after(Duration::ZERO, refusal.clone()));
    let response = confirmed(fresh_key(), None).await;
    answered(response, 422, &refusal.to_string()).await;
}

/// R8a: a refusal 1 ms before the deadline is that refusal; one at the
/// deadline is the deadline's answer.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r8a_a_refusal_at_the_deadline_is_the_deadlines() {
    let early = Refusal::Step("z".to_owned());
    seam::script(Scripted::refused_after(
        Duration::from_millis(29_999),
        early.clone(),
    ));
    answered(confirmed(fresh_key(), None).await, 422, &early.to_string()).await;
    seam::script(Scripted::refused_after(
        Duration::from_secs(30),
        Refusal::Step("w".to_owned()),
    ));
    failed_with(confirmed(fresh_key(), None).await, PreviewFailure::Deadline).await;
}

/// R8b, R30: a start that overruns is answered at 30 s while it still runs,
/// and Busy stays taken until it returns and its process is reaped.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r8b_an_overrunning_start_is_answered_at_the_deadline() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started_after(Duration::from_secs(40), started));
    let key = fresh_key();
    let began = tokio::time::Instant::now();
    let response = confirmed(key, None).await;
    assert_eq!(
        began.elapsed(),
        Duration::from_secs(30),
        "answered at the deadline"
    );
    assert_eq!(seam::starts_finished(), 0, "the start still runs");
    failed_with(response, PreviewFailure::Deadline).await;
    assert!(
        Busy::for_key(key).is_none(),
        "Busy kept while the start runs"
    );
    assert!(
        freed_within(key, Duration::from_secs(20)).await,
        "freed after the reap"
    );
    assert_eq!(seam::starts_finished(), 1);
}

/// R9: while the first run reaps, a second finds Busy taken; the first
/// answers only once reaped. The gated reap pauses tokio's clock, so the
/// handler's 5 s teardown cap cannot pass while the row holds the gate; the
/// row's own waits are bounded on the wall clock instead.
#[tokio::test(flavor = "current_thread")]
async fn r9_busy_until_the_reap_then_the_answer() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::gate_reap();
    let key = fresh_key();
    // The reap count is read inside the task the moment the run answers, so
    // an answer given before the reap is caught whenever it came.
    let first = tokio::spawn(async move {
        let response = confirmed(key, None).await;
        (seam::reaps(), response)
    });
    // Synchronised on the seam, not on a clock; a run that never reaches the
    // gate, or never answers once it opens, fails at the watchdog.
    let watchdog = std::time::Instant::now() + crate::test_wait::HANG_BOUND;
    while !seam::reap_waiting() && std::time::Instant::now() < watchdog {
        tokio::task::yield_now().await;
    }
    assert!(seam::reap_waiting(), "the first run entered its reap");
    assert!(
        Busy::for_key(key).is_none(),
        "a second run finds Busy taken"
    );
    seam::open_gate();
    while !first.is_finished() && std::time::Instant::now() < watchdog {
        tokio::task::yield_now().await;
    }
    assert!(first.is_finished(), "the first run answered after the gate");
    let (reaps_at_answer, response) = first.await.expect("run task");
    assert_eq!(reaps_at_answer, 1, "reaped before the answer");
    let (status, _) = opened(response).await;
    assert_eq!(status, 200);
    assert!(Busy::for_key(key).is_some(), "free once answered");
}

/// The answer to an end that was over in time and is not confirmed.
const UNCLEAN_TEXT: &str = "the preview's end could not be confirmed";

/// The answer to an end that did not report: 500, `sentence`, and on macOS,
/// plainly, that nobody can say which processes are left, nor whether the
/// home was cleaned up. Silence there would read as nothing left.
async fn unreported(response: Response, sentence: &str) {
    let unknown = if cfg!(target_os = "macos") {
        "; it is not known which processes are left; \
         the cleanup of its home image was not confirmed. \
         Restart the gateway; its next preview tries to clear it."
    } else {
        ""
    };
    answered(response, 500, &format!("{sentence}{unknown}")).await;
}

/// R9b: a reap a second past the system's teardown bound (`TEARDOWN`: 5 s
/// on Linux, 53 s on macOS) answers 500 at the cap and keeps Busy until the
/// wait returns; one at nine tenths of it answers the usual 200. The
/// listing runs on the wall clock; the reap seam pauses tokio's clock once
/// the real wait returned, so the cap and the delay are exact and cost no
/// real time.
#[tokio::test(flavor = "current_thread")]
async fn r9b_a_slow_reap_answers_500_and_keeps_busy() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    seam::delay_reap_paused(TEARDOWN + Duration::from_secs(1));
    let key = fresh_key();
    let overdue = PreviewFailure::TeardownOverdue.to_string();
    unreported(confirmed(key, None).await, &overdue).await;
    assert_eq!(seam::reaps(), 0, "the wait is still held");
    assert!(Busy::for_key(key).is_none(), "Busy kept until the reap");
    assert!(freed_within(key, Duration::from_secs(20)).await);
    assert_eq!(seam::reaps(), 1);

    tokio::time::resume();
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    seam::delay_reap_paused(TEARDOWN * 9 / 10);
    let (status, body) = opened(confirmed(fresh_key(), None).await).await;
    assert_eq!(status, 200, "body {body}");
}

/// R34: a start that hands back its unreaped process answers 500, and Busy
/// is kept until that process is reaped.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r34_an_unreaped_start_answers_500_and_keeps_busy() {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::unreaped(
        started.preview,
        Refusal::Step("binding".to_owned()),
    ));
    seam::delay_reap(Duration::from_secs(6));
    let key = fresh_key();
    failed_with(confirmed(key, None).await, PreviewFailure::TeardownOverdue).await;
    assert!(Busy::for_key(key).is_none(), "Busy kept until the reap");
    assert!(freed_within(key, Duration::from_secs(20)).await);
    assert_eq!(seam::reaps(), 1);
}

/// D4: a wait that fails confirms no reap, so the preview answers that its
/// end could not be confirmed and Busy stays taken: the next preview is refused
/// as busy rather than started beside a process that may still exist.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_reap_keeps_busy_taken() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::fail_reap();
    let key = fresh_key();
    answered(confirmed(key, None).await, 500, UNCLEAN_TEXT).await;
    // The answer came after the reaper ended, so its guard has already kept
    // or let go of Busy: no window to wait out.
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a failed reap"
    );
}

/// D4: a reaper that panics before the reap is confirmed must not release
/// Busy as it unwinds: the next preview is refused as busy.
#[tokio::test(flavor = "current_thread")]
async fn a_panicking_reaper_keeps_busy_taken() {
    let (_server, started) = f1(&[("TOOLS", &two_tools())]);
    seam::script(Scripted::started(started));
    seam::panic_reap();
    let key = fresh_key();
    unreported(confirmed(key, None).await, UNCLEAN_TEXT).await;
    // The handler saw the reaper's panic at its join, after the unwind.
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a reaper panic"
    );
}

/// D4: a reaper cancelled before its first poll has not confirmed a reap,
/// so Busy stays taken. On a current-thread runtime the spawned task cannot
/// run before this row yields, so the abort lands before it starts.
#[tokio::test(flavor = "current_thread")]
async fn a_reaper_aborted_before_it_runs_keeps_busy_taken() {
    let (_server, started) = f1(&[]);
    let key = fresh_key();
    let busy = Busy::for_key(key).expect("the row's key is free");
    let reaper = spawn_reaper(started.preview, busy);
    reaper.abort();
    let ended = reaper.await.expect_err("the reaper was aborted");
    assert!(ended.is_cancelled(), "cancelled, not panicked: {ended}");
    assert!(
        Busy::for_key(key).is_none(),
        "Busy stays taken after a reaper aborted before it ran"
    );
}
