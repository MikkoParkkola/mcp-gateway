// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The bounded wait for the Google gate, on a paused clock: a callback that
//! queues past its journey's deadline is turned away, one that gets its turn in
//! time is not, and a journey with no deadline waits as long as it must.

use std::time::Duration;

use super::gate::{HOLD_WINDOW, REVOKE_SEQUENCE_CAP, budget_left, plan_hold, rebuilt_hold};
use super::{Gate, ProviderFamily, bounded, gate_verdict};

/// A gate's guard held by the test, so the next caller queues.
async fn held_gate(serial: &super::CallbackSerial) -> tokio::sync::OwnedMutexGuard<()> {
    serial.turn("a", "o", "work", ProviderFamily::Google).await
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_queues_past_its_deadline_is_turned_away() {
    // GIVEN: another Google account holds the shared gate
    let serial = super::CallbackSerial::default();
    let _held = held_gate(&serial).await;
    // WHEN: a second owner waits for it with a 600 s window
    let queued = serial.turn("b", "p", "home", ProviderFamily::Google);
    let outcome = bounded(queued, Some(Duration::from_secs(600))).await;
    // THEN: the window ended first; nothing was granted
    assert!(outcome.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_wait_that_runs_out_ends_the_journey_as_expired() {
    // GIVEN: the shared gate is held and the journey has 600 s left
    let serial = super::CallbackSerial::default();
    let _held = held_gate(&serial).await;
    let queued = serial.turn("b", "p", "home", ProviderFamily::Google);
    // WHEN: the wait runs out (the paused clock jumps), and the clock reads 700
    let waited = bounded(queued, Some(Duration::from_secs(600))).await;
    // THEN: the gate's verdict is expiry, whatever the reading says
    assert!(matches!(
        gate_verdict(waited, Some(700), Some(700)),
        Gate::Expired
    ));
}

#[test]
fn a_turn_that_comes_in_time_proceeds() {
    assert!(matches!(
        gate_verdict(Some(()), Some(100), Some(700)),
        Gate::Proceed(())
    ));
    assert!(matches!(
        gate_verdict(Some(()), Some(100), None),
        Gate::Proceed(())
    ));
}

#[test]
fn a_turn_that_comes_at_or_after_the_deadline_is_expired() {
    for now in [700, 701] {
        assert!(matches!(
            gate_verdict(Some(()), Some(now), Some(700)),
            Gate::Expired
        ));
    }
}

#[test]
fn a_turn_with_no_clock_reading_cannot_be_judged() {
    assert!(matches!(
        gate_verdict(Some(()), None, Some(700)),
        Gate::ClockLost
    ));
}

#[tokio::test(start_paused = true)]
async fn a_caller_whose_turn_comes_in_time_is_granted_it() {
    // GIVEN: the gate is free
    let serial = super::CallbackSerial::default();
    // WHEN
    let queued = serial.turn("b", "p", "home", ProviderFamily::Google);
    let outcome = bounded(queued, Some(Duration::from_secs(600))).await;
    // THEN
    assert!(outcome.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_caller_without_a_deadline_waits_for_its_turn() {
    // GIVEN: the gate is held and released after a long while
    let serial = super::CallbackSerial::default();
    let held = held_gate(&serial).await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10_000)).await;
        drop(held);
    });
    // WHEN
    let outcome = bounded(serial.turn("b", "p", "home", ProviderFamily::Google), None).await;
    // THEN
    assert!(outcome.is_some());
    release.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn accounts_of_another_provider_do_not_share_the_google_gate() {
    // GIVEN: the Google gate is held
    let serial = super::CallbackSerial::default();
    let _held = held_gate(&serial).await;
    // WHEN: a non-Google account asks for its own gate
    let queued = serial.turn("b", "p", "home", ProviderFamily::Other);
    let outcome = bounded(queued, Some(Duration::from_secs(1))).await;
    // THEN: it is not queued behind Google's
    assert!(outcome.is_some());
}

#[test]
fn a_restart_rebuilds_the_time_left_on_the_hold() {
    // GIVEN: the stored hold ends 12 s from now
    // THEN: 12 s remain
    assert_eq!(rebuilt_hold(Some(112), 100), Some(Duration::from_secs(12)));
}

#[test]
fn a_restart_after_the_hold_has_passed_rebuilds_nothing() {
    assert_eq!(rebuilt_hold(Some(100), 100), None);
    assert_eq!(rebuilt_hold(Some(40), 100), None);
    assert_eq!(rebuilt_hold(None, 100), None);
}

#[test]
fn a_far_future_stored_hold_is_clamped_to_one_window() {
    // GIVEN: a corrupt value a century ahead
    let rebuilt = rebuilt_hold(Some(100 + 3_153_600_000), 100);
    // THEN: sign-ins wait one window at most
    assert_eq!(rebuilt, Some(HOLD_WINDOW));
}

#[tokio::test(start_paused = true)]
async fn a_hold_never_moves_earlier() {
    // GIVEN: a hold 50 s out
    let serial = super::CallbackSerial::default();
    let far = tokio::time::Instant::now() + HOLD_WINDOW;
    serial.extend_hold(far);
    // WHEN: a later revoke offers an earlier time, and a restart seed too
    serial.extend_hold(tokio::time::Instant::now() + Duration::from_secs(5));
    serial.seed_hold(Some(110), 100);
    // THEN: the first one stands
    assert_eq!(serial.hold_until(), Some(far));
}

#[tokio::test(start_paused = true)]
async fn a_startup_that_cannot_read_the_hold_holds_a_whole_window() {
    // GIVEN: a fresh gate and an unreadable stored hold
    let serial = super::CallbackSerial::default();
    assert_eq!(serial.hold_until(), None);
    // WHEN: startup assumes the worst
    serial.seed_full_hold();
    // THEN: one full window is held from now
    let held = serial.hold_until().expect("a hold was set");
    assert!(held >= tokio::time::Instant::now() + HOLD_WINDOW);
}

#[tokio::test(start_paused = true)]
async fn a_revoke_call_still_running_at_the_cutoff_is_cut_off_as_failed() {
    use crate::personal_accounts::provider::ProviderRevocation;
    use crate::personal_accounts::revoke::within_cutoff;
    // GIVEN: a call that never answers and a cutoff 20 s out
    let cutoff = tokio::time::Instant::now() + Duration::from_secs(20);
    let hangs = std::future::pending::<ProviderRevocation>();
    // WHEN / THEN: the paused clock jumps to the cutoff and the call is Failed
    let cut = within_cutoff(Some(cutoff), hangs).await;
    assert!(matches!(cut, ProviderRevocation::Failed));
    assert!(tokio::time::Instant::now() >= cutoff);
    // AND: with no cutoff the answer passes through
    let kept = within_cutoff(None, async { ProviderRevocation::Confirmed }).await;
    assert!(matches!(kept, ProviderRevocation::Confirmed));
}

#[tokio::test(start_paused = true)]
async fn one_sample_gives_the_stored_hold_the_live_hold_and_the_cutoff() {
    // GIVEN: one sample, monotonic start and wall clock 1000
    let start = tokio::time::Instant::now();
    // WHEN
    let plan = plan_hold(1_000, start, HOLD_WINDOW, REVOKE_SEQUENCE_CAP);
    // THEN: all three come from it; the stored time is rounded UP a second
    assert_eq!(plan.stored_until, 1_000 + HOLD_WINDOW.as_secs() + 1);
    assert_eq!(plan.live_until, start + HOLD_WINDOW);
    assert_eq!(plan.cutoff, start + REVOKE_SEQUENCE_CAP);
    // AND: the cutoff is well inside the hold, so the allowance remains
    assert!(plan.cutoff + Duration::from_secs(30) <= plan.live_until);
}

#[tokio::test(start_paused = true)]
async fn a_write_that_spends_the_budget_leaves_nothing_to_send_in() {
    // GIVEN: a plan from a sample taken before a slow write
    let start = tokio::time::Instant::now();
    let plan = plan_hold(1_000, start, HOLD_WINDOW, REVOKE_SEQUENCE_CAP);
    // THEN: a write that ended inside the cutoff leaves budget, one that ended
    // at or past it leaves none
    assert!(budget_left(plan.cutoff, start + Duration::from_secs(19)));
    assert!(!budget_left(plan.cutoff, start + REVOKE_SEQUENCE_CAP));
    assert!(!budget_left(plan.cutoff, start + Duration::from_secs(25)));
}
