// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The SIGTERM step of a graceful ending on a clock the row supplies, so no
//! reaper thread can run late and no host load can move a step. Helpers are
//! the parent modules'.
use super::*;

/// A backend that saves on SIGTERM and keeps running (only the kill ends it).
const SAVES_ON_TERM: &str =
    "trap 'echo termed > term.mark' TERM\necho ready > ready.mark\nwhile :; do sleep 0.05; done";

/// Under the plan [`planned_tree`] sets (SIGTERM due at `t0` + 1 s, the kill at
/// `t0` + 2 s), each step on a chosen instant: no SIGTERM before its instant,
/// the SIGTERM at it with no kill, the backend's save awaited as an event (not
/// a window), no kill before the kill instant, then the kill. Red if the
/// SIGTERM is skipped, comes early, or the kill comes first.
#[tokio::test]
async fn a_backend_saves_on_its_sigterm_before_the_kill_on_a_chosen_clock() {
    let (w, t) = started(SAVES_ON_TERM, None).await;
    let end = EndOnDrop::new(&t);
    let t0 = planned_tree(&t, &w, &end).await;
    let (kill_at, _) = kill_and_margin(t0);
    let term_at = t0 + Duration::from_secs(1);
    with_tree(&t, |tree| {
        // limit-under-test (injected-clock): the row supplies this step's instant
        tree.reap_step(before(term_at, Duration::from_millis(1)));
        assert_eq!(tree.term_signals_sent, 0, "no SIGTERM before its instant");
        tree.reap_step(term_at);
        assert_eq!(tree.term_signals_sent, 1, "the SIGTERM at its instant");
        assert_eq!(tree.group_signals_sent, 0, "and no kill with it");
    })
    .await;
    // The shell creates term.mark before its text lands, so wait for the text.
    poll_until("the backend's save on SIGTERM", || {
        std::fs::read_to_string(w.path().join("term.mark")).is_ok_and(|s| s == "termed\n")
    })
    .await;
    with_tree(&t, |tree| {
        // limit-under-test (injected-clock): the row supplies this step's instant
        tree.reap_step(before(kill_at, Duration::from_millis(1)));
        assert_eq!(tree.group_signals_sent, 0, "no kill before its instant");
        tree.reap_step(kill_at);
        assert!(tree.group_signals_sent > 0, "the kill at its instant");
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(w.path().join("term.mark"))
            .ok()
            .as_deref(),
        Some("termed\n"),
        "the save the SIGTERM asked for"
    );
}
