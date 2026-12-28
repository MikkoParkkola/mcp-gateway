// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The route's test seam (D9): scripted host answers, a scripted start that
//! records what it was given, and a reap that can be held back. Thread-local:
//! each row runs on its own current-thread runtime, so rows never share it.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use crate::preview_sandbox::preview::Ended;
use crate::preview_sandbox::{Preview, Refusal, StartFailed, Started, Target};

/// What the fake start does once called.
enum Start {
    Started(Duration, Box<Started>),
    Refused(Duration, Refusal),
    Unreaped(Box<Preview>, Refusal),
}

/// One thing a row scripts.
pub(crate) struct Scripted(Script);

enum Script {
    Host(VecDeque<Result<(), Refusal>>),
    Start(Start),
}

impl Scripted {
    /// The host's answers to successive availability asks.
    pub(crate) fn host(answers: Vec<Result<(), Refusal>>) -> Self {
        Self(Script::Host(answers.into()))
    }

    pub(crate) fn started(started: Started) -> Self {
        Self::started_after(Duration::ZERO, started)
    }

    pub(crate) fn started_after(delay: Duration, started: Started) -> Self {
        Self(Script::Start(Start::Started(delay, Box::new(started))))
    }

    pub(crate) fn refused_after(delay: Duration, refusal: Refusal) -> Self {
        Self(Script::Start(Start::Refused(delay, refusal)))
    }

    /// A start refused after `unshare` existed, its process killed and not
    /// reaped, as the launcher hands it back.
    pub(crate) fn unreaped(mut preview: Preview, refusal: Refusal) -> Self {
        preview.kill().expect("the row's process takes the kill");
        Self(Script::Start(Start::Unreaped(Box::new(preview), refusal)))
    }
}

/// How one reap is held back: a wall-clock delay, one that pauses tokio's
/// clock after the real wait returned, a gate the row opens, a wait that
/// fails, or a reaper that panics before any wait or after the real end.
#[derive(Clone, Copy)]
enum Hold {
    Wall(Duration),
    Paused(Duration),
    Gated,
    Fails,
    Panics,
    #[cfg(target_os = "macos")]
    PanicsAfter,
}

#[derive(Default)]
struct State {
    host: Option<VecDeque<Result<(), Refusal>>>,
    start: Option<Start>,
    hold: Option<Hold>,
    /// What the next end reports.
    scripted_end: Option<Ended>,
    /// A gated reap has started and is waiting for the row.
    reap_waiting: bool,
    /// The row has opened the gate.
    gate_open: bool,
    probes: usize,
    /// The protected paths of the last scripted host answer.
    asked_with: Vec<PathBuf>,
    starts: usize,
    starts_finished: usize,
    reaps: usize,
    started_with: Vec<(Target, Vec<PathBuf>)>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

pub(crate) fn script(scripted: Scripted) {
    STATE.with_borrow_mut(|state| match scripted.0 {
        Script::Host(answers) => state.host = Some(answers),
        Script::Start(start) => state.start = Some(start),
    });
}

pub(crate) fn delay_reap(delay: Duration) {
    STATE.with_borrow_mut(|state| state.hold = Some(Hold::Wall(delay)));
}

pub(crate) fn delay_reap_paused(delay: Duration) {
    STATE.with_borrow_mut(|state| state.hold = Some(Hold::Paused(delay)));
}

/// The next reap, once its real wait returns, pauses tokio's clock and holds
/// its answer until the row calls [`open_gate`].
pub(crate) fn gate_reap() {
    STATE.with_borrow_mut(|state| {
        state.hold = Some(Hold::Gated);
        state.reap_waiting = false;
        state.gate_open = false;
    });
}

/// Whether a gated reap has started and is waiting.
pub(crate) fn reap_waiting() -> bool {
    STATE.with_borrow(|state| state.reap_waiting)
}

/// Lets a gated reap go on to its real wait.
pub(crate) fn open_gate() {
    STATE.with_borrow_mut(|state| state.gate_open = true);
}

/// The next reap's wait fails, as `wait()` can on an OS error.
pub(crate) fn fail_reap() {
    STATE.with_borrow_mut(|state| state.hold = Some(Hold::Fails));
}

/// The next end runs for real and then reports `ended`, as a macOS end that
/// names processes does.
pub(crate) fn end_as(ended: Ended) {
    STATE.with_borrow_mut(|state| state.scripted_end = Some(ended));
}

/// The next reaper panics before it waits.
pub(crate) fn panic_reap() {
    STATE.with_borrow_mut(|state| state.hold = Some(Hold::Panics));
}

/// The next reaper panics once the real end is over and has told how it went,
/// which only a macOS end does.
#[cfg(target_os = "macos")]
pub(crate) fn panic_after_reap() {
    STATE.with_borrow_mut(|state| state.hold = Some(Hold::PanicsAfter));
}

pub(crate) fn probes() -> usize {
    STATE.with_borrow(|state| state.probes)
}

pub(crate) fn asked_with() -> Vec<PathBuf> {
    STATE.with_borrow(|state| state.asked_with.clone())
}

pub(crate) fn starts() -> usize {
    STATE.with_borrow(|state| state.starts)
}

pub(crate) fn starts_finished() -> usize {
    STATE.with_borrow(|state| state.starts_finished)
}

pub(crate) fn reaps() -> usize {
    STATE.with_borrow(|state| state.reaps)
}

pub(crate) fn started_with() -> Vec<(Target, Vec<PathBuf>)> {
    STATE.with_borrow(|state| state.started_with.clone())
}

/// The scripted host answer, when the row scripted one.
pub(super) fn host(protected: &[PathBuf]) -> Option<Result<(), Refusal>> {
    STATE.with_borrow_mut(|state| {
        let answer = state.host.as_mut()?.pop_front()?;
        state.probes += 1;
        state.asked_with = protected.to_vec();
        Some(answer)
    })
}

type StartFuture = Pin<Box<dyn Future<Output = Result<Started, Box<StartFailed>>> + Send>>;

/// The scripted start, when the row scripted one: it records its inputs at
/// once and answers after its delay.
pub(super) fn start(target: &Target, protected: &[PathBuf]) -> Option<StartFuture> {
    let start = STATE.with_borrow_mut(|state| {
        let start = state.start.take()?;
        state.starts += 1;
        state
            .started_with
            .push((target.clone(), protected.to_vec()));
        Some(start)
    })?;
    Some(Box::pin(async move {
        let answer = match start {
            Start::Started(delay, started) => {
                tokio::time::sleep(delay).await;
                Ok(*started)
            }
            Start::Refused(delay, refusal) => {
                tokio::time::sleep(delay).await;
                Err(Box::new(StartFailed {
                    refusal,
                    unreaped: None,
                }))
            }
            Start::Unreaped(preview, refusal) => Err(Box::new(StartFailed {
                refusal,
                unreaped: Some(*preview),
            })),
        };
        STATE.with_borrow_mut(|state| state.starts_finished += 1);
        answer
    }))
}

/// The row's hold and the real end, then the count. A gated hold ends the
/// preview first and is held after, with tokio's clock paused; the other
/// holds run around the end.
/// How the end went: a failing hold confirms nothing and counts nothing. A
/// hold serves one reap only, so none is left for a later row on this thread.
/// An end the row scripted stands in for the real one's words, after the real
/// end ran.
pub(super) async fn reap(preview: Preview) -> Ended {
    let (hold, scripted) =
        STATE.with_borrow_mut(|state| (state.hold.take(), state.scripted_end.take()));
    let ended = match hold {
        Some(Hold::Wall(delay)) => {
            tokio::time::sleep(delay).await;
            preview.finish().await
        }
        Some(Hold::Paused(delay)) => {
            let ended = preview.finish().await;
            tokio::time::pause();
            tokio::time::sleep(delay).await;
            ended
        }
        // The real end first, then tokio's clock paused before the hold: the
        // gate spins on yields, so the runtime is never idle and the paused
        // clock never advances, and the handler's teardown cap cannot pass
        // however long the row holds the gate in wall time.
        Some(Hold::Gated) => {
            let ended = preview.finish().await;
            tokio::time::pause();
            STATE.with_borrow_mut(|state| state.reap_waiting = true);
            while !STATE.with_borrow(|state| state.gate_open) {
                tokio::task::yield_now().await;
            }
            ended
        }
        Some(Hold::Fails) => return Ended::default(),
        Some(Hold::Panics) => panic!("the row's reaper panics before it waits"),
        #[cfg(target_os = "macos")]
        Some(Hold::PanicsAfter) => {
            let ended = preview.finish().await;
            panic!("the row's reaper panics after its end: {ended:?}")
        }
        None => preview.finish().await,
    };
    let ended = scripted.unwrap_or(ended);
    // A real end that failed is a failure too, as in production.
    if ended.clean {
        STATE.with_borrow_mut(|state| state.reaps += 1);
    }
    ended
}
