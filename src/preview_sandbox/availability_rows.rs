// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for [`Availability`]: a success is kept, a refusal is not, one probe
//! runs at a time, and every caller answers within the probe deadline.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{Availability, ProbeAnswer, Refusal};

fn fresh() -> &'static Availability {
    Box::leak(Box::new(Availability::new()))
}

fn refused(n: usize) -> Refusal {
    Refusal::Step(format!("probe {n}"))
}

/// Probes that answer in turn from a script (true = available), counting
/// their runs and the most running at once; each first waits `hold`.
#[derive(Clone)]
struct Script {
    answers: Arc<Mutex<Vec<bool>>>,
    runs: Arc<AtomicUsize>,
    running: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    hold: Duration,
}

impl Script {
    fn new(answers: &[bool], hold: Duration) -> Self {
        Self {
            answers: Arc::new(Mutex::new(answers.iter().rev().copied().collect())),
            runs: Arc::new(AtomicUsize::new(0)),
            running: Arc::new(AtomicUsize::new(0)),
            most: Arc::new(AtomicUsize::new(0)),
            hold,
        }
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }

    async fn check(&self, availability: &'static Availability) -> Result<(), Refusal> {
        let script = self.clone();
        availability
            .check_with(move |answer: ProbeAnswer| async move {
                let n = script.runs.fetch_add(1, Ordering::SeqCst) + 1;
                let now = script.running.fetch_add(1, Ordering::SeqCst) + 1;
                script.most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(script.hold).await;
                let ok = script.answers.lock().expect("script").pop();
                script.running.fetch_sub(1, Ordering::SeqCst);
                let answered = match ok {
                    Some(true) => Ok(()),
                    Some(false) => Err(refused(n)),
                    None => Err(Refusal::Step("the script ran dry".into())),
                };
                let _ = answer.send(answered);
            })
            .await
    }

    /// `self.check` after `delay`, so callers queue in a known order.
    async fn check_after(
        &self,
        availability: &'static Availability,
        delay: u64,
    ) -> Result<(), Refusal> {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        self.check(availability).await
    }
}

/// R11a, kills "a refusal is kept" and "a success is not kept": refused,
/// then probed again and available, then available with no third probe.
#[cfg(tp2)]
#[tokio::test(start_paused = true)]
async fn r11a_a_success_is_kept_and_a_refusal_is_not() {
    let availability = fresh();
    let script = Script::new(&[false, true], Duration::ZERO);
    assert_eq!(script.check(availability).await, Err(refused(1)));
    assert_eq!(script.check(availability).await, Ok(()));
    assert_eq!(script.runs(), 2);
    let third = script.check(availability).await;
    assert_eq!(script.runs(), 2, "a kept success probed again");
    assert_eq!(third, Ok(()));
}

/// R11b, kills "callers probe at once" and "a queued caller ignores the
/// success it waited for": while probe 1 runs, two callers queue; one probe
/// runs at a time, in caller order; once one succeeds, the next caller in
/// the queue is answered without a probe.
#[cfg(tp2)]
#[tokio::test(start_paused = true)]
async fn r11b_one_probe_runs_at_a_time() {
    let availability = fresh();
    let script = Script::new(&[false, false, false], Duration::from_secs(1));
    let (one, two, three) = tokio::join!(
        script.check_after(availability, 0),
        script.check_after(availability, 10),
        script.check_after(availability, 20),
    );
    assert_eq!(
        (one, two, three),
        (Err(refused(1)), Err(refused(2)), Err(refused(3)))
    );
    assert_eq!(script.most.load(Ordering::SeqCst), 1, "probes overlapped");

    let availability = fresh();
    let script = Script::new(&[false, true], Duration::from_secs(1));
    let (one, two, three) = tokio::join!(
        script.check_after(availability, 0),
        script.check_after(availability, 10),
        script.check_after(availability, 20),
    );
    assert_eq!((one, two, three), (Err(refused(1)), Ok(()), Ok(())));
    assert_eq!(script.runs(), 2, "a queued caller probed after a success");
}

/// R11d, kills "a caller waits past the deadline for the lock" and "the lock
/// is released before the probe's cleanup": probe 1 never answers and ends
/// 2 s after its deadline. Caller 1 is refused at exactly 10 s; a caller
/// queued from 1 s is refused at exactly 11 s without probing; a call made
/// at 11 s starts probe 2 only at 12 s.
#[cfg(tp2)]
#[tokio::test(start_paused = true)]
async fn r11d_every_caller_answers_within_the_deadline() {
    use tokio::time::Instant;
    let availability = fresh();
    let begun = Instant::now();
    let starts: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let check = |delay: u64| {
        let starts = Arc::clone(&starts);
        async move {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            let answer = availability
                .check_with(move |answer: ProbeAnswer| async move {
                    starts.lock().expect("starts").push(begun.elapsed());
                    // Never answers; its cleanup ends 2 s past the deadline.
                    tokio::time::sleep(Duration::from_secs(12)).await;
                    drop(answer);
                })
                .await;
            (answer, begun.elapsed())
        }
    };
    let unanswered = super::probe_unanswered();
    let (one, queued, late) = tokio::join!(check(0), check(1), check(11));
    assert_eq!(one, (Err(unanswered.clone()), Duration::from_secs(10)));
    assert_eq!(queued, (Err(unanswered.clone()), Duration::from_secs(11)));
    assert_eq!(late.0, Err(unanswered));
    let starts = starts.lock().expect("starts").clone();
    assert_eq!(starts, [Duration::ZERO, Duration::from_secs(12)]);
}

/// Kills "a kept success answers for paths it never saw": with the temporary
/// folder protected, no home has a place, so the host refuses without a probe
/// though an earlier one succeeded; without it, the kept success answers.
#[cfg(tp2)]
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_kept_success_still_looks_at_the_paths() {
    let on = fresh();
    on.available.store(true, Ordering::Release);
    let gateway = || Err(refused(1));
    assert_eq!(super::ask(on, gateway, Vec::new()).await, Ok(()));
    let asked = super::ask(on, gateway, vec![std::env::temp_dir()]).await;
    let text = asked.expect_err("no place for a home").to_string();
    assert!(text.contains("placing the preview's home"), "{text}");
}

/// R11g, kills "availability answers something other than its probe's
/// answer" (the closure's send): asked with the gateway binary the sandbox
/// rows use, a capable host is available where the sandbox is required (CI),
/// elsewhere the answer is a direct probe's, and a system without a sandbox
/// answers `Unsupported`.
#[cfg(tp2)]
#[tokio::test]
async fn r11g_availability_answers_its_probe() {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        // The stub refuses before it uses the binary: no fixture.
        let gateway = || Ok(std::path::PathBuf::from("/no-gateway"));
        let asked = super::ask(fresh(), gateway, Vec::new()).await;
        assert_eq!(asked, Err(super::Refusal::Unsupported));
        return;
    }
    let required = std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_some();
    let bin = std::env::var_os("PREVIEW_SANDBOX_GATEWAY_BIN")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_file());
    let Some(bin) = bin else {
        assert!(
            !required,
            "the sandbox is required here but PREVIEW_SANDBOX_GATEWAY_BIN names no gateway binary"
        );
        eprintln!("skipped: PREVIEW_SANDBOX_GATEWAY_BIN names no gateway binary");
        return;
    };
    let given = bin.clone();
    let asked = super::ask(fresh(), move || Ok(given), Vec::new()).await;
    if required {
        assert_eq!(asked, Ok(()));
    } else {
        assert_eq!(asked, super::os::probe(&bin, &[]).await);
    }
}
