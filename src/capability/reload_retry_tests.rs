// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A root that fails to open on a reload is read again for about 5 s before
//! the catalogue is published without it. Until then the catalogue already
//! published stays served; a root stopped at a reader bound is not read again;
//! a reload runs one retry span per run of incomplete installs, so any other
//! change in it waits at most that span's 5 s of pauses, plus its reads' time.
//!
//! Each reload runs on its own thread, on a current-thread runtime with a
//! paused clock: the clock moves only at the retry sleeps, so the time a
//! reload took is exactly the wait it added. Every directory read is held at
//! the operation gate, which counts the reads and lets a row look at the
//! served catalogue, or change the disk, while a read waits.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use tempfile::TempDir;

use super::lock_place::lock_path;
use super::lock_place_tests::{config_dir, lock_text};
use super::op_gate::{self, Gate, Step};
use super::stage_install_tests::tiny;
use super::{CapabilityBackend, CapabilityExecutor};

/// The whole retry span: the sum of the sleeps between reads.
const SPAN: Duration = Duration::from_secs(5);

/// Two roots, `a` serving `a1` and `b` serving `b1`, under one temporary
/// parent that also holds the place `b` is moved to while it is unopenable.
struct Fixture {
    _config_dir: TempDir,
    roots: TempDir,
    config: PathBuf,
    backend: Arc<CapabilityBackend>,
}

impl Fixture {
    fn root(&self, name: &str) -> PathBuf {
        self.roots.path().join(name)
    }

    /// Root `b` no longer opens: its configured path is gone.
    fn hide_b(&self) {
        std::fs::rename(self.root("b"), self.root("b-away")).unwrap();
    }

    fn restore_b(&self) {
        std::fs::rename(self.root("b-away"), self.root("b")).unwrap();
    }

    fn write_lock(&self, text: &str) {
        std::fs::write(lock_path(&self.config), text).unwrap();
    }

    fn listed(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .backend
            .list_capabilities()
            .into_iter()
            .map(|cap| cap.name)
            .collect();
        names.sort();
        names
    }
}

/// A lock that approves nothing these roots hold and reserves no name they
/// serve: both `a1` and `b1` are served under it.
fn lock_serving_both() -> String {
    lock_text("y.yaml", "other")
}

/// A lock that reserves the name `a1` for another file, so `a1.yaml` is no
/// longer served: the change a row watches come into force.
fn lock_withdrawing_a1() -> String {
    lock_text("x.yaml", "a1")
}

/// Both roots readable, under a lock in force, and one complete catalogue
/// installed.
fn fixture() -> Fixture {
    let (config_dir, config) = config_dir();
    let roots = TempDir::new().unwrap();
    for (root, name) in [("a", "a1"), ("b", "b1")] {
        let dir = roots.path().join(root);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.yaml")), tiny(name)).unwrap();
    }
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.clone());
    backend.register_directories(&[
        roots.path().join("a").to_str().unwrap().to_owned(),
        roots.path().join("b").to_str().unwrap().to_owned(),
    ]);
    let fix = Fixture {
        _config_dir: config_dir,
        roots,
        config,
        backend: Arc::new(backend),
    };
    fix.write_lock(&lock_serving_both());
    let start = reload(&fix, |_| {});
    assert!(!start.refused, "the starting reload installs");
    assert_eq!(
        fix.listed(),
        ["a1", "b1"],
        "the starting catalogue is complete"
    );
    assert!(fix.backend.initial_scan_loaded_every_directory());
    fix
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a paused current-thread runtime")
}

/// What one reload did.
struct Reload {
    /// When each directory read came, on the paused clock, from the start of
    /// the reload: one entry per read, retries included.
    reads: Vec<Duration>,
    /// Paused-clock time the reload took.
    took: Duration,
    /// The reload came back as an error: nothing was installed.
    refused: bool,
    /// Catalogue writes the reload made: one per publish.
    writes: u64,
}

/// More reads than any row expects; a reload that reads more fails its row.
const GATES: usize = 12;

/// Run one reload with every directory read held at the operation gate.
/// `at` runs at each read, with its index from 0 in read order, while that
/// read waits; the read goes ahead once `at` returns. At every read the
/// catalogue in force must still be the one from before the reload: nothing
/// is published before the reads are done.
fn reload(fix: &Fixture, mut at: impl FnMut(usize)) -> Reload {
    let mut gates = Vec::with_capacity(GATES);
    let mut waits = Vec::with_capacity(GATES);
    for _ in 0..GATES {
        let (gate, arrived, release) = Gate::open(Step::Load);
        gates.push(gate);
        waits.push((arrived, release));
    }
    let backend = Arc::clone(&fix.backend);
    let before = fix.backend.catalogue_generation();
    let run = std::thread::spawn(move || {
        op_gate::arm_quiet(gates);
        paused().block_on(async move {
            let start = tokio::time::Instant::now();
            let refused = backend.reload().await.is_err();
            let reads: Vec<Duration> = op_gate::take_reached_at()
                .into_iter()
                .map(|reached| reached - start)
                .collect();
            (refused, start.elapsed(), reads)
        })
    });
    let mut count = 0;
    for (arrived, release) in &waits {
        match arrived.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => {
                assert_eq!(
                    fix.backend.catalogue_generation(),
                    before,
                    "nothing is published before read {count}"
                );
                at(count);
                count += 1;
                assert!(count < GATES, "a reload read more than any row expects");
                release.send(()).expect("the read is waiting");
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => panic!("a read hung past 30s"),
        }
    }
    let (refused, took, reads) = run.join().expect("the reload thread ends");
    assert_eq!(reads.len(), count, "every read reached a gate");
    Reload {
        reads,
        took,
        refused,
        writes: fix.backend.catalogue_generation() - before,
    }
}

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// The read times of a reload whose second root fails throughout: both roots
/// at the start, then the failing one after each sleep of the span.
fn whole_span_reads() -> Vec<Duration> {
    vec![ms(0), ms(0), ms(250), ms(1000), ms(2500), SPAN]
}

/// A lock that approves `a1.yaml` in root `a` by its digest, beside the
/// reserved entry the other rows use.
fn lock_approving_a1(fix: &Fixture) -> String {
    // Escaped as the lock writer escapes it: a Windows root's `\` must parse back.
    let root = crate::yaml::double_quoted(fix.root("a").to_str().unwrap());
    let digest = crate::hashing::sha256_hex(tiny("a1").as_bytes());
    format!("version: 1\nroots:\n  {root}:\n    \"a1.yaml\": {{sha256: \"{digest}\", name: a1}}\n")
}

/// Whether `a1.yaml`'s finding under the lock in force says it is approved.
fn a1_approved(fix: &Fixture) -> bool {
    fix.backend
        .lock_findings()
        .iter()
        .find(|found| found.name == "a1")
        .is_some_and(|found| found.verdict == super::verify::Verdict::Approved)
}

/// A root that fails once and then reads: the catalogue that was complete
/// stays served while it is read again, and one complete catalogue is
/// published, with the healthy root's new file in it.
#[test]
fn a_root_that_fails_once_then_reads_publishes_one_complete_catalogue() {
    let fix = fixture();
    std::fs::write(fix.root("a").join("a2.yaml"), tiny("a2")).unwrap();
    fix.hide_b();
    let run = reload(&fix, |read| {
        assert_eq!(
            fix.listed(),
            ["a1", "b1"],
            "the last complete catalogue is served at read {read}"
        );
        // Reads 0 and 1 are a and b; read 2 is b's first re-read.
        if read == 2 {
            fix.restore_b();
        }
    });
    assert!(!run.refused, "the reload installs");
    assert_eq!(
        run.reads,
        // limit-under-test (paused-clock): the clock moves only at the retry sleeps
        [ms(0), ms(0), ms(250)],
        "a, b, then b again 250 ms after it failed"
    );
    assert_eq!(
        run.took,
        ms(250),
        "published right after the read that healed"
    );
    assert_eq!(run.writes, 1, "one publish");
    assert_eq!(
        fix.listed(),
        ["a1", "a2", "b1"],
        "the one published catalogue is complete and current"
    );
    assert!(
        fix.backend.initial_scan_loaded_every_directory(),
        "the reload is not marked incomplete"
    );
    // That complete install made the span available to the next failure.
    fix.hide_b();
    assert_eq!(reload(&fix, |_| {}).reads, whole_span_reads());
}

/// Two roots that fail and recover at different re-reads: the span goes on
/// until no root is failing, then one complete catalogue is published.
#[test]
fn the_span_ends_once_every_failing_root_reads() {
    let fix = fixture();
    std::fs::rename(fix.root("a"), fix.root("a-away")).unwrap();
    fix.hide_b();
    let run = reload(&fix, |read| match read {
        // Read 2 is a's first re-read, read 4 is b's second.
        2 => std::fs::rename(fix.root("a-away"), fix.root("a")).unwrap(),
        4 => fix.restore_b(),
        _ => {}
    });
    assert_eq!(
        run.reads,
        // limit-under-test (paused-clock): the clock moves only at the retry sleeps
        [ms(0), ms(0), ms(250), ms(250), ms(1000)],
        "both read again after the first sleep, only b after the second"
    );
    assert_eq!(run.writes, 1, "one publish");
    assert_eq!(fix.listed(), ["a1", "b1"], "the catalogue is complete");
}

/// A root that keeps failing: the partial catalogue is published after the
/// span and not before, and the reload is marked incomplete.
#[test]
fn a_root_that_keeps_failing_publishes_partial_after_the_span() {
    let fix = fixture();
    fix.hide_b();
    let run = reload(&fix, |read| {
        assert_eq!(
            fix.listed(),
            ["a1", "b1"],
            "nothing partial is published before the span ends (read {read})"
        );
    });
    assert!(!run.refused, "the reload installs");
    assert_eq!(
        run.reads,
        whole_span_reads(),
        "b is read again after each sleep, the last at the end of the span"
    );
    assert_eq!(run.took, SPAN, "published at the end of the span");
    assert_eq!(run.writes, 1, "one publish");
    assert_eq!(
        fix.listed(),
        ["a1"],
        "published without the root, as before"
    );
    assert!(
        !fix.backend.initial_scan_loaded_every_directory(),
        "the reload is marked incomplete, so the stale check retries it"
    );
}

/// An approval removed in the same reload as a failing root is in force at
/// the end of the span, not before; the next reload with the root still
/// failing runs no second span, so its change waits no added time at all.
#[test]
fn an_approval_removal_is_in_force_after_at_most_the_span() {
    let fix = fixture();
    fix.write_lock(&lock_approving_a1(&fix));
    assert_eq!(
        reload(&fix, |_| {}).writes,
        1,
        "the approving lock installs"
    );
    assert!(
        a1_approved(&fix),
        "a1 approved: {:?}",
        fix.backend.lock_findings()
    );
    fix.hide_b();
    fix.write_lock(&lock_serving_both());
    let first = reload(&fix, |read| {
        assert!(
            a1_approved(&fix),
            "the approval stands until the publish (read {read})"
        );
    });
    assert!(!first.refused, "the reload installs");
    assert_eq!(first.reads, whole_span_reads(), "one span");
    assert_eq!(first.took, SPAN, "the removal waited the span and no more");
    assert_eq!(first.writes, 1, "one publish");
    assert!(!a1_approved(&fix), "the removed approval is gone");
    assert_eq!(
        fix.listed(),
        ["a1"],
        "a1 is still served, now unapproved; b is published without"
    );

    fix.write_lock(&lock_withdrawing_a1());
    let second = reload(&fix, |_| {});
    assert!(!second.refused, "the reload installs");
    assert_eq!(
        second.reads,
        [ms(0), ms(0)],
        "the span is used: b is not read again"
    );
    assert_eq!(second.took, Duration::ZERO, "no added wait");
    assert_eq!(
        fix.listed(),
        Vec::<String>::new(),
        "the change is in force at once"
    );
}

/// A reload whose lock changes during the span is discarded, and the span it
/// started is still used, even though its last build was complete: the reload
/// that follows runs none, with a different root failing in it.
#[test]
fn a_reload_discarded_during_the_span_still_uses_it() {
    let fix = fixture();
    fix.hide_b();
    let first = reload(&fix, |read| {
        // b's first re-read: b heals, so the build is complete, and the lock
        // changes, so its install is discarded.
        if read == 2 {
            fix.restore_b();
            fix.write_lock(&lock_withdrawing_a1());
        }
    });
    assert!(
        first.refused,
        "the lock changed while it was read: discarded"
    );
    assert_eq!(first.writes, 0, "a discarded reload installs nothing");
    assert_eq!(fix.listed(), ["a1", "b1"], "the old catalogue stays served");

    std::fs::rename(fix.root("a"), fix.root("a-away")).unwrap();
    let second = reload(&fix, |_| {});
    assert!(!second.refused, "the reload installs");
    assert_eq!(second.reads, [ms(0), ms(0)], "no span: a is not read again");
    assert_eq!(second.took, Duration::ZERO, "no added wait");
    assert_eq!(fix.listed(), ["b1"], "the lock change is in force");
}

/// Nest `a1` past the walk's depth bound of 16 levels below root `a`.
fn bound_root_a(fix: &Fixture) {
    let mut deep = fix.root("a");
    for level in 0..18 {
        deep.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("deep.yaml"), tiny("deep")).unwrap();
}

/// A root stopped at a reader bound is not read again: alone it publishes
/// partial at once, as before, and beside a failing root only the failing
/// one is read again.
#[test]
fn a_root_stopped_at_a_reader_bound_is_not_read_again() {
    let fix = fixture();
    bound_root_a(&fix);
    let run = reload(&fix, |_| {});
    assert!(!run.refused, "the reload installs");
    assert_eq!(run.reads, [ms(0), ms(0)], "each root is read once");
    assert!(
        !fix.backend.initial_scan_loaded_every_directory(),
        "the bounded root leaves the reload incomplete"
    );

    // The same backend: the bound-only reload used no span, so this one has it.
    fix.hide_b();
    let mixed = reload(&fix, |read| {
        // b's first re-read: b heals, with a new file in it.
        if read == 2 {
            std::fs::write(fix.root("b-away").join("b2.yaml"), tiny("b2")).unwrap();
            fix.restore_b();
        }
    });
    assert_eq!(
        mixed.reads,
        // limit-under-test (paused-clock): the clock moves only at the retry sleeps
        [ms(0), ms(0), ms(250)],
        "b is read again once and a never"
    );
    assert!(
        fix.listed().contains(&"b2".to_owned()),
        "b's re-read is served"
    );
    assert!(
        !fix.backend.initial_scan_loaded_every_directory(),
        "the bound still leaves the install incomplete"
    );
    fix.hide_b();
    assert_eq!(
        reload(&fix, |_| {}).took,
        Duration::ZERO,
        "b healed in the span but the install was partial: the span stays used"
    );
}

/// The span is used once per run of incomplete installs: a complete install
/// makes it available again, and an install left partial by a reader bound
/// does not.
#[test]
fn only_a_complete_install_makes_the_span_available_again() {
    let fix = fixture();
    fix.hide_b();
    assert_eq!(reload(&fix, |_| {}).took, SPAN, "the first failure spans");
    fix.restore_b();
    bound_root_a(&fix);
    let bounded = reload(&fix, |_| {});
    assert_eq!(bounded.reads, [ms(0), ms(0)], "both roots open");
    fix.hide_b();
    assert_eq!(
        reload(&fix, |_| {}).took,
        Duration::ZERO,
        "the bounded install was partial: the span is still used"
    );

    let fix = fixture();
    fix.hide_b();
    assert_eq!(reload(&fix, |_| {}).took, SPAN, "the first failure spans");
    fix.restore_b();
    let whole = reload(&fix, |_| {});
    assert_eq!(whole.took, Duration::ZERO, "a readable root needs no span");
    assert_eq!(fix.listed(), ["a1", "b1"], "the install is complete");
    fix.hide_b();
    assert_eq!(
        reload(&fix, |_| {}).reads,
        whole_span_reads(),
        "a new failure after a complete install spans again"
    );
}
