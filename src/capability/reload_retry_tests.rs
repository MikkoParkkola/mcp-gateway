// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A root that fails to open on a reload is read again for about 5 s before
//! the catalogue is published without it. Until then the last complete
//! catalogue stays served; a root stopped at a reader bound is not read again;
//! a reload runs one retry span per run of incomplete installs, so any other
//! change in it waits at most that span.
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
    /// Directory reads, retries included.
    reads: usize,
    /// Paused-clock time the reload took: the wait its retries added.
    took: Duration,
    /// The reload came back as an error: nothing was installed.
    refused: bool,
}

/// Run one reload with every directory read held at the operation gate.
/// `at` runs at each read, with its index from 0 in read order, while that
/// read waits; the read goes ahead once `at` returns.
fn reload(fix: &Fixture, mut at: impl FnMut(usize)) -> Reload {
    // More than any row reads; the gates left over are dropped with the
    // reload's thread, which ends the count.
    const GATES: usize = 12;
    let mut gates = Vec::with_capacity(GATES);
    let mut waits = Vec::with_capacity(GATES);
    for _ in 0..GATES {
        let (gate, arrived, release) = Gate::open(Step::Load);
        gates.push(gate);
        waits.push((arrived, release));
    }
    let backend = Arc::clone(&fix.backend);
    let run = std::thread::spawn(move || {
        op_gate::arm(gates);
        paused().block_on(async move {
            let start = tokio::time::Instant::now();
            let refused = backend.reload().await.is_err();
            (refused, start.elapsed())
        })
    });
    let mut reads = 0;
    for (arrived, release) in &waits {
        match arrived.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => {
                at(reads);
                reads += 1;
                release.send(()).expect("the read is waiting");
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => panic!("a read hung past 30s"),
        }
    }
    let (refused, took) = run.join().expect("the reload thread ends");
    Reload {
        reads,
        took,
        refused,
    }
}

/// A root that fails once and then reads: the catalogue that was complete
/// stays served while it is read again, and one complete catalogue is
/// published, never a partial one first.
#[test]
fn a_root_that_fails_once_then_reads_publishes_one_complete_catalogue() {
    let fix = fixture();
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
    assert_eq!(run.reads, 3, "a, b, and b once more");
    assert_eq!(
        run.took,
        // limit-under-test (paused-clock): the clock moves only at the retry sleeps
        Duration::from_millis(250),
        "the first re-read comes 250 ms after the failure"
    );
    assert_eq!(
        fix.listed(),
        ["a1", "b1"],
        "the published catalogue is complete"
    );
    assert!(
        fix.backend.initial_scan_loaded_every_directory(),
        "the reload is not marked incomplete"
    );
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
    assert_eq!(run.reads, 6, "a, b, and four re-reads of b");
    assert_eq!(
        run.took, SPAN,
        "the re-reads are spread over the whole span"
    );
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

/// A lock change in the same reload as a failing root is in force once the
/// span's sleeps are over; the next reload with the root still failing runs no
/// second span, so the next change waits no added time at all.
#[test]
fn a_lock_change_is_in_force_after_at_most_the_span() {
    let fix = fixture();
    fix.hide_b();
    fix.write_lock(&lock_withdrawing_a1());
    let first = reload(&fix, |_| {});
    assert!(!first.refused, "the reload installs");
    assert_eq!(first.took, SPAN, "one span of added wait");
    assert_eq!(
        fix.listed(),
        Vec::<String>::new(),
        "the withdrawn name is not served"
    );

    fix.write_lock(&lock_serving_both());
    let second = reload(&fix, |_| {});
    assert!(!second.refused, "the reload installs");
    assert_eq!(second.reads, 2, "the span is used: b is not read again");
    assert_eq!(second.took, Duration::ZERO, "no added wait");
    assert_eq!(fix.listed(), ["a1"], "the change is in force at once");
}

/// A reload whose lock changes during the span is discarded, and the span it
/// started is still used: the reload that follows runs none, whichever root
/// fails in it.
#[test]
fn a_reload_discarded_during_the_span_still_uses_it() {
    let fix = fixture();
    fix.hide_b();
    let first = reload(&fix, |read| {
        if read == 2 {
            fix.write_lock(&lock_withdrawing_a1());
        }
    });
    assert!(
        first.refused,
        "the lock changed while it was read: discarded"
    );
    assert_eq!(
        fix.listed(),
        ["a1", "b1"],
        "a discarded reload installs nothing"
    );

    let second = reload(&fix, |_| {});
    assert!(!second.refused, "the reload installs");
    assert_eq!(second.reads, 2, "no span: b is not read again");
    assert_eq!(second.took, Duration::ZERO, "no added wait");
    assert_eq!(
        fix.listed(),
        Vec::<String>::new(),
        "the lock change is in force"
    );
}

/// A root stopped at a reader bound is not read again: it publishes partial
/// at once, as before.
#[test]
fn a_root_stopped_at_a_reader_bound_is_not_read_again() {
    let fix = fixture();
    // Past the walk's depth bound of 16 levels below the root.
    let mut deep = fix.root("a");
    for level in 0..18 {
        deep.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("deep.yaml"), tiny("deep")).unwrap();
    let run = reload(&fix, |_| {});
    assert!(!run.refused, "the reload installs");
    assert_eq!(run.reads, 2, "each root is read once");
    assert_eq!(run.took, Duration::ZERO, "no added wait");
    assert!(
        !fix.backend.initial_scan_loaded_every_directory(),
        "the bounded root leaves the reload incomplete"
    );
}

/// The span is used once per run of incomplete installs: a complete install
/// makes it available again.
#[test]
fn a_complete_install_makes_the_span_available_again() {
    let fix = fixture();
    fix.hide_b();
    assert_eq!(reload(&fix, |_| {}).took, SPAN, "the first failure spans");
    fix.restore_b();
    let whole = reload(&fix, |_| {});
    assert_eq!(whole.took, Duration::ZERO, "a readable root needs no span");
    assert_eq!(fix.listed(), ["a1", "b1"], "the install is complete");
    fix.hide_b();
    assert_eq!(
        reload(&fix, |_| {}).took,
        SPAN,
        "a new failure after a complete install spans again"
    );
}
