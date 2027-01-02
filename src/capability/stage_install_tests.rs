// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A reload commits only against the lock it built under: a lock that changes
//! after the reload read it makes the install discard what it built (rows P1,
//! P5, P12 and the named limit of the stage-and-install design).
//!
//! Each row holds one reload at a step with the operation gate, edits the lock
//! file there, then lets it go. Nothing here depends on how the discard is
//! reported to the caller: the rows read the catalogue and the lock state.

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::Duration;

use tempfile::TempDir;

use super::lock_place::{Observed, lock_path};
#[cfg(unix)]
use super::lock_place_tests::project;
use super::lock_place_tests::{config_dir, lock_text};
use super::op_gate::{self, Gate, Step};
use super::{CapabilityBackend, CapabilityExecutor};

/// A minimal capability file.
pub(super) fn tiny(name: &str) -> String {
    [
        format!("name: {name}"),
        "description: d".to_owned(),
        "providers:".to_owned(),
        "  primary:".to_owned(),
        "    service: rest".to_owned(),
        "    config:".to_owned(),
        "      base_url: https://api.invalid".to_owned(),
        "      path: /k".to_owned(),
    ]
    .join("\n")
        + "\n"
}

struct Fixture {
    _config_dir: TempDir,
    root: TempDir,
    config: std::path::PathBuf,
    backend: Arc<CapabilityBackend>,
}

fn fixture(files: &[&str]) -> Fixture {
    let (config_dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    for name in files {
        std::fs::write(root.path().join(format!("{name}.yaml")), tiny(name)).unwrap();
    }
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.clone());
    backend.register_directories(&[root.path().to_str().unwrap().to_owned()]);
    Fixture {
        _config_dir: config_dir,
        root,
        config,
        backend: Arc::new(backend),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

/// One ungated reload, as a watcher tick or a later operation would run it.
fn reload(fix: &Fixture) {
    runtime()
        .block_on(fix.backend.reload())
        .expect("an ungated reload installs");
}

fn listed(fix: &Fixture) -> Vec<String> {
    let mut names: Vec<String> = fix
        .backend
        .list_capabilities()
        .into_iter()
        .map(|cap| cap.name)
        .collect();
    names.sort();
    names
}

fn wait(arrived: &Receiver<()>) {
    match arrived.recv_timeout(Duration::from_secs(30)) {
        Ok(()) => {}
        Err(RecvTimeoutError::Timeout) => panic!("hung past 30s"),
        Err(RecvTimeoutError::Disconnected) => panic!("the reload ended before the step"),
    }
}

/// Run one reload held at `step`; `edit` runs while it is held, then it is
/// released and joined. The reload polls on the spawned thread, which is the
/// thread that armed the gate. Whether the reload came back as an error, which
/// is how a discard is told to its caller.
fn reload_holding(fix: &Fixture, step: Step, edit: impl FnOnce()) -> bool {
    let (gate, arrived, release): (Gate, Receiver<()>, SyncSender<()>) = Gate::open(step);
    let backend = Arc::clone(&fix.backend);
    let held = std::thread::spawn(move || {
        op_gate::arm(vec![gate]);
        runtime().block_on(backend.reload()).is_err()
    });
    wait(&arrived);
    edit();
    release.send(()).expect("the reload is waiting");
    held.join().expect("the reload thread ends")
}

fn write_lock(config: &Path, text: &str) {
    std::fs::write(lock_path(config), text).unwrap();
}

/// P1 (PUB.1): the lock changes after the reload read it and before it
/// installs: what it built under the old lock is not exposed. The file it
/// admitted now shadows a name the new lock reserves.
#[test]
fn a_lock_edited_between_build_and_install_discards_the_build() {
    let fix = fixture(&["one"]);
    write_lock(&fix.config, &lock_text("y.yaml", "other"));
    let discarded = reload_holding(&fix, Step::Load, || {
        write_lock(&fix.config, &lock_text("x.yaml", "one"));
    });
    assert!(discarded, "the caller is told the reload installed nothing");
    assert_eq!(
        listed(&fix),
        Vec::<String>::new(),
        "a catalogue built under the old lock is not installed beside the new one"
    );
    reload(&fix);
    assert_eq!(listed(&fix), Vec::<String>::new(), "the next reload agrees");
}

/// PUB.2: a `ConfigMap` projection moved to a new generation between build and
/// install (the kubelet's swap of the `..data` link, which leaves the lock's own
/// path untouched) discards the build, as a plain edit does.
/// Knock-out: the install ignores the final look (`commit_lock(..).ok()?` in
/// `install_built` made to install whatever it answers); `one` is then served
/// under the generation that reserves its name for another file.
#[cfg(unix)]
#[test]
fn a_configmap_projection_swapped_between_build_and_install_discards_the_build() {
    let fix = fixture(&["one"]);
    let dir = fix.config.parent().unwrap().to_path_buf();
    project(&dir, "..2026_a", &lock_text("y.yaml", "other"));
    let discarded = reload_holding(&fix, Step::Load, || {
        project(&dir, "..2026_b", &lock_text("x.yaml", "one"));
    });
    assert!(discarded, "the caller is told the reload installed nothing");
    assert_eq!(
        listed(&fix),
        Vec::<String>::new(),
        "a catalogue built under the old generation is not installed under the new one"
    );
    reload(&fix);
    assert_eq!(listed(&fix), Vec::<String>::new(), "the next reload agrees");
}

/// The control for the row above: the same first generation, with nothing
/// swapped, admits `one`, so the swap row's empty catalogue is the discard's.
#[cfg(unix)]
#[test]
fn a_configmap_projection_that_stays_put_admits_its_file() {
    let fix = fixture(&["one"]);
    project(
        fix.config.parent().unwrap(),
        "..2026_a",
        &lock_text("y.yaml", "other"),
    );
    reload(&fix);
    assert_eq!(listed(&fix), ["one"], "the first generation admits `one`");
}

/// P12 (PUB.1): a reload that discards leaves the lock state as the last
/// commit left it, together with the catalogue. Its refresh at the start must
/// not have written the lock it read.
#[test]
fn a_discarded_reload_leaves_the_lock_state_and_the_catalogue_unchanged_together() {
    let fix = fixture(&["one"]);
    write_lock(&fix.config, &lock_text("y.yaml", "other"));
    reload(&fix);
    assert_eq!(listed(&fix), ["one"]);
    let committed: Observed = fix.backend.lock_observed();
    let committed_findings = fix.backend.lock_findings();

    write_lock(&fix.config, &lock_text("y.yaml", "three"));
    // A candidate that would change both the catalogue and the findings.
    std::fs::write(fix.root.path().join("two.yaml"), tiny("two")).unwrap();
    let discarded = reload_holding(&fix, Step::Load, || {
        write_lock(&fix.config, &lock_text("x.yaml", "one"));
    });
    assert!(discarded, "the caller is told the reload installed nothing");
    assert_eq!(listed(&fix), ["one"], "the catalogue is the last commit's");
    assert_eq!(
        fix.backend.lock_findings(),
        committed_findings,
        "the findings are the last commit's"
    );
    assert_eq!(
        fix.backend.lock_observed(),
        committed,
        "the lock state is the last commit's, not what a discarded reload read"
    );
}

/// P5 (PUB.1): a lock that stays corrupt is no change: the reload installs
/// under the last good lock it still holds (which holds back `held`), and
/// nothing is discarded.
#[test]
fn a_lock_that_stays_corrupt_does_not_discard_the_install() {
    let fix = fixture(&["one", "held"]);
    let good = lock_text("y.yaml", "held");
    write_lock(&fix.config, &good);
    reload(&fix);
    write_lock(&fix.config, &good[..good.len() / 2]);
    reload(&fix);
    std::fs::write(fix.root.path().join("two.yaml"), tiny("two")).unwrap();
    let discarded = reload_holding(&fix, Step::Load, || {
        write_lock(&fix.config, &good[..good.len() / 2]);
    });
    assert!(!discarded, "an unchanged corrupt lock is no change");
    assert_eq!(
        listed(&fix),
        ["one", "two"],
        "the unchanged corrupt lock installs under the sticky one, which still holds `held` back"
    );
}

/// P5 (PUB.1): a corrupt lock that becomes valid between the read and the
/// install is a change: the build is discarded, the catalogue stays as it was.
#[test]
fn a_corrupt_lock_that_becomes_valid_before_install_discards_the_build() {
    let fix = fixture(&["one"]);
    let good = lock_text("y.yaml", "other");
    write_lock(&fix.config, &good);
    reload(&fix);
    write_lock(&fix.config, &good[..good.len() / 2]);
    reload(&fix);
    std::fs::write(fix.root.path().join("two.yaml"), tiny("two")).unwrap();
    let discarded = reload_holding(&fix, Step::Load, || {
        write_lock(&fix.config, &lock_text("x.yaml", "two"));
    });
    assert!(discarded, "a corrupt lock that became valid is a change");
    assert_eq!(
        listed(&fix),
        ["one"],
        "the build that admitted `two` is not installed under a lock that reserves it"
    );
}

/// A concurrent refresh that commits the very lock the reload read is no
/// change: the disk is as the snapshot saw it and the lock in force is the one
/// it produced, so the install goes ahead.
#[test]
fn a_concurrent_refresh_to_the_lock_the_reload_read_does_not_discard_it() {
    let fix = fixture(&["one"]);
    write_lock(&fix.config, &lock_text("y.yaml", "other"));
    reload(&fix);
    write_lock(&fix.config, &lock_text("y.yaml", "three"));
    let discarded = reload_holding(&fix, Step::Load, || {
        runtime().block_on(fix.backend.refresh_lock());
    });
    assert!(!discarded, "the refresh committed what the reload had read");
    assert_eq!(listed(&fix), ["one"]);
}

/// The named limit: an edit after the final check, at the swap itself, is not
/// caught by that install, and the next reload serves what the new lock says.
#[test]
fn a_lock_edited_at_the_swap_is_picked_up_by_the_next_reload() {
    let fix = fixture(&["one"]);
    write_lock(&fix.config, &lock_text("y.yaml", "other"));
    let discarded = reload_holding(&fix, Step::Swap, || {
        write_lock(&fix.config, &lock_text("x.yaml", "one"));
    });
    assert!(!discarded, "an edit at the swap is past the final look");
    assert_eq!(listed(&fix), ["one"], "the swap in flight is not undone");
    reload(&fix);
    assert_eq!(
        listed(&fix),
        Vec::<String>::new(),
        "the next reload serves what the new lock approves"
    );
}

/// P12 (PUB.1): the rug-pull scan the watcher runs before a reload reads the
/// lock for its verdicts and writes none of it: only a reload's commit moves
/// the lock state, so a reload that is then discarded leaves it as it was.
#[test]
fn the_rug_pull_scan_does_not_write_the_lock_state() {
    let fix = fixture(&["one"]);
    write_lock(&fix.config, &lock_text("y.yaml", "other"));
    reload(&fix);
    let committed: Observed = fix.backend.lock_observed();
    write_lock(&fix.config, &lock_text("y.yaml", "three"));
    drop(runtime().block_on(fix.backend.detect_rug_pulls()));
    assert_eq!(
        fix.backend.lock_observed(),
        committed,
        "the scan judged by the new lock without writing it"
    );
}

/// Lock order: the catalogue lock first, then the lock state. A reload holds
/// the catalogue write lock and then writes the lock state; the web UI's
/// lock-state finding must not hold the state while it reads the catalogue, or
/// the two wait on each other. The reload is held inside the catalogue write
/// lock, before the state is taken; the UI call runs beside it, with no lock
/// file and a loaded capability (the case that reads the catalogue); then the
/// reload is released. Both must end inside the hang bound.
/// On the code before the fix this row's red is a timeout by nature: the UI
/// call holds the state and waits for the catalogue, the reload holds the
/// catalogue and waits for the state, and neither ends.
/// One line that makes it fail: `lock_state_finding` matching on
/// `self.lock.read().observed()` where it matches on `&self.lock_observed()`.
/// Not checked by deleting it: nothing is compiled here.
#[cfg(feature = "webui")]
#[test]
fn a_reload_and_the_web_ui_lock_check_do_not_wait_on_each_other() {
    let fix = fixture(&["one"]);
    reload(&fix);
    assert_eq!(listed(&fix), ["one"]);
    assert_eq!(fix.backend.lock_observed(), Observed::Missing);

    let (gate, arrived, release): (Gate, Receiver<()>, SyncSender<()>) = Gate::open(Step::Commit);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<&'static str>();
    let backend = Arc::clone(&fix.backend);
    let reload_done = done_tx.clone();
    let reloading = std::thread::spawn(move || {
        op_gate::arm(vec![gate]);
        let _ = runtime().block_on(backend.reload());
        let _ = reload_done.send("reload");
    });
    wait(&arrived);
    let backend = Arc::clone(&fix.backend);
    let asking = std::thread::spawn(move || {
        let _ = backend.held_lock_files();
        let _ = done_tx.send("ui");
    });
    // Gives the UI call time to reach the catalogue read it would block on;
    // nothing observable says it has.
    // timing: absence
    std::thread::sleep(Duration::from_secs(2));
    release.send(()).expect("the reload is waiting");

    for _ in 0..2 {
        done_rx
            .recv_timeout(crate::test_wait::HANG_BOUND)
            .expect("the reload and the UI call both end: neither waits on the other");
    }
    reloading.join().expect("the reload thread ends");
    asking.join().expect("the UI thread ends");
}
