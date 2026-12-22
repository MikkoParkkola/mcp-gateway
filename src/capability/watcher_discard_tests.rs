// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A reload the install discards because the lock changed while it was built is
//! followed by another one, through the real watcher loop: by the stale tick
//! when stale checking is on, by the lock's own file event when it is off. A
//! child of `watcher_tests`, so it shares that module's helpers and imports.

use super::*;
use crate::capability::lock_place::lock_path;
use crate::capability::lock_place_tests::{config_dir, lock_text};
use crate::capability::op_gate::{self, Gate, Step};

/// A backend over one capability file `one` that a lock reserving the name
/// `one` for another path would hold back, and a first lock that does not.
fn backend_holding_one(config: &std::path::Path, root: &std::path::Path) -> Arc<CapabilityBackend> {
    std::fs::write(root.join("one.yaml"), cap_yaml("one", "d")).unwrap();
    std::fs::write(lock_path(config), lock_text("y.yaml", "other")).unwrap();
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.to_path_buf());
    backend.register_directories(&[root.to_str().unwrap().to_owned()]);
    Arc::new(backend)
}

/// The real watcher loop over `backend`, with stale checking every
/// `stale_check` (`None` is off: no stale tick runs, so only a file event can
/// start a reload). The debounce is a second, so an event sent while a reload
/// is held is still younger than that when the reload ends. The counter is the
/// number of reloads that finished successfully (the changes callback runs on
/// success only).
fn spawn_watcher(
    backend: &Arc<CapabilityBackend>,
    stale_check: Option<std::time::Duration>,
) -> (
    mpsc::Sender<()>,
    broadcast::Sender<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let (event_tx, event_rx) = mpsc::channel(100);
    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let succeeded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&succeeded);
    let changes: CatalogueChanged = Arc::new(move |_name: &str| {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    let tuning = ReloadTuning {
        stale_check,
        debounce: std::time::Duration::from_secs(1),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(
        Arc::clone(backend),
        event_rx,
        shutdown_rx,
        Some(changes),
        tuning,
    );
    (event_tx, shutdown_tx, succeeded)
}

/// Hold the watcher's first reload at its load (this thread armed the gate, and
/// the loop polls on it), edit the lock to one that reserves `one` from a
/// second thread, and send the lock's file event during the hold when `event`.
fn hold_first_reload_and_edit_lock(
    config: &std::path::Path,
    event_tx: &mpsc::Sender<()>,
    event: bool,
) -> std::thread::JoinHandle<()> {
    let (gate, arrived, release) = Gate::open(Step::Load);
    op_gate::arm(vec![gate]);
    let (config, event_tx) = (config.to_path_buf(), event_tx.clone());
    std::thread::spawn(move || {
        arrived
            .recv_timeout(crate::test_wait::HANG_BOUND)
            .expect("the first reload reached its load");
        std::fs::write(lock_path(&config), lock_text("x.yaml", "one")).unwrap();
        if event {
            // The lock's own file event, delivered while R1 is held.
            event_tx.try_send(()).expect("the event is queued");
        }
        release.send(()).expect("the reload is waiting");
    })
}

/// MIK-11353.PUB.1, stale checking ON: the watcher's reload is discarded by a
/// lock edit that sends no file event at all. The loop reaps it as a failed
/// reload, the next stale tick queues the heal, and a second reload installs
/// what the new lock approves. Nothing in the row calls the backend by hand.
/// One line that makes it fail: the disk check in `commit_lock` (without
/// it the first reload installs `one`, and the stale check heals it later, so
/// two reloads succeed, not one). Not checked by deleting it: nothing is
/// compiled here.
#[tokio::test(flavor = "current_thread")]
async fn a_discarded_watcher_reload_is_retried_by_the_stale_tick() {
    let (_config_dir, config) = config_dir();
    let root = tempfile::tempdir().expect("a tempdir for caps");
    let backend = backend_holding_one(&config, root.path());
    let (event_tx, _shutdown_tx, succeeded) =
        spawn_watcher(&backend, Some(std::time::Duration::from_secs(1)));
    let editor = hold_first_reload_and_edit_lock(&config, &event_tx, false);
    // The first event, for the file as it was: starts R1 after the debounce.
    event_tx.try_send(()).expect("the first event is queued");

    assert!(
        eventually(crate::test_wait::HANG_BOUND, || {
            succeeded.load(Ordering::SeqCst) >= 1 && backend.list_capabilities().is_empty()
        })
        .await,
        "the stale tick retries the discarded reload and it installs the new lock's catalogue"
    );
    editor.join().expect("the editor ends");
    assert_eq!(
        succeeded.load(Ordering::SeqCst),
        1,
        "the discarded reload did not count as a success; one reload followed it"
    );
}

/// MIK-11353.PUB.1, stale checking OFF: the watcher's reload R1 is in flight
/// when the lock is edited, and the edit's file event arrives while R1 is held.
/// R1 discards; the event is kept, and a second reload installs what the new
/// lock approves, with no further event and no stale tick.
/// One line that makes it fail: the disk check in `commit_lock` (without
/// it R1 installs `one` and a second reload follows, so two succeed). If the
/// loop dropped an event that arrives while a reload is in flight, no second
/// reload would follow and the row would fail by its wait. Not checked by
/// deleting it: nothing is compiled here.
#[tokio::test(flavor = "current_thread")]
async fn a_discarded_watcher_reload_is_followed_by_another_with_stale_checking_off() {
    let (_config_dir, config) = config_dir();
    let root = tempfile::tempdir().expect("a tempdir for caps");
    let backend = backend_holding_one(&config, root.path());
    let (event_tx, _shutdown_tx, succeeded) = spawn_watcher(&backend, None);
    let editor = hold_first_reload_and_edit_lock(&config, &event_tx, true);
    event_tx.try_send(()).expect("the first event is queued");

    assert!(
        eventually(crate::test_wait::HANG_BOUND, || {
            succeeded.load(Ordering::SeqCst) >= 1 && backend.list_capabilities().is_empty()
        })
        .await,
        "a second reload finishes and installs what the new lock approves, from the kept event"
    );
    editor.join().expect("the editor ends");
    assert_eq!(
        succeeded.load(Ordering::SeqCst),
        1,
        "the discarded reload did not count as a success; one reload followed it"
    );
}

/// The mirror, stale checking still off: the reload that is discarded is a
/// direct call, not the watcher's. Its caller gets the error. The lock edit's
/// file event reaches the watcher, which reloads and installs the new lock's
/// catalogue: the lock's own event is what retries a direct caller's discard.
/// One line that makes it fail: the disk check in `commit_lock`. Not
/// checked by deleting it: nothing is compiled here.
#[tokio::test(flavor = "current_thread")]
async fn a_discarded_direct_reload_is_retried_by_the_locks_own_event() {
    let (_config_dir, config) = config_dir();
    let root = tempfile::tempdir().expect("a tempdir for caps");
    let backend = backend_holding_one(&config, root.path());
    let (event_tx, _shutdown_tx, succeeded) = spawn_watcher(&backend, None);

    // The direct reload runs on a thread of its own, so the gate it is held at
    // does not hold the watcher's runtime.
    let (gate, arrived, release) = Gate::open(Step::Load);
    let direct = {
        let backend = Arc::clone(&backend);
        std::thread::spawn(move || {
            op_gate::arm(vec![gate]);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime")
                .block_on(backend.reload())
                .is_err()
        })
    };
    arrived
        .recv_timeout(crate::test_wait::HANG_BOUND)
        .expect("the direct reload reached its load");
    std::fs::write(lock_path(&config), lock_text("x.yaml", "one")).unwrap();
    event_tx.try_send(()).expect("the lock's event is queued");
    release.send(()).expect("the reload is waiting");

    assert!(
        direct.join().expect("the direct reload thread ends"),
        "the direct caller is told the reload installed nothing"
    );
    assert!(
        eventually(crate::test_wait::HANG_BOUND, || {
            succeeded.load(Ordering::SeqCst) >= 1 && backend.list_capabilities().is_empty()
        })
        .await,
        "the watcher reloads on the lock's event and installs the new lock's catalogue"
    );
}

/// A reload the install discards marks no changed file: it read an edited
/// file and found it refused by the lock it began with, but the lock changed
/// while it was built, so nothing it found is kept. (A guard: it fails if a
/// load marks its findings before the commit.)
#[tokio::test(flavor = "current_thread")]
async fn a_discarded_reload_marks_no_changed_file() {
    let (_config_dir, config) = config_dir();
    let root = tempfile::tempdir().expect("a tempdir for caps");
    let root_text = root.path().to_str().expect("utf-8 root").to_owned();
    let lock_for = |bytes: &str| {
        format!(
            "version: 1\nroots:\n  {}:\n    \"one.yaml\": {{sha256: \"{}\", name: one}}\n",
            crate::yaml::double_quoted(&root_text),
            crate::hashing::sha256_hex(bytes.as_bytes()),
        )
    };
    let approved = cap_yaml("one", "approved");
    std::fs::write(root.path().join("one.yaml"), &approved).unwrap();
    std::fs::write(lock_path(&config), lock_for(&approved)).unwrap();
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(config.clone());
    backend.register_directories(std::slice::from_ref(&root_text));
    let backend = Arc::new(backend);

    let (gate, arrived, release) = Gate::open(Step::Load);
    let direct = {
        let backend = Arc::clone(&backend);
        std::thread::spawn(move || {
            op_gate::arm(vec![gate]);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime")
                .block_on(backend.reload())
                .err()
                .map(|error| error.to_string())
        })
    };
    arrived
        .recv_timeout(crate::test_wait::HANG_BOUND)
        .expect("the direct reload reached its load");
    std::fs::write(root.path().join("one.yaml"), cap_yaml("one", "edited")).unwrap();
    std::fs::write(lock_path(&config), lock_for(&cap_yaml("one", "edited"))).unwrap();
    release.send(()).expect("the reload is waiting");

    let error = direct.join().expect("the direct reload thread ends");
    assert!(
        error.is_some_and(|text| text.contains("lock changed")),
        "the install was discarded because the lock changed"
    );
    assert!(
        backend.rug_pull_records().is_empty(),
        "a discarded reload recorded nothing"
    );
}

/// A load's record names the digest of the lock entry that judged its file,
/// whatever lock is in force when the findings are stored: here none is, as
/// after a lock moved, and the record is still made, with the judging digest.
#[test]
fn a_loads_record_carries_the_digest_of_the_entry_that_judged_it() {
    use crate::capability::verify::{Admission, Finding, Verdict};
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()));
    let judged_by = crate::hashing::sha256_hex(b"the entry of the first lock");
    let seen = crate::hashing::sha256_hex(b"the file as edited");
    let finding = Finding {
        root: "/r".to_owned(),
        relative: "a.yaml".to_owned(),
        path: "/r/a.yaml".to_owned(),
        digest: seen.clone(),
        expected: judged_by.clone(),
        name: "a".to_owned(),
        verdict: Verdict::Mismatch,
        admission: Admission::Rejected("changed since approval".to_owned()),
    };
    backend.store_findings(Some("/r"), vec![finding]);
    let records = backend.rug_pull_records();
    assert_eq!(records.len(), 1, "the load recorded its mismatch");
    assert_eq!(
        (records[0].expected.clone(), records[0].actual.clone()),
        (judged_by, seen)
    );
}
