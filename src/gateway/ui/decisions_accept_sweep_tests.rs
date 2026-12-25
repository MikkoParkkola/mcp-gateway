// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Once an accept answers, nothing the lock now in force refuses is served,
//! whatever became of the reload, and nothing it still admits was taken away.

use super::accept::{APPROVER, lock_text};
use super::changed::{accepted, dropped_mid_write, gated_over, panicking_on_commit};
use super::lock::{Bench, CHANGED, NEW, accept, cap, first_of, of_kind};
use super::*;
use crate::capability::op_gate::{self, Gate, Step};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

/// A capability that takes one string `q` and nothing else, so a probe with
/// an unknown argument is turned away by the capability, not sent anywhere.
fn strict(name: &str, description: &str) -> String {
    let schema = "schema: {input: {type: object, properties: {q: {type: string}}}}\n";
    format!("{}{schema}", cap(name, description))
}

/// True when calling `name` gets past the catalogue: any answer other than
/// "Capability not found" means a definition by that name is served.
async fn served(bench: &Bench, name: &str) -> bool {
    let probe = serde_json::json!({ "not_a_declared_argument": true });
    let outcome = bench.backend.call_tool(name, probe).await;
    let missing = |e: crate::Error| !e.to_string().contains("Capability not found");
    outcome.map_or_else(missing, |_| true)
}

/// [`served`], asked from inside a hold on the row's runtime thread: run on a
/// scoped thread with a runtime of its own.
fn served_now(bench: &Bench, name: &str) -> bool {
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| runtime().block_on(served(bench, name)));
        asking.join().expect("the call returns")
    })
}

/// `s.yaml` approved and served as `served` (plus `extra`), then edited on
/// disk and scanned: the change is recorded, the approved bytes still answer.
/// Returns the bench and the changed item.
async fn edited(extra: &[(&str, String)], listed: &[(&str, &str)]) -> (Bench, Value) {
    let mut files = vec![("s.yaml", strict("served", "the reviewed text"))];
    files.extend(extra.iter().cloned());
    let mut lock = vec![("s.yaml", "served")];
    lock.extend(listed.iter().copied());
    let bench = Bench::start(&files, &lock).await;
    edit_and_scan(&bench, &strict("served", "a later edit")).await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    (bench, item)
}

/// Write `text` over `s.yaml` and scan, so the change is recorded.
async fn edit_and_scan(bench: &Bench, text: &str) {
    std::fs::write(bench.file("s.yaml"), text).expect("the edit");
    bench.backend.detect_rug_pulls().await;
    assert!(served(bench, "served").await, "the reviewed bytes serve");
}

/// Accept `item` on a thread of its own whose reload stops before reading
/// the root; `meanwhile` runs during the stop. The accept's status and body.
fn accept_with_reload_held(
    bench: &Bench,
    item: &Value,
    meanwhile: impl FnOnce(),
) -> (StatusCode, Value) {
    accept_held_at(Step::Load, bench, item, meanwhile)
}

/// [`accept_with_reload_held`], with the reload stopped at `step`.
fn accept_held_at(
    step: Step,
    bench: &Bench,
    item: &Value,
    meanwhile: impl FnOnce(),
) -> (StatusCode, Value) {
    let (gate, arrived, release) = Gate::open(step);
    let id = item["id"].as_str().expect("an item id").to_owned();
    std::thread::scope(|scope| {
        let accepting = scope.spawn(|| {
            op_gate::arm_quiet(vec![gate]);
            runtime().block_on(bench.resolve_as(APPROVER, &id, &accept(item)))
        });
        if let Err(why) = arrived.recv_timeout(std::time::Duration::from_secs(30)) {
            // The accept ended, or hangs, before its reload: say what it answered.
            drop(release);
            let answer = accepting.join().expect("the accept returns");
            panic!("the reload never reached its step ({why}): {answer:?}");
        }
        meanwhile();
        release.send(()).expect("the reload still waits");
        accepting.join().expect("the accept returns")
    })
}

/// Touch the lock by hand, so a reload that read it earlier is discarded.
fn touch_lock(bench: &Bench) {
    let touched = format!("{}# a comment added by hand\n", lock_text(bench));
    std::fs::write(bench.cfg.path().join("capabilities.lock"), touched).expect("touched");
}

/// The lock is written and the reload is stopped before it reads anything:
/// the reviewed bytes the new entry replaces already answer nothing. Fails if
/// the sweep waits for the reload.
#[tokio::test(flavor = "multi_thread")]
async fn while_the_reload_waits_the_replaced_version_is_not_served() {
    let (bench, item) = edited(&[], &[]).await;
    let mut during = None;
    let (status, body) = accept_with_reload_held(&bench, &item, || {
        during = Some(served_now(&bench, "served"));
    });
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(during, Some(false), "not served while the reload waits");
}

/// The reload is discarded because the lock moved under it. The accept still
/// answers with nothing refused served: a real call of the replaced version
/// is not found. Fails with no sweep.
#[tokio::test(flavor = "multi_thread")]
async fn a_discarded_reload_leaves_the_replaced_version_unserved() {
    let (bench, item) = edited(&[], &[]).await;
    let (status, body) = accept_with_reload_held(&bench, &item, || touch_lock(&bench));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reloaded"], false, "{body}");
    assert!(!served(&bench, "served").await, "the old version is off");
    let off = body["off"].as_array().expect("an off list");
    let named = |path: &Value| path.as_str().is_some_and(|p| p.ends_with("s.yaml"));
    assert!(off.iter().any(named), "the answer names the file: {body}");
}

/// An ordinary reload is past its last look at the lock, about to swap in the
/// reviewed bytes it built under the old one, when an accept writes the new
/// lock. The accept waits for that swap and then turns off what it brought:
/// before its own reload has read anything, and after its answer, the replaced
/// version is not served. Fails if the accept does not wait: it then goes on
/// to its own reload while the other still has to swap. Both are steps the
/// accept reports, so how fast it runs decides nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_turns_off_what_a_reload_past_its_last_look_swaps_in() {
    let (mut bench, item) = edited(&[], &[]).await;
    bench.stop_ticking().await;
    let (bench, item) = (&bench, &item);
    let id = item["id"].as_str().expect("an item id");
    // The reload has to build the reviewed bytes, and the accept to find the
    // later edit its item shows.
    std::fs::write(bench.file("s.yaml"), strict("served", "the reviewed text"))
        .expect("the reviewed bytes, back for the reload");
    let bound = crate::test_wait::HANG_BOUND;
    let (during, (status, body)) = std::thread::scope(|scope| {
        let (swap, at_swap, let_swap) = Gate::open(Step::Swap);
        let reloading = scope.spawn(move || {
            op_gate::arm_quiet(vec![swap]);
            runtime().block_on(bench.backend.reload()).is_ok()
        });
        at_swap
            .recv_timeout(bound)
            .expect("the reload is past its last look");
        std::fs::write(bench.file("s.yaml"), strict("served", "a later edit"))
            .expect("the later edit, back for the accept");
        let (guard, at_guard, let_wait) = Gate::open(Step::Refresh);
        let (acquire, at_acquire, let_acquire) = Gate::open(Step::Acquire);
        let (load, at_load, let_load) = Gate::open(Step::Load);
        let accepting = scope.spawn(move || {
            op_gate::arm_quiet(vec![guard, acquire, load]);
            runtime().block_on(bench.resolve_as(APPROVER, id, &accept(item)))
        });
        // The reload holds the guard until it has swapped, so an accept that
        // asks for the guard waits for the swap. One that never asks turns up
        // at its own reload instead.
        let deadline = std::time::Instant::now() + bound;
        while at_guard.try_recv().is_err() {
            assert!(
                at_acquire.try_recv().is_err(),
                "the accept went on while a reload still had to swap in"
            );
            assert!(std::time::Instant::now() < deadline, "no accept arrived");
            std::thread::sleep(Duration::from_millis(10));
        }
        let_wait.send(()).expect("the accept is at the guard");
        let_swap.send(()).expect("the reload still waits");
        assert!(
            reloading.join().expect("the reload ends"),
            "the reload installed what it had built"
        );
        let_acquire.send(()).expect("the accept goes on");
        at_load
            .recv_timeout(bound)
            .expect("the accept's own reload has not read anything");
        let during = served_now(bench, "served");
        touch_lock(bench);
        let_load.send(()).expect("the accept's reload still waits");
        (during, accepting.join().expect("the accept returns"))
    });
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!during, "off before the accept's own reload");
    assert_eq!(body["reloaded"], false, "{body}");
    assert!(!served(bench, "served").await, "and off after the answer");
}

/// No other writer gets the lock's own lock file until the accept's reload is
/// done: it is refused with the new catalogue in place and only its publish
/// left, and served after the answer. Fails if the file is let go earlier.
#[tokio::test(flavor = "multi_thread")]
async fn no_other_writer_gets_the_lock_file_until_the_accepts_reload_is_done() {
    let (bench, item) = edited(&[], &[]).await;
    // What a second writer of the lock does first, without waiting for it.
    let writer_file = bench.cfg.path().join(".capabilities.lock.lock");
    let another_writer = || crate::fs_lock::ExclusiveFileLock::try_acquire(&writer_file);
    let mut during = None;
    let (status, body) = accept_held_at(Step::BeforePublish, &bench, &item, || {
        during = another_writer().err().map(|why| why.kind());
    });
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reloaded"], true, "{body}");
    assert_eq!(
        during,
        Some(std::io::ErrorKind::WouldBlock),
        "the accept holds the writer's lock file until its reload is done"
    );
    drop(another_writer().expect("the lock file is free after the answer"));
}

/// A discarded reload, with the accepted bytes declaring another name: the live
/// definition's name is in neither the accepted entry nor the new file, so
/// only a judgement by the slot's own key and bytes turns it off.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_version_under_its_old_name_is_unserved_too() {
    let files = [("s.yaml", strict("served", "the reviewed text"))];
    let bench = Bench::start(&files, &[("s.yaml", "served")]).await;
    let renamed = strict("renamed", "now called otherwise");
    std::fs::write(bench.file("s.yaml"), renamed).expect("the edit");
    bench.backend.detect_rug_pulls().await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    let (status, body) = accept_with_reload_held(&bench, &item, || touch_lock(&bench));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!served(&bench, "served").await, "the old name is off");
}

/// A second approved file `twin` serves the same name. The accept's reload is
/// discarded, so the sweep alone decides: the replaced slot goes, the twin
/// stays, and a call by the name reaches the twin.
async fn twin_still_answers(twin: &str) {
    let extra = [(twin, strict("served", "an approved twin"))];
    let (bench, item) = edited(&extra, &[(twin, "served")]).await;
    let (status, body) = accept_with_reload_held(&bench, &item, || touch_lock(&bench));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(served(&bench, "served").await, "the twin in {twin} answers");
}

/// The twin is loaded before the replaced slot. Fails if the sweep removes by
/// name.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_twin_loaded_first_still_answers() {
    twin_still_answers("r.yaml").await;
}

/// The twin is loaded after the replaced slot. Fails if the name index is not
/// rebuilt from the slots that remain.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_twin_loaded_last_still_answers() {
    twin_still_answers("t.yaml").await;
}

/// A file the lock does not list is served while its name is free. An
/// accept of another file leaves it served. Fails if the sweep keeps only
/// slots an entry approves.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlisted_served_file_stays_served() {
    let extra = [("u.yaml", strict("loose", "not in the lock"))];
    let (bench, item) = edited(&extra, &[]).await;
    assert!(served(&bench, "loose").await, "served before");
    let (status, body) = accept_with_reload_held(&bench, &item, || touch_lock(&bench));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(served(&bench, "loose").await, "and after the accept");
}

/// An unlisted file serves `loose`. The accepted bytes of another file now
/// declare that name, so the written lock approves `loose` there and the
/// unlisted file shadows it. With the reload discarded, the sweep alone takes
/// the unlisted file out. Fails if the sweep does not judge shadowing.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_that_takes_a_name_turns_off_its_unlisted_holder() {
    let files = [
        ("s.yaml", strict("served", "the reviewed text")),
        ("u.yaml", strict("loose", "not in the lock")),
    ];
    let bench = Bench::start(&files, &[("s.yaml", "served")]).await;
    assert!(served(&bench, "loose").await, "served before");
    // The only edit: after a second one the list may still show the first.
    edit_and_scan(&bench, &strict("loose", "now claims the name")).await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    let (status, body) = accept_with_reload_held(&bench, &item, || touch_lock(&bench));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!served(&bench, "loose").await, "the unlisted holder is off");
}

/// [`edited`] on a bench whose first committed approval record waits at a
/// gate: an accept is held right after its rename, its writer still busy.
async fn edited_gated() -> (
    Bench,
    Value,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let files = [("s.yaml", strict("served", "the reviewed text"))];
    let (bench, at_gate, go) = gated_over(&files, &[("s.yaml", "served")]).await;
    edit_and_scan(&bench, &strict("served", "a later edit")).await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    (bench, item, at_gate, go)
}

/// The digest of the lock in force now.
fn in_force(bench: &Bench) -> String {
    let lock = bench.backend.lock_in_force().expect("a lock in force");
    lock.digest().to_owned()
}

/// The client goes away once the lock is renamed, and only then is the
/// writer let go. The rest of the accept still runs: the replaced version
/// stops being served and its item leaves the list. Fails if that work sits
/// in the request.
#[tokio::test]
async fn an_accept_whose_client_left_still_finishes() {
    let files = [("s.yaml", strict("served", "the reviewed text"))];
    let (bench, at_gate, go) = gated_over(&files, &[("s.yaml", "served")]).await;
    // The accepted bytes take another name, so the old one never comes back:
    // a gap where it is still served cannot hide behind the reload.
    edit_and_scan(&bench, &strict("renamed", "a later edit")).await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    dropped_mid_write(&bench, &item, at_gate).await;
    go.send(()).expect("the writer still waits");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !served(&bench, "renamed").await {
        assert!(tokio::time::Instant::now() < deadline, "never finished");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!served(&bench, "served").await, "the old name stays off");
    served_when(&bench.state, |body| of_kind(body, CHANGED).is_empty()).await;
}

/// The lock is spoiled right after the rename, so the refresh cannot read
/// it. The lock written stays in force, never the one before it. Fails if
/// the older lock is left in force.
#[tokio::test]
async fn an_unreadable_lock_after_the_rename_leaves_the_written_one_in_force() {
    let (bench, item, at_gate, go) = edited_gated().await;
    let before = in_force(&bench);
    let mut request = Box::pin(accepted(&bench, &item));
    tokio::select! {
        early = &mut request => panic!("answered before the gate: {early:?}"),
        reached = at_gate => reached.expect("the write reaches the gate"),
    }
    let written = crate::hashing::sha256_hex(lock_text(&bench).as_bytes());
    std::fs::write(bench.cfg.path().join("capabilities.lock"), "{ not a lock").expect("spoil");
    go.send(()).expect("the writer still waits");
    let (status, body) = request.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(written, before, "the accept wrote a new lock");
    assert_eq!(in_force(&bench), written, "the written lock is in force");
}

/// Right after the rename, the lock is put back as it was before the accept:
/// a newer readable lock. It is the one in force afterwards, so a later edit
/// is never undone by the accept, and the version it lists is never turned
/// off, not even until the reload. Fails if the written lock is pinned.
#[tokio::test]
async fn a_newer_readable_lock_wins_over_the_written_one() {
    let (bench, item, at_gate, go) = edited_gated().await;
    let before = lock_text(&bench);
    let mut request = Box::pin(accepted(&bench, &item));
    tokio::select! {
        early = &mut request => panic!("answered before the gate: {early:?}"),
        reached = at_gate => reached.expect("the write reaches the gate"),
    }
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &before).expect("put back");
    go.send(()).expect("the writer still waits");
    let (status, body) = request.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The reload would hide a pinned lock; what the sweep turned off does not.
    assert_eq!(body["off"], serde_json::json!([]), "{body}");
    let newer = crate::hashing::sha256_hex(before.as_bytes());
    assert_eq!(in_force(&bench), newer, "the newer lock is in force");
}

/// The lock's folder cannot be written, so the accept fails before any
/// rename: the lock is as it was and the reviewed version still answers.
/// Green on code that changes nothing before the rename; fails if anything
/// is turned off ahead of it.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_write_changes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let (bench, item) = edited(&[], &[]).await;
    let before = lock_text(&bench);
    let folder = bench.cfg.path();
    let open = std::fs::metadata(folder).expect("the folder").permissions();
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o555)).expect("shut");
    let (status, body) = accepted(&bench, &item).await;
    std::fs::set_permissions(folder, open).expect("opened again");
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(lock_text(&bench), before, "the lock is unchanged");
    assert!(served(&bench, "served").await, "the reviewed one answers");
}

/// While the accept is held after its rename, the file is edited once more
/// and scanned. That newer change was not the one accepted, so it is still
/// listed afterwards, from the file's own change record. Fails if the accept
/// drops that record.
#[tokio::test]
async fn a_newer_change_to_the_accepted_file_stays_listed() {
    let (bench, item, at_gate, go) = edited_gated().await;
    let mut request = Box::pin(accepted(&bench, &item));
    tokio::select! {
        early = &mut request => panic!("answered before the gate: {early:?}"),
        reached = at_gate => reached.expect("the write reaches the gate"),
    }
    std::fs::write(bench.file("s.yaml"), strict("served", "edited again")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    go.send(()).expect("the writer still waits");
    let (status, body) = request.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Items are keyed by content: the one listed is the second edit, and the
    // accepted first edit is gone.
    let accepted_id = item["id"].clone();
    let body = served_when(&bench.state, |body| !of_kind(body, CHANGED).is_empty()).await;
    let listed = of_kind(&body, CHANGED);
    let ids: Vec<Value> = listed.iter().map(|i| i["id"].clone()).collect();
    assert_eq!(ids.len(), 1, "one changed item: {body}");
    assert_ne!(ids[0], accepted_id, "the newer edit, not the accepted one");
}

/// Retiring one version of a file the lock does not list leaves the finding
/// for its other bytes, so the file stays listed to approve; retiring those
/// bytes drops it. Fails if retiring ignores the version.
#[tokio::test]
async fn retiring_one_version_keeps_the_finding_for_another() {
    let files = [("u.yaml", strict("loose", "the newer bytes"))];
    let bench = Bench::start(&files, &[]).await;
    let find = || {
        let held = bench.backend.held_lock_files();
        held.into_iter().find(|found| found.relative == "u.yaml")
    };
    let newer = find().expect("listed to approve");
    let older = crate::hashing::sha256_hex(b"the older bytes");
    let backend = &bench.backend;
    backend.retire_finding(&newer.root, &newer.relative, &older);
    assert!(find().is_some(), "the newer version stays listed");
    backend.retire_finding(&newer.root, &newer.relative, &newer.digest);
    assert!(find().is_none(), "its own accept retires it");
}

/// One tick, run on this thread.
fn tick_now(state: &AppState) {
    let shared = state.meta_mcp.decisions().expect("a set");
    let latest = super::super::Latest::default();
    super::super::tick(&state.meta_mcp, shared, &latest, None, false);
}

/// The unlisted `b.yaml` accepted while a tick that collected before the
/// accept waits to publish; the tick is then let go and has ended. The live
/// tick is stopped first, so none can correct what this one published.
async fn accepted_under_a_held_tick() -> Bench {
    let mut bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    bench.stop_ticking().await;
    let (gate, arrived, release) = Gate::open(Step::TickPublish);
    let state = Arc::clone(&bench.state);
    let tick = tokio::task::spawn_blocking(move || {
        op_gate::arm_quiet(vec![gate]);
        tick_now(&state);
    });
    arrived
        .recv_timeout(Duration::from_secs(30))
        .expect("the tick has collected");
    let (status, body) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    release.send(()).expect("the tick still waits");
    tick.await.expect("the tick ends");
    bench
}

/// A tick that collected before an accept committed publishes after it: the
/// accepted item stays away. Fails if the tick publishes what it collected.
#[tokio::test(flavor = "multi_thread")]
async fn a_tick_from_before_an_accept_does_not_list_its_item_again() {
    let bench = accepted_under_a_held_tick().await;
    let (_, body) = get(&bench.state, true).await;
    assert!(of_kind(&body, NEW).is_empty(), "{body}");
}

/// After that, an edit of the accepted file is listed as ever. Fails if an
/// accept makes later ticks stale too.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_after_an_accept_is_still_listed() {
    let bench = accepted_under_a_held_tick().await;
    std::fs::write(bench.file("b.yaml"), cap("fresh", "edited since")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    tick_now(&bench.state);
    let (_, body) = get(&bench.state, true).await;
    assert!(!of_kind(&body, CHANGED).is_empty(), "{body}");
}

/// A repeat of the same accept is answered from what the first one did, and
/// that answer names the same files turned off. Fails if `off` is not kept
/// with the remembered outcome.
#[tokio::test]
async fn a_repeated_accept_names_the_same_files_turned_off() {
    let (bench, item) = edited(&[], &[]).await;
    let (status, first) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let off = first["off"].as_array().expect("an off list").clone();
    assert!(!off.is_empty(), "the old version went off: {first}");
    let (status, again) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["off"], Value::Array(off), "{again}");
}

/// With the list held so nothing can be published, a dropped accept still
/// gets as far as remembering its answer: the item never leaves the list
/// before a retry can be answered. Fails if the list is updated first.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepts_answer_is_remembered_before_its_item_leaves_the_list() {
    let files = [("b.yaml", cap("fresh", "a new one"))];
    let (mut bench, at_gate, go) = gated_over(&files, &[]).await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    bench.stop_ticking().await;
    dropped_mid_write(&bench, &item, at_gate).await;
    let state = Arc::clone(&bench.state);
    // The thread that holds the list also watches and lets go, on its own
    // clock: a list update blocks the runtime's thread it runs on, and that
    // can stop the runtime's timers, so no wait here may depend on them.
    let remembered = tokio::task::spawn_blocking(move || {
        let decisions = state.meta_mcp.decisions().expect("a set");
        let id = item["id"].as_str().expect("an id");
        let shown = item["scope_digest"].as_str().expect("a digest");
        decisions.update(|_| {
            go.send(()).expect("the writer still waits");
            let deadline = std::time::Instant::now() + crate::test_wait::HANG_BOUND;
            while decisions.outcome(id, shown).is_none() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            decisions.outcome(id, shown).is_some()
        })
    });
    assert!(
        remembered.await.expect("the hold ends"),
        "nothing remembered while the list is held"
    );
}

/// The answer is remembered and the item is still listed: a retry gets that
/// answer and writes nothing. Fails if an open item is always accepted anew.
#[tokio::test]
async fn a_retry_while_the_accepted_item_is_still_listed_gets_the_answer() {
    use crate::decisions::{ApprovalStatus, Outcome, OutcomeKind};
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    let before = lock_text(&bench);
    let remembered = Outcome {
        kind: OutcomeKind::Capability,
        event_id: "cap-1-committed".to_owned(),
        scope_digest: item["scope_digest"].as_str().expect("a digest").to_owned(),
        status: Some(ApprovalStatus {
            audit_recorded: true,
            reloaded: true,
            off: Vec::new(),
        }),
    };
    let decisions = bench.state.meta_mcp.decisions().expect("a set");
    decisions.remember(item["id"].as_str().expect("an id"), remembered);
    let (status, body) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["event_id"], "cap-1-committed", "{body}");
    assert_eq!(body["already_recorded"], true, "{body}");
    assert_eq!(lock_text(&bench), before, "nothing written");
}

/// The committed audit record panics after the rename. The accept answers
/// 503 and still turns off what the new lock refuses, judged by that lock,
/// not the one before it. Fails if the recovery skips reading the lock again
/// or the sweep, or runs only while the client waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_stops_after_the_rename_still_turns_off_the_refused_version() {
    let files = [("s.yaml", strict("served", "the reviewed text"))];
    let bench = panicking_on_commit(&files, &[("s.yaml", "served")]).await;
    edit_and_scan(&bench, &strict("served", "a later edit")).await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    let before = in_force(&bench);
    let (status, body) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let written = crate::hashing::sha256_hex(lock_text(&bench).as_bytes());
    assert_ne!(written, before, "the lock was written");
    assert_eq!(in_force(&bench), written, "judged by the written lock");
    assert!(!served(&bench, "served").await, "the refused one is off");
}
