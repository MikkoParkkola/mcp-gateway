// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A delete whose store call can outlive its caller: the intent line before
//! the call, the per-name in-flight lock, the outcome lines, and the probe
//! that settles a mark once no call can be running (ADR-028 rule 6).

use super::delete_tests::{LockHold, Rig, delete_now, fault_rig, hold_vault, refused_as_failed};
use super::tests::{index_bytes, rig as bare_dir};
use super::{DeleteRefused, Deleted};
use crate::secret_store::index::{Index, sync_seam};
use crate::secret_store::inflight::lock_path;
use crate::secret_store::{SecretStore, StoreError, StoreKind, Vault, fresh_name, unused_entries};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a row waits on another thread or a child before calling it hung.
const HUNG: Duration = Duration::from_secs(10);

fn index_text(dir: &Path) -> String {
    String::from_utf8(index_bytes(dir)).expect("the index is text")
}

/// One raw index line for (`name`, `store`), written as a delete would.
fn op_line(name: &str, store: &str, op: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","op":"{op}","at":1}}"#)
}

fn created_line(name: &str, store: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","created_at":7}}"#)
}

fn removed_line(name: &str, store: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","removed_at":9}}"#)
}

/// Appends `line` to the index as it is, with no reader in between.
fn plant(dir: &Path, line: &str) {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("secrets-index.jsonl"))
        .expect("open the index");
    writeln!(file, "{line}").expect("plant a line");
}

/// Plants a mark on (`name`, keychain) and checks it from the raw text first,
/// so a row's later failure is its own assertion, not a missing fixture.
fn plant_mark(dir: &Path, name: &str) {
    plant(dir, &op_line(name, "keychain", "deleting"));
    let text = index_text(dir);
    assert_eq!(
        text.matches(r#""op":"deleting""#).count(),
        1,
        "fixture: one planted mark:\n{text}"
    );
}

fn pending(dir: &Path) -> Vec<(String, String)> {
    Index::at(dir)
        .pending()
        .expect("pending")
        .into_iter()
        .map(|mark| (mark.name, mark.store))
        .collect()
}

fn live_names(dir: &Path) -> Vec<String> {
    Index::at(dir)
        .live()
        .expect("live")
        .into_iter()
        .map(|row| row.name)
        .collect()
}

/// `name`'s in-flight lock file, with its directory made owner-only.
fn lock_of(dir: &Path, name: &str) -> PathBuf {
    let path = lock_path(dir, name).expect("a generated name");
    let parent = path.parent().expect("lock dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let made = std::fs::DirBuilder::new().mode(0o700).create(parent);
        assert!(
            made.is_ok() || parent.is_dir(),
            "fixture: lock dir {made:?}"
        );
    }
    // Private from the start, as the delete makes it: a folder that inherits
    // its access list is refused as not owner-only.
    #[cfg(windows)]
    {
        let made = crate::private_fs::create_dir_private(parent);
        assert!(
            made.is_ok() || parent.is_dir(),
            "fixture: lock dir {made:?}"
        );
    }
    #[cfg(not(any(unix, windows)))]
    std::fs::create_dir_all(parent).expect("fixture: lock dir");
    path
}

/// The listing, which probes every mark first. An `exists` error is the
/// listing's own failure, not this helper's.
fn listing_probe(vault: &Vault, store: &dyn SecretStore) {
    let _ = unused_entries(vault, &[store], &BTreeSet::new());
}

/// Whether a try of `lock` from another thread finds it held.
fn held_elsewhere(lock: &Path) -> bool {
    let lock = lock.to_path_buf();
    std::thread::spawn(move || {
        matches!(
            crate::config_persistence::lock::lock_file_blocking(
                &lock,
                "the in-flight lock",
                std::time::Instant::now(),
            ),
            Err(crate::config_persistence::lock::NotLocked::Busy)
        )
    })
    .join()
    .expect("lock try")
}

/// The lines the delete under test added to the index.
fn added(rig: &Rig) -> Vec<String> {
    let all = index_bytes(rig.dir.path());
    String::from_utf8(all[rig.index.len()..].to_vec())
        .expect("text")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn mark_of(rig: &Rig) -> Vec<(String, String)> {
    vec![(rig.name.clone(), "keychain".to_owned())]
}

#[test]
fn l1_intent_before_the_store_call() {
    const ROW: &str = "L1 intent_before_the_store_call";
    let rig = fault_rig();
    let seen = Arc::new(Mutex::new(None));
    let (at, into) = (rig.dir.path().to_path_buf(), Arc::clone(&seen));
    sync_seam::SYNCED.with(|synced| synced.borrow_mut().clear());
    // Read at the store call itself, so a sync after it cannot stand in.
    rig.store.on_delete(move || {
        let synced = sync_seam::SYNCED.with(|synced| synced.borrow().clone());
        *into.lock().expect("seen") = Some((pending(&at), synced));
    });
    let got = rig.delete();
    assert_eq!(got, Ok(Deleted::Removed), "{ROW}: {got:?}");
    let (during, synced) = seen
        .lock()
        .expect("seen")
        .take()
        .expect("the store was called");
    assert_eq!(
        during,
        mark_of(&rig),
        "{ROW}: no mark on the index while the store deleted"
    );
    assert!(
        synced.contains(&"index"),
        "{ROW}: the intent was not synced before the store call: {synced:?}"
    );
}

#[test]
fn l2_intent_append_failure_starts_no_delete() {
    const ROW: &str = "L2 intent_append_failure_starts_no_delete";
    let rig = fault_rig();
    sync_seam::FAIL.with(|fail| fail.set(true));
    let got = rig.delete();
    sync_seam::FAIL.with(|fail| fail.set(false));
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    assert!(
        !rig.store.saw("delete "),
        "{ROW}: the store was still asked: {:?}",
        rig.store.calls()
    );
}

#[test]
fn l3_repeat_delete_refused_while_in_flight() {
    const ROW: &str = "L3 repeat_delete_refused_while_in_flight";
    let rig = fault_rig();
    let hold: LockHold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    let got = rig.delete();
    hold.release();
    assert_eq!(got, Err(DeleteRefused::Busy), "{ROW}: {got:?}");
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
    assert!(added(&rig).is_empty(), "{ROW}: {:?}", added(&rig));
}

#[test]
fn l3b_a_held_lock_starts_no_store_call_at_all() {
    const ROW: &str = "L3b a_held_lock_starts_no_store_call_at_all";
    let rig = fault_rig();
    rig.store.script_exists(vec![Ok(false)]);
    let hold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    let got = rig.delete();
    hold.release();
    assert_eq!(got, Err(DeleteRefused::Busy), "{ROW}: {got:?}");
    assert_eq!(rig.store.calls(), Vec::<String>::new(), "{ROW}");
    assert!(added(&rig).is_empty(), "{ROW}: {:?}", added(&rig));
}

#[test]
fn l4a_ok_writes_intent_then_removal() {
    const ROW: &str = "L4a ok";
    let rig = fault_rig();
    let got = rig.delete();
    assert_eq!(got, Ok(Deleted::Removed), "{ROW}: {got:?}");
    let lines = added(&rig);
    assert_eq!(lines.len(), 2, "{ROW}: {lines:?}");
    assert!(lines[0].contains(r#""op":"deleting""#), "{ROW}: {lines:?}");
    assert!(
        lines[1].contains("removed_at") && lines[1].contains(r#""store":"keychain""#),
        "{ROW}: {lines:?}"
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
}

#[test]
fn l4b_a_definite_error_writes_delete_ended() {
    const ROW: &str = "L4b definite error";
    let rig = fault_rig();
    rig.store
        .set_delete(StoreError::Failed("injected".to_owned()));
    let got = rig.delete();
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    let lines = added(&rig);
    assert_eq!(lines.len(), 2, "{ROW}: {lines:?}");
    assert!(lines[0].contains(r#""op":"deleting""#), "{ROW}: {lines:?}");
    assert!(
        lines[1].contains(r#""op":"delete_ended""#),
        "{ROW}: {lines:?}"
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
    assert!(
        live_names(rig.dir.path()).contains(&rig.name),
        "{ROW}: the row left live()"
    );
}

#[test]
fn l4c_a_timeout_leaves_the_mark() {
    const ROW: &str = "L4c timed out";
    let rig = fault_rig();
    rig.store.set_delete(StoreError::TimedOut);
    let got = rig.delete();
    assert_eq!(got, Err(DeleteRefused::TimedOut), "{ROW}: {got:?}");
    let lines = added(&rig);
    assert_eq!(lines.len(), 1, "{ROW}: {lines:?}");
    assert!(lines[0].contains(r#""op":"deleting""#), "{ROW}: {lines:?}");
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: unmarked");
}

#[test]
fn l5a_a_mark_beside_its_created_line_is_one_row() {
    const ROW: &str = "L5a";
    let (dir, _vault) = bare_dir();
    let name = fresh_name("five", 5, 0xa);
    plant(dir.path(), &created_line(&name, "keychain"));
    plant(dir.path(), &op_line(&name, "keychain", "deleting"));
    let live = Index::at(dir.path()).live().expect("live");
    assert_eq!(live.len(), 1, "{ROW}: {live:?}");
    assert_eq!(live[0].created_at_ms, 7, "{ROW}: {live:?}");
}

#[test]
fn l5b_a_lone_op_line_is_no_row() {
    const ROW: &str = "L5b";
    for op in ["deleting", "delete_ended"] {
        let (dir, _vault) = bare_dir();
        plant(
            dir.path(),
            &op_line(&fresh_name("five", 5, 0xb), "keychain", op),
        );
        let live = Index::at(dir.path()).live().expect("live");
        assert!(live.is_empty(), "{ROW} {op}: {live:?}");
    }
}

#[test]
fn l5c_a_mark_on_a_name_never_created_is_not_listed() {
    const ROW: &str = "L5c";
    let rig = fault_rig();
    let ghost = fresh_name("ghost", 5, 0xc);
    plant(rig.dir.path(), &op_line(&ghost, "keychain", "deleting"));
    let index = Index::at(rig.dir.path());
    let recorded = index
        .recorded_in(&ghost, StoreKind::Keychain)
        .expect("index");
    assert!(!recorded, "{ROW}: a mark counted as a created entry");
    let got = delete_now(&rig.vault, &rig.store, &ghost, &rig.sources);
    assert_eq!(got, Err(DeleteRefused::NotListed), "{ROW}: {got:?}");
}

#[test]
fn l5d_delete_ended_is_never_a_create() {
    const ROW: &str = "L5d";
    let (dir, _vault) = bare_dir();
    let name = fresh_name("five", 5, 0xd);
    plant(dir.path(), &created_line(&name, "keychain"));
    plant(dir.path(), &op_line(&name, "keychain", "deleting"));
    plant(dir.path(), &op_line(&name, "keychain", "delete_ended"));
    let live = Index::at(dir.path()).live().expect("live");
    assert_eq!(live.len(), 1, "{ROW}: {live:?}");
    assert_eq!(live[0].created_at_ms, 7, "{ROW}: {live:?}");
    assert!(
        pending(dir.path()).is_empty(),
        "{ROW}: the mark was not ended"
    );
    let only_ops = fresh_name("ops", 5, 0xd);
    plant(dir.path(), &op_line(&only_ops, "keychain", "deleting"));
    plant(dir.path(), &op_line(&only_ops, "keychain", "delete_ended"));
    let recorded = Index::at(dir.path())
        .recorded_in(&only_ops, StoreKind::Keychain)
        .expect("index");
    assert!(!recorded, "{ROW}: op lines counted as a created entry");
}

#[test]
fn l5e_an_outcome_ends_only_its_own_stores_mark() {
    const ROW: &str = "L5e";
    for outcome in ["removal", "delete_ended"] {
        let (dir, _vault) = bare_dir();
        let name = fresh_name("both", 5, 0xe);
        plant(dir.path(), &op_line(&name, "files", "deleting"));
        plant(dir.path(), &op_line(&name, "keychain", "deleting"));
        let text = index_text(dir.path());
        assert_eq!(
            text.matches(r#""op":"deleting""#).count(),
            2,
            "fixture: two marks:\n{text}"
        );
        let line = if outcome == "removal" {
            removed_line(&name, "files")
        } else {
            op_line(&name, "files", "delete_ended")
        };
        plant(dir.path(), &line);
        assert_eq!(
            pending(dir.path()),
            vec![(name.clone(), "keychain".to_owned())],
            "{ROW} {outcome}: the other store's mark is not the only one left"
        );
    }
}

/// [`fault_rig`] with a raw mark planted on its entry, verified first.
fn marked_rig() -> (Rig, Vec<u8>) {
    let rig = fault_rig();
    plant_mark(rig.dir.path(), &rig.name);
    let planted = index_bytes(rig.dir.path());
    (rig, planted)
}

/// Whether the index holds a keychain removal line for `name` after its mark.
fn removed_after_mark(dir: &Path, name: &str) -> bool {
    let text = index_text(dir);
    let mark = text.find(r#""op":"deleting""#).expect("a mark");
    text[mark..].lines().any(|line| {
        line.contains(name) && line.contains("removed_at") && line.contains(r#""store":"keychain""#)
    })
}

#[test]
fn l6_mark_kept_while_the_call_holds_its_lock() {
    const ROW: &str = "L6 mark_kept_while_the_call_holds_its_lock (guard)";
    let (rig, planted) = marked_rig();
    let hold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    listing_probe(&rig.vault, &rig.store);
    hold.release();
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
    assert_eq!(
        index_bytes(rig.dir.path()),
        planted,
        "{ROW}: a line was written"
    );
}

#[test]
fn l7_cleared_when_the_late_delete_landed() {
    const ROW: &str = "L7 cleared_when_the_late_delete_landed";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    listing_probe(&rig.vault, &rig.store);
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: no removal line:\n{}",
        index_text(rig.dir.path())
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
    assert!(
        !live_names(rig.dir.path()).contains(&rig.name),
        "{ROW}: still live"
    );
}

#[test]
fn l8_cleared_when_the_call_ended_without_deleting() {
    const ROW: &str = "L8 cleared_when_the_call_ended_without_deleting";
    let (rig, _) = marked_rig();
    listing_probe(&rig.vault, &rig.store);
    let text = index_text(rig.dir.path());
    assert!(
        text.contains(r#""op":"delete_ended""#),
        "{ROW}: no delete_ended line:\n{text}"
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
    let listed = unused_entries(&rig.vault, &[&rig.store], &BTreeSet::new()).expect("list");
    assert!(
        listed.iter().any(|entry| entry.name == rig.name),
        "{ROW}: not an unused entry again: {listed:?}"
    );
}

#[test]
fn l9_an_exists_error_keeps_the_mark() {
    const ROW: &str = "L9 an_exists_error_keeps_the_mark (guard)";
    for error in [
        StoreError::Failed("injected".to_owned()),
        StoreError::TimedOut,
    ] {
        let (rig, planted) = marked_rig();
        rig.store.set_exists(error.clone());
        listing_probe(&rig.vault, &rig.store);
        assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW} {error:?}");
        assert_eq!(
            index_bytes(rig.dir.path()),
            planted,
            "{ROW} {error:?}: a line was written"
        );
    }
}

/// Puts a directory where `name`'s lock file goes: any lock try then fails,
/// and not as `Busy`.
fn block_lock(dir: &Path, name: &str) {
    std::fs::create_dir(lock_of(dir, name)).expect("fixture: a directory at the lock path");
}

#[test]
fn l10_a_non_busy_lock_error_keeps_the_mark() {
    const ROW: &str = "L10 a_non_busy_lock_error_keeps_the_mark (guard)";
    let (rig, planted) = marked_rig();
    block_lock(rig.dir.path(), &rig.name);
    listing_probe(&rig.vault, &rig.store);
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
    assert_eq!(
        index_bytes(rig.dir.path()),
        planted,
        "{ROW}: a line was written"
    );
}

#[test]
fn l10b_a_non_busy_lock_error_fails_the_delete_with_its_class() {
    const ROW: &str = "L10b";
    let rig = fault_rig();
    block_lock(rig.dir.path(), &rig.name);
    let got = rig.delete();
    let why = match &got {
        Err(DeleteRefused::Failed(why)) => why.clone(),
        other => panic!("{ROW}: {other:?}"),
    };
    assert!(
        // Matched by text: the lock error has no kind of its own to match
        // (`NotLocked::Failed` and `DeleteRefused::Failed` both carry a String).
        why.contains("the in-flight lock could not be taken: "),
        "{ROW}: the lock error is not named: {why}"
    );
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
}

#[test]
fn l11_torn_outcome_line_after_a_landed_delete() {
    const ROW: &str = "L11 torn_outcome_line_after_a_landed_delete";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the delete lands");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(rig.dir.path().join("secrets-index.jsonl"))
            .expect("index");
        file.write_all(br#"{"name":"torn","sto"#)
            .expect("a torn line");
    }
    listing_probe(&rig.vault, &rig.store);
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: no removal line:\n{}",
        index_text(rig.dir.path())
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
}

#[test]
fn l12_outcome_append_failure_after_a_landed_delete() {
    const ROW: &str = "L12 outcome_append_failure_after_a_landed_delete";
    let rig = fault_rig();
    super::seam::BEFORE_OUTCOME.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|| sync_seam::FAIL.with(|fail| fail.set(true))));
    });
    let got = rig.delete();
    sync_seam::FAIL.with(|fail| fail.set(false));
    super::seam::BEFORE_OUTCOME.with(|slot| slot.borrow_mut().take());
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    let text = index_text(rig.dir.path());
    assert!(
        text.contains(r#""op":"deleting""#),
        "{ROW}: the delete wrote no mark:\n{text}"
    );
    listing_probe(&rig.vault, &rig.store);
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: the probe did not retire the mark:\n{}",
        index_text(rig.dir.path())
    );
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: mark left");
}

#[test]
fn l13_a_delete_of_a_pending_name_probes_first() {
    const ROW: &str = "L13 a_delete_of_a_pending_name_probes_first";
    let (rig, _) = marked_rig();
    rig.store.script_exists(vec![
        Ok(true),
        Err(StoreError::Failed("injected".to_owned())),
    ]);
    let got = rig.delete();
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
    let asked = rig
        .store
        .calls()
        .iter()
        .filter(|call| call.starts_with("exists "))
        .count();
    assert_eq!(asked, 2, "{ROW}: {:?}", rig.store.calls());
    let text = index_text(rig.dir.path());
    let after = &text[text.find(r#""op":"deleting""#).expect("mark")..];
    assert!(
        after.contains(r#""op":"delete_ended""#),
        "{ROW}: not ended:\n{text}"
    );
    assert!(
        !after.contains("removed_at"),
        "{ROW}: a removal line:\n{text}"
    );
    assert_eq!(
        text.matches(r#""op":"deleting""#).count(),
        1,
        "{ROW}: a second mark:\n{text}"
    );
}

#[test]
fn l17_a_delete_refuses_when_its_earlier_mark_cannot_be_settled() {
    const ROW: &str = "L17 a_delete_refuses_when_its_earlier_mark_cannot_be_settled (guard)";
    let (rig, planted) = marked_rig();
    // The probe's read errors; a delete that carried on past it would then
    // see the entry and delete it.
    rig.store.script_exists(vec![
        Err(StoreError::Failed("injected".to_owned())),
        Ok(true),
    ]);
    let got = rig.delete();
    // The mark's own refusal, not the ordinary read failure further on.
    assert!(
        matches!(&got, Err(DeleteRefused::Failed(why)) if why.contains("could not be settled")),
        "{ROW}: {got:?}"
    );
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
    assert_eq!(
        index_bytes(rig.dir.path()),
        planted,
        "{ROW}: a line was written"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[cfg(unix)]
#[test]
fn l14b_a_lock_dir_that_is_not_owner_only_is_refused() {
    const ROW: &str = "L14b";
    use std::os::unix::fs::PermissionsExt as _;
    let rig = fault_rig();
    let lock_dir = rig.dir.path().join("secrets-inflight");
    std::fs::create_dir(&lock_dir).expect("fixture: dir");
    std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: 0755");
    let got = rig.delete();
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
    assert!(added(&rig).is_empty(), "{ROW}: {:?}", added(&rig));
}

#[test]
fn l14c_the_lock_file_outlives_the_delete() {
    const ROW: &str = "L14c";
    let rig = fault_rig();
    assert_eq!(rig.delete(), Ok(Deleted::Removed), "{ROW}");
    let lock = lock_path(rig.dir.path(), &rig.name).expect("a generated name");
    assert!(lock.is_file(), "{ROW}: the lock file was removed");
}

#[test]
fn l14d_a_second_delete_reuses_the_lock_dir() {
    const ROW: &str = "L14d (control)";
    let rig = fault_rig();
    let other = fresh_name("other", 14, 0xd);
    rig.store.land(&other);
    Index::at(rig.dir.path())
        .append_created(&other, StoreKind::Keychain)
        .expect("index");
    assert_eq!(rig.delete(), Ok(Deleted::Removed), "{ROW}: first");
    let again = delete_now(&rig.vault, &rig.store, &other, &rig.sources);
    assert_eq!(again, Ok(Deleted::Removed), "{ROW}: second");
}

/// A lock taken on this thread, on `path`, for a row that hands it on.
fn take_here(path: &Path) -> crate::secret_store::InFlight {
    crate::config_persistence::lock::lock_file_blocking(
        path,
        "the in-flight lock",
        std::time::Instant::now(),
    )
    .expect("take the lock")
}

#[test]
fn l15a_sync_holding_keeps_the_lock_until_the_delete_returns() {
    const ROW: &str = "L15a sync_holding_keeps_the_lock_until_the_delete_returns";
    let rig = fault_rig();
    let lock = lock_of(rig.dir.path(), &rig.name);
    let during = Arc::new(Mutex::new(None));
    let (at, into) = (lock.clone(), Arc::clone(&during));
    rig.store
        .on_delete(move || *into.lock().expect("during") = Some(held_elsewhere(&at)));
    rig.store
        .delete_holding(&rig.name, take_here(&lock))
        .expect("delete");
    assert_eq!(
        *during.lock().expect("during"),
        Some(true),
        "{ROW}: the lock was free while the store deleted"
    );
    assert!(!held_elsewhere(&lock), "{ROW}: still held after the delete");
}

#[test]
fn l15b_bounded_holding_keeps_the_lock_after_the_caller_times_out() {
    const ROW: &str = "L15b bounded_holding_keeps_the_lock_after_the_caller_times_out";
    /// The caller's wait: far shorter than the parked call.
    // limit-under-test (fires-only): the row needs this wait to run out while the call stays parked
    const WAIT: Duration = Duration::from_millis(50);
    use crate::config::keychain::{KeychainError, bounded_holding};
    let (dir, _vault) = bare_dir();
    let lock = lock_of(dir.path(), &fresh_name("bounded", 15, 0xb));
    // The call says when it has started, and what it saw of the lock just
    // before it returns, so a lock dropped early cannot hide behind timing.
    let (entered, started) = std::sync::mpsc::channel::<()>();
    let (seen_inside, held_inside) = std::sync::mpsc::channel::<bool>();
    let inside = lock.clone();
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let got = bounded_holding(WAIT, Duration::ZERO, take_here(&lock), move || {
        entered.send(()).expect("the call starts");
        let _ = parked.recv_timeout(HUNG);
        seen_inside
            .send(held_elsewhere(&inside))
            .expect("the call reports");
        Ok(())
    });
    assert!(matches!(got, Err(KeychainError::Timeout)), "{ROW}: {got:?}");
    started.recv_timeout(HUNG).expect("the call never started");
    assert!(
        held_elsewhere(&lock),
        "{ROW}: freed when the caller stopped waiting"
    );
    release.send(()).expect("let the call go");
    assert!(
        held_inside.recv_timeout(HUNG).expect("the call reported"),
        "{ROW}: freed before the call returned"
    );
    let freed = crate::config_persistence::lock::lock_file_blocking(
        &lock,
        "the in-flight lock",
        std::time::Instant::now() + HUNG,
    );
    assert!(
        freed.is_ok(),
        "{ROW}: hung: the call ended, the lock stayed held"
    );
}

/// A held call that panics may already have reached the store, so its outcome
/// is open: a timeout, never a definite failure, and the lock is freed.
#[test]
fn l15c_bounded_holding_a_call_that_panics_is_a_timeout() {
    const ROW: &str = "L15c bounded_holding_a_call_that_panics_is_a_timeout";
    use crate::config::keychain::{KeychainError, bounded_holding};
    let (dir, _vault) = bare_dir();
    let lock = lock_of(dir.path(), &fresh_name("bounded", 16, 0xc));
    let got: Result<(), KeychainError> =
        bounded_holding(HUNG, Duration::ZERO, take_here(&lock), || {
            panic!("the native call died")
        });
    assert!(matches!(got, Err(KeychainError::Timeout)), "{ROW}: {got:?}");
    assert!(!held_elsewhere(&lock), "{ROW}: the lock outlived the call");
}

/// A files store whose deletes stall past the caller's wait, as a keychain
/// call can: `delete` keeps no lock, `delete_holding` keeps the one it is
/// given, until the row opens `gate`.
#[cfg(unix)]
struct Stalling {
    files: crate::secret_store::FilesStore,
    gate: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
}

/// The caller's wait on a stalled delete.
// limit-under-test (fires-only): the gated call never answers before the row opens it
#[cfg(unix)]
const STALL: Duration = Duration::from_millis(50);

#[cfg(unix)]
impl Stalling {
    /// The stalled call itself: owns its gate, so it outlives the caller.
    fn parked(
        &self,
    ) -> Box<dyn FnOnce() -> Result<(), crate::config::keychain::KeychainError> + Send> {
        let gate = Arc::clone(&self.gate);
        Box::new(move || {
            let _ = gate.lock().expect("gate").recv_timeout(HUNG);
            Ok(())
        })
    }
}

#[cfg(unix)]
impl SecretStore for Stalling {
    fn kind(&self) -> StoreKind {
        self.files.kind()
    }
    fn limit(&self) -> usize {
        self.files.limit()
    }
    fn probe(&self) -> Result<(), StoreError> {
        self.files.probe()
    }
    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.files.exists(name)
    }
    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        self.files.create(name, value)
    }
    fn delete(&self, _name: &str) -> Result<(), StoreError> {
        crate::config::keychain::bounded(STALL, Duration::ZERO, self.parked())
            .map_err(|_| StoreError::TimedOut)
    }
    fn delete_holding(
        &self,
        _name: &str,
        held: crate::secret_store::InFlight,
    ) -> Result<(), StoreError> {
        crate::config::keychain::bounded_holding(STALL, Duration::ZERO, held, self.parked())
            .map_err(|_| StoreError::TimedOut)
    }
}

/// A save's rollback deletes under the name's in-flight lock: when that
/// delete times out, a later delete of the same entry is refused as busy
/// while the late call can still reach the store, never run beside it. Unix
/// only: elsewhere a files-kind store is refused before the lock is reached.
#[cfg(unix)]
#[test]
fn l19_a_rollback_delete_that_times_out_keeps_its_lock() {
    const ROW: &str = "L19 a_rollback_delete_that_times_out_keeps_its_lock";
    use super::delete_unused;
    use super::tests::{quiet, soon};
    use crate::secret_store::{NewSecret, save_secrets};
    let (dir, vault) = bare_dir();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let store = Stalling {
        files: crate::secret_store::FilesStore::new(dir.path()),
        gate: Arc::new(Mutex::new(gate)),
    };
    let secret = [NewSecret {
        field: "f",
        value: b"v",
    }];
    let saved = save_secrets(&vault, &store, &secret, |_| {
        Err::<(), _>("the commit is refused")
    });
    assert!(saved.is_err(), "{ROW}: the save went through");
    let name = std::fs::read_dir(store.files.entries_dir())
        .expect("the secrets folder")
        .find_map(|entry| entry.ok()?.file_name().into_string().ok())
        .expect("the rolled-back entry is still in the store");
    let got = delete_unused(&vault, &store, &name, &quiet(dir.path()), soon());
    // Let every parked call finish before the folder goes.
    for _ in 0..2 {
        let _ = release.send(());
    }
    assert_eq!(got, Err(DeleteRefused::Busy), "{ROW}: {got:?}");
}

/// Set in a child this file starts: which child row to run.
#[cfg(unix)]
const CHILD: &str = "MCP_GW_TEST_LATE_DELETE_CHILD";

/// This test binary, re-run for `row` (an ignored child row), under umask 022
/// so a directory made with the default mode is not 0700 by luck.
#[cfg(unix)]
fn child_of(row: &str) -> std::process::Command {
    let binary = crate::test_home::test_binary();
    let mut command = std::process::Command::new("sh");
    command
        .args(["-c", "umask 022; exec \"$0\" \"$@\""])
        .arg(binary.get_program())
        .envs(crate::test_home::child_env())
        .args([
            "--exact",
            &format!("secret_store::unused::late_delete_tests::{row}"),
        ])
        .args(["--ignored", "--nocapture"])
        .env(CHILD, row);
    command
}

#[cfg(unix)]
#[test]
#[ignore = "a child of l14a_the_lock_dir_is_created_owner_only"]
fn l14a_child() {
    use std::os::unix::fs::PermissionsExt as _;
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let rig = fault_rig();
    assert_eq!(rig.delete(), Ok(Deleted::Removed), "L14a child: delete");
    let mode = std::fs::metadata(rig.dir.path().join("secrets-inflight"))
        .expect("L14a child: no lock dir")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700, "L14a child: mode {mode:o}");
    println!("L14a child ok");
}

#[cfg(unix)]
#[test]
fn l14a_the_lock_dir_is_created_owner_only() {
    const ROW: &str = "L14a";
    let out = child_of("l14a_child").output().expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("L14a child ok"),
        "{ROW}: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Set in L16's child: the lock file it holds until it is killed.
#[cfg(unix)]
const HOLD: &str = "MCP_GW_TEST_LATE_DELETE_HOLD";

#[cfg(unix)]
#[test]
#[ignore = "a child of l16_in_flight_lock_released_when_its_holder_is_killed"]
fn l16_child() {
    use std::io::Write as _;
    let Some(lock) = std::env::var_os(HOLD) else {
        return;
    };
    let _held = take_here(Path::new(&lock));
    println!("L16 holder ready");
    std::io::stdout().flush().expect("flush");
    loop {
        std::thread::park();
    }
}

#[cfg(unix)]
#[test]
fn l16_in_flight_lock_released_when_its_holder_is_killed() {
    const ROW: &str = "L16 in_flight_lock_released_when_its_holder_is_killed (guard)";
    use std::io::BufRead as _;
    let (dir, _vault) = bare_dir();
    let lock = lock_of(dir.path(), &fresh_name("killed", 16, 0x16));
    let mut child = child_of("l16_child")
        .env(HOLD, &lock)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start the holder");
    let stdout = child.stdout.take().expect("holder stdout");
    let ready = std::io::BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("L16 holder ready"));
    assert!(ready, "{ROW}: the holder never took the lock");
    assert!(held_elsewhere(&lock), "{ROW}: the holder does not hold it");
    child.kill().expect("SIGKILL the holder");
    let _ = child.wait();
    let taken = crate::config_persistence::lock::lock_file_blocking(
        &lock,
        "the in-flight lock",
        std::time::Instant::now() + HUNG,
    );
    assert!(
        taken.is_ok(),
        "{ROW}: hung: the lock outlived its killed holder"
    );
}

// The erratum-5 rows sit in their own file, which keeps this one under the
// file-size ceiling; as a child module they share this file's helpers.
#[path = "unused_settle_tests.rs"]
mod settle_tests;
