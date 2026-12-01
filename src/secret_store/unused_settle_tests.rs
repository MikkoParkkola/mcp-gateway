// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A settle retires a mark only once the store has made the absence durable:
//! the rows L18, L18b and L18c.

use super::super::tests::index_bytes;
#[cfg(unix)]
use super::super::tests::rig as bare_dir;
use super::{
    DeleteRefused, Deleted, Rig, delete_now, fault_rig, index_text, live_names, mark_of,
    marked_rig, pending, removed_after_mark,
};
#[cfg(unix)]
use crate::events::sync_fault;
#[cfg(unix)]
use crate::secret_store::fresh_name;
use crate::secret_store::index::Index;
use crate::secret_store::inflight::{Probed, probe_all};
use crate::secret_store::{SecretStore, StoreError};
use std::sync::{Arc, Mutex};

/// Probes `rig`'s marks directly, so a row can read each outcome.
fn probe_rig(rig: &Rig) -> Vec<Probed> {
    probe_all(
        &Index::at(rig.dir.path()),
        &[&rig.store as &dyn SecretStore],
    )
    .into_iter()
    .map(|(_, _, outcome)| outcome)
    .collect()
}

#[test]
fn l18_settle_retires_only_after_absence_is_durable() {
    const ROW: &str = "L18 settle_retires_only_after_absence_is_durable";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    let (dir, name) = (rig.dir.path().to_path_buf(), rig.name.clone());
    let removed_at_settle = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&removed_at_settle);
    rig.store.on_settle(move || {
        *seen.lock().expect("seen") = Some(removed_after_mark(&dir, &name));
    });
    let outcomes = probe_rig(&rig);
    assert_eq!(
        *removed_at_settle.lock().expect("seen"),
        Some(false),
        "{ROW}: the store was not asked to settle the absence before the removal line"
    );
    assert_eq!(outcomes, [Probed::Retired], "{ROW}: {outcomes:?}");
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: no removal line:\n{}",
        index_text(rig.dir.path())
    );
}

#[test]
fn l18b_a_failed_settle_keeps_the_mark() {
    const ROW: &str = "L18b a_failed_settle_keeps_the_mark";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    let before = index_bytes(rig.dir.path());
    rig.store
        .set_settle(StoreError::Failed("injected settle failure".to_owned()));
    let outcomes = probe_rig(&rig);
    assert!(rig.store.saw("settle "), "{ROW}: settle was not asked");
    assert!(
        matches!(outcomes.as_slice(), [Probed::Kept { class: Some(why) }] if why.contains("injected settle failure")),
        "{ROW}: {outcomes:?}"
    );
    assert_eq!(
        index_bytes(rig.dir.path()),
        before,
        "{ROW}: a line was written"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[cfg(unix)]
#[test]
fn l18c_files_settle_absent_syncs_its_folder() {
    const ROW: &str = "L18c files_settle_absent_syncs_its_folder";
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    let name = fresh_name("settle", 18, 0xc);
    let folder = store.entries_dir().to_path_buf();
    let _ = std::fs::remove_dir_all(&folder);
    let got = store.settle_absent(&name);
    assert!(
        got.is_err(),
        "{ROW}: settling with no secrets folder answered {got:?}"
    );
    // A good settle syncs the folder exactly once; opening it is not enough.
    std::fs::create_dir_all(&folder).expect("the secrets folder");
    let before = sync_fault::synced(&folder);
    let got = store.settle_absent(&name);
    assert_eq!(got, Ok(()), "{ROW}: a settle with the folder present");
    assert_eq!(
        sync_fault::synced(&folder),
        before + 1,
        "{ROW}: the settle did not sync the secrets folder"
    );
    // A folder sync that fails fails the settle.
    sync_fault::arm(&folder, 1);
    let got = store.settle_absent(&name);
    assert!(got.is_err(), "{ROW}: a failed folder sync answered {got:?}");
}

/// Whether the index holds a removal line for `name`.
fn has_removal(dir: &std::path::Path, name: &str) -> bool {
    index_text(dir)
        .lines()
        .any(|line| line.contains(name) && line.contains("removed_at"))
}

/// [`fault_rig`] with its entry gone from the store but still listed.
fn gone_but_listed() -> Rig {
    let rig = fault_rig();
    rig.store
        .delete(&rig.name)
        .expect("the entry leaves the store");
    rig
}

#[test]
fn l18d_already_gone_settles_before_the_removal() {
    const ROW: &str = "L18d already_gone_settles_before_the_removal";
    let rig = gone_but_listed();
    let (dir, name) = (rig.dir.path().to_path_buf(), rig.name.clone());
    let removed_at_settle = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&removed_at_settle);
    rig.store.on_settle(move || {
        *seen.lock().expect("seen") = Some(has_removal(&dir, &name));
    });
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    assert_eq!(got, Ok(Deleted::AlreadyGone), "{ROW}: {got:?}");
    assert_eq!(
        *removed_at_settle.lock().expect("seen"),
        Some(false),
        "{ROW}: the store was not asked to settle the absence before the removal line"
    );
    assert!(
        has_removal(rig.dir.path(), &rig.name),
        "{ROW}: no removal line"
    );
}

#[test]
fn l18e_a_failed_settle_on_the_already_gone_arm_writes_nothing() {
    const ROW: &str = "L18e a_failed_settle_on_the_already_gone_arm_writes_nothing";
    // The arm's store errors map as they always did: a timeout stays a
    // timeout; anything else is the arm's read refusal, which never reached
    // the store's delete (the seventh not-attempted row).
    let cases = [
        (StoreError::TimedOut, Err(DeleteRefused::TimedOut)),
        (
            StoreError::Failed("injected settle failure".to_owned()),
            Err(DeleteRefused::NotAttempted(
                "the secret store could not be read".to_owned(),
            )),
        ),
    ];
    for (error, want) in cases {
        let rig = gone_but_listed();
        let before = index_bytes(rig.dir.path());
        rig.store.set_settle(error.clone());
        let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
        assert!(
            rig.store.saw("settle "),
            "{ROW} {error:?}: settle was not asked"
        );
        assert_eq!(got, want, "{ROW} {error:?}");
        assert_eq!(
            index_bytes(rig.dir.path()),
            before,
            "{ROW} {error:?}: a line was written"
        );
        assert!(
            live_names(rig.dir.path()).contains(&rig.name),
            "{ROW} {error:?}: no longer listed"
        );
    }
}

#[test]
fn p2_the_pending_row_carries_the_probes_error_class() {
    const ROW: &str = "P2 (library) the_pending_row_carries_the_probes_error_class";
    let (rig, _) = marked_rig();
    rig.store
        .set_exists(StoreError::Failed("injected exists failure".to_owned()));
    let listed = crate::secret_store::unused_entries(
        &rig.vault,
        &[&rig.store as &dyn SecretStore],
        &std::collections::BTreeSet::new(),
    )
    .expect("an exists error on a pending entry does not fail the listing");
    let entry = listed
        .iter()
        .find(|entry| entry.name == rig.name)
        .unwrap_or_else(|| panic!("{ROW}: the pending entry is not listed: {listed:?}"));
    assert_eq!(
        entry.pending.as_ref().and_then(|p| p.error.as_deref()),
        Some("injected exists failure"),
        "{ROW}: the probe's class"
    );
}

#[test]
fn p3_a_pending_entry_whose_file_is_gone_is_listed_without_asking_exists() {
    const ROW: &str = "P3 (library) a_pending_entry_whose_file_is_gone_is_listed";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    rig.store
        .set_settle(StoreError::Failed("injected settle failure".to_owned()));
    rig.store.clear();
    let listed = crate::secret_store::unused_entries(
        &rig.vault,
        &[&rig.store as &dyn SecretStore],
        &std::collections::BTreeSet::new(),
    )
    .expect("the listing");
    let entry = listed
        .iter()
        .find(|entry| entry.name == rig.name)
        .unwrap_or_else(|| panic!("{ROW}: the pending entry is not listed: {listed:?}"));
    assert_eq!(
        entry.pending,
        Some(crate::secret_store::PendingState {
            since_ms: 1,
            error: Some("injected settle failure".to_owned()),
        }),
        "{ROW}: its pending state"
    );
    let asked = rig
        .store
        .calls()
        .iter()
        .filter(|call| **call == format!("exists {}", rig.name))
        .count();
    assert_eq!(
        asked, 1,
        "{ROW}: exists asked other than once (the probe's)"
    );
}

/// Every index sync on this thread fails until the guard drops.
struct IndexSyncFails;
impl IndexSyncFails {
    fn now() -> Self {
        crate::secret_store::index::sync_seam::FAIL.with(|fail| fail.set(true));
        Self
    }
}
impl Drop for IndexSyncFails {
    fn drop(&mut self) {
        crate::secret_store::index::sync_seam::FAIL.with(|fail| fail.set(false));
    }
}

#[test]
fn f1_a_delete_that_never_called_the_store_is_not_attempted() {
    const ROW: &str = "F1 a_delete_that_never_called_the_store_is_not_attempted";
    let not_attempted = |case: &str, rig: &Rig, got: &Result<Deleted, DeleteRefused>| {
        assert!(
            matches!(got, Err(DeleteRefused::NotAttempted(_))),
            "{ROW} {case}: {got:?}"
        );
        assert!(
            !rig.store.saw("delete "),
            "{ROW} {case}: the store saw a delete"
        );
    };
    // The precheck's exists unreadable.
    let rig = fault_rig();
    rig.store
        .set_exists(StoreError::Failed("injected exists failure".to_owned()));
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    not_attempted("exists unreadable", &rig, &got);
    // Already gone at the precheck, and its removal line cannot be recorded.
    let rig = gone_but_listed();
    rig.store.clear();
    let got = {
        let _fails = IndexSyncFails::now();
        delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources)
    };
    not_attempted("already gone, removal unrecorded", &rig, &got);
    // Already gone, and its settle fails (erratum 1: the seventh row's case).
    let rig = gone_but_listed();
    rig.store.clear();
    rig.store
        .set_settle(StoreError::Failed("injected settle failure".to_owned()));
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    not_attempted("already gone, settle failed", &rig, &got);
    assert!(rig.store.saw("settle "), "{ROW}: the settle was not asked");
}

#[test]
fn f2_a_delete_that_called_the_store_stays_failed() {
    const ROW: &str = "F2 a_delete_that_called_the_store_stays_failed";
    // The store's delete answered a definite error.
    let rig = fault_rig();
    rig.store
        .set_delete(StoreError::Failed("injected delete failure".to_owned()));
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    assert!(
        matches!(got, Err(DeleteRefused::Failed(_))),
        "{ROW} store error: {got:?}"
    );
    // The delete landed and its removal line could not be recorded.
    let rig = fault_rig();
    rig.store.on_delete(|| {
        crate::secret_store::index::sync_seam::FAIL.with(|fail| fail.set(true));
    });
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    crate::secret_store::index::sync_seam::FAIL.with(|fail| fail.set(false));
    assert!(
        rig.store.saw("delete "),
        "{ROW}: the store's delete was not called"
    );
    assert!(
        matches!(got, Err(DeleteRefused::Failed(_))),
        "{ROW} unrecorded: {got:?}"
    );
}
