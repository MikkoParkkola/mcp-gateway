// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The config writer's check: a candidate naming an entry whose delete is
//! still pending is refused after the probe, under the vault lock, which is
//! taken only when a mark is named. And the delete's failure split at the
//! store call.

use super::super::delete_tests::{LockHold, fault_rig, hold_vault};
use super::super::tests::soon;
use super::super::{DeleteRefused, NamesPending, listing, pending_named};
use super::{
    block_lock, created_line, index_text, lock_of, mark_of, marked_rig, op_line, pending, plant,
};
#[cfg(unix)]
use crate::secret_store::FilesStore;
use crate::secret_store::index::sync_seam;
use crate::secret_store::{SecretStore, StoreError, Vault, fresh_name};
use std::cell::Cell;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// A config that names `name` by reference.
fn naming(name: &str) -> Vec<u8> {
    format!("auth:\n  bearer_token: \"keychain:{name}\"\n").into_bytes()
}

/// A config that names no entry.
const QUIET: &[u8] = b"auth:\n  enabled: false\n";

/// The check as the writer runs it, over `rig`'s vault and store.
fn check(vault: &Vault, store: &dyn SecretStore, candidate: &[u8]) -> Result<(), NamesPending> {
    pending_named(
        vault.index().dir(),
        || Ok(vault.clone()),
        &[store],
        candidate,
        soon(),
    )
}

#[test]
fn w1_writer_probes_before_refusing() {
    const ROW: &str = "W1 writer_probes_before_refusing";
    let (rig, _) = marked_rig();
    rig.store.set_exists(StoreError::TimedOut);
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("timed_out")
        }),
        "{ROW}"
    );
    assert!(
        rig.store.saw("exists "),
        "{ROW}: the probe did not ask the store: {:?}",
        rig.store.calls()
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[test]
fn w2_writer_stays_refused_while_the_call_holds_its_lock() {
    const ROW: &str = "W2 writer_stays_refused_while_the_call_holds_its_lock";
    let (rig, _) = marked_rig();
    let hold: LockHold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    hold.release();
    assert_eq!(got, Err(NamesPending { class: None }), "{ROW}");
    assert_eq!(
        rig.store.calls(),
        Vec::<String>::new(),
        "{ROW}: store asked"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[test]
fn w3_writer_accepts_once_the_probe_ends_the_mark() {
    const ROW: &str = "W3 writer_accepts_once_the_probe_ends_the_mark";
    let (rig, _) = marked_rig();
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    assert_eq!(got, Ok(()), "{ROW}");
    assert!(pending(rig.dir.path()).is_empty(), "{ROW}: still marked");
    assert!(
        index_text(rig.dir.path()).contains(r#""op":"delete_ended""#),
        "{ROW}: the probe wrote no end line"
    );
}

#[test]
fn w4_a_non_busy_lock_error_keeps_the_writer_refused() {
    const ROW: &str = "W4 a_non_busy_lock_error_keeps_the_writer_refused";
    let (rig, _) = marked_rig();
    block_lock(rig.dir.path(), &rig.name);
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("lock")
        }),
        "{ROW}"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[test]
fn w5_an_unnamed_mark_takes_no_vault_lock() {
    const ROW: &str = "W5 an_unnamed_mark_takes_no_vault_lock";
    let (rig, _) = marked_rig();
    let opened = Cell::new(false);
    let got = pending_named(
        rig.dir.path(),
        || {
            opened.set(true);
            Ok(rig.vault.clone())
        },
        &[&rig.store],
        QUIET,
        soon(),
    );
    assert_eq!(got, Ok(()), "{ROW}");
    assert!(!opened.get(), "{ROW}: the vault was opened");
    assert_eq!(
        rig.store.calls(),
        Vec::<String>::new(),
        "{ROW}: store asked"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: probed");
}

#[test]
fn w6_a_vault_held_past_the_deadline_keeps_the_writer_refused() {
    const ROW: &str = "W6 a_vault_held_past_the_deadline_keeps_the_writer_refused";
    let (rig, _) = marked_rig();
    let hold = hold_vault(rig.dir.path().join("vault.lock"));
    let got = pending_named(
        rig.dir.path(),
        || Ok(rig.vault.clone()),
        &[&rig.store],
        &naming(&rig.name),
        // limit-under-test (fires-only): the row needs this deadline to pass while the vault stays held
        Instant::now() + Duration::from_millis(50),
    );
    hold.release();
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("lock")
        }),
        "{ROW}"
    );
    assert_eq!(
        rig.store.calls(),
        Vec::<String>::new(),
        "{ROW}: store asked"
    );
}

#[test]
fn w7_the_naming_rule_is_the_unused_checks() {
    const ROW: &str = "W7 the_naming_rule_is_the_unused_checks";
    let (rig, _) = marked_rig();
    let hold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    let suffix = rig.name.rsplit('.').next().expect("suffix").to_owned();
    let escaped = suffix.bytes().fold(String::new(), |mut out, b| {
        let _ = write!(out, "\\x{b:02x}");
        out
    });
    for (form, candidate) in [
        ("raw", format!("k: {suffix}\n")),
        ("upper", format!("k: {}\n", suffix.to_ascii_uppercase())),
        ("escaped", format!("k: \"{escaped}\"\n")),
        ("key", format!("\"{escaped}\": v\n")),
    ] {
        let got = check(&rig.vault, &rig.store, candidate.as_bytes());
        assert_eq!(got, Err(NamesPending { class: None }), "{ROW} {form}");
    }
    let other = fresh_name("other", 1, 0xfeed);
    let got = check(&rig.vault, &rig.store, &naming(&other));
    hold.release();
    assert_eq!(got, Ok(()), "{ROW}: another name");
}

#[test]
fn w8_no_mark_at_all_accepts() {
    const ROW: &str = "W8 no_mark_at_all_accepts (control)";
    let rig = fault_rig();
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    assert_eq!(got, Ok(()), "{ROW}");
    assert_eq!(
        rig.store.calls(),
        Vec::<String>::new(),
        "{ROW}: store asked"
    );
}

#[test]
fn w9_an_unparseable_candidate_is_refused_while_a_mark_exists() {
    const ROW: &str = "W9 an_unparseable_candidate_is_refused_while_a_mark_exists";
    let (rig, _) = marked_rig();
    let got = check(&rig.vault, &rig.store, b"k: [unclosed\n");
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("failed")
        }),
        "{ROW}"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

/// A `file:` path that reaches the entry's file by a link, and does not carry
/// its suffix, names it: the identity is read in the files store's folder. The
/// mark is a files-store one and the store a real one, as on the route.
#[cfg(unix)]
#[test]
fn w10_a_file_alias_names_a_pending_entry() {
    const ROW: &str = "W10 a_file_alias_names_a_pending_entry";
    let rig = fault_rig();
    plant(rig.dir.path(), &op_line(&rig.name, "files", "deleting"));
    let files = FilesStore::new(rig.dir.path());
    let entries = files.entries_dir().to_path_buf();
    std::fs::create_dir_all(&entries).expect("fixture: the secrets folder");
    std::fs::write(entries.join(&rig.name), b"v").expect("fixture: the entry file");
    let alias = rig.dir.path().join("alias");
    std::os::unix::fs::symlink(entries.join(&rig.name), &alias).expect("fixture: the alias");
    let candidate = format!("k: \"file:{}\"\n", alias.display());
    let suffix = rig.name.rsplit('.').next().expect("suffix");
    assert!(
        !candidate.to_ascii_lowercase().contains(suffix),
        "fixture: the alias path carries the suffix"
    );
    let hold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    let got = check(&rig.vault, &files, candidate.as_bytes());
    hold.release();
    assert_eq!(got, Err(NamesPending { class: None }), "{ROW}");
    assert_eq!(
        pending(rig.dir.path()),
        vec![(rig.name.clone(), "files".to_owned())],
        "{ROW}: mark lost"
    );
}

/// Moves the writer check's clock past `soon()` from inside the next probe.
fn spend_the_budget_in_the_probe(store: &super::super::delete_tests::Fault) {
    store.on_settle(|| {
        super::super::seam::WRITER_SKEW.with(|skew| skew.set(Duration::from_secs(60)));
    });
}

/// Two named marks; the first probe spends the budget. The second is not
/// probed: its mark stays, and the writer is refused.
#[test]
fn w11_a_probe_past_the_budget_leaves_the_rest_pending() {
    const ROW: &str = "W11 a_probe_past_the_budget_leaves_the_rest_pending";
    let (rig, _) = marked_rig();
    let other = fresh_name("other", 1, 0xfeed);
    plant(rig.dir.path(), &op_line(&other, "keychain", "deleting"));
    rig.store
        .delete(&rig.name)
        .expect("fixture: the late delete lands");
    rig.store.clear();
    spend_the_budget_in_the_probe(&rig.store);
    let mut candidate = naming(&rig.name);
    candidate.extend_from_slice(format!("other: \"keychain:{other}\"\n").as_bytes());
    let got = check(&rig.vault, &rig.store, &candidate);
    super::super::seam::WRITER_SKEW.with(|skew| skew.set(Duration::ZERO));
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("timed_out")
        }),
        "{ROW}"
    );
    assert!(
        rig.store.saw(&format!("exists {}", rig.name)),
        "{ROW}: the first mark was not probed: {:?}",
        rig.store.calls()
    );
    assert!(
        !rig.store.saw(&format!("exists {other}")),
        "{ROW}: probed past the budget: {:?}",
        rig.store.calls()
    );
    assert_eq!(
        pending(rig.dir.path()),
        vec![(other, "keychain".to_owned())],
        "{ROW}: the unprobed mark was settled"
    );
}

/// The last named mark's probe ends it but spends the budget: the write is
/// refused, not made late.
#[test]
fn w13_a_last_probe_past_the_budget_refuses_the_write() {
    const ROW: &str = "W13 a_last_probe_past_the_budget_refuses_the_write";
    let (rig, _) = marked_rig();
    rig.store
        .delete(&rig.name)
        .expect("fixture: the late delete lands");
    rig.store.clear();
    spend_the_budget_in_the_probe(&rig.store);
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    super::super::seam::WRITER_SKEW.with(|skew| skew.set(Duration::ZERO));
    assert_eq!(
        got,
        Err(NamesPending {
            class: Some("timed_out")
        }),
        "{ROW}"
    );
    assert!(
        rig.store.saw(&format!("exists {}", rig.name)),
        "{ROW}: the mark was not probed: {:?}",
        rig.store.calls()
    );
}

/// A mark the candidate does not name is not probed by the writer.
#[test]
fn w12_only_named_marks_are_probed() {
    const ROW: &str = "W12 only_named_marks_are_probed";
    let (rig, _) = marked_rig();
    let other = fresh_name("other", 1, 0xfeed);
    plant(rig.dir.path(), &op_line(&other, "keychain", "deleting"));
    let got = check(&rig.vault, &rig.store, &naming(&rig.name));
    assert_eq!(got, Ok(()), "{ROW}");
    assert!(
        !rig.store.saw(&format!("exists {other}")),
        "{ROW}: an unnamed mark was probed: {:?}",
        rig.store.calls()
    );
    assert_eq!(
        pending(rig.dir.path()),
        vec![(other, "keychain".to_owned())],
        "{ROW}: the unnamed mark was settled"
    );
}

/// A store whose existence check fails on an ordinary entry still lists its
/// pending entries, beside the error.
#[test]
fn p1_pending_rows_survive_a_failed_existence_check() {
    const ROW: &str = "P1 pending_rows_survive_a_failed_existence_check";
    let (rig, _) = marked_rig();
    let other = fresh_name("other", 1, 0xfeed);
    plant(rig.dir.path(), &created_line(&other, "keychain"));
    let hold = hold_vault(lock_of(rig.dir.path(), &rig.name));
    rig.store
        .set_exists(StoreError::Failed("injected".to_owned()));
    let listed = listing(&rig.vault, &[&rig.store], &rig.sources);
    hold.release();
    assert!(
        listed.pending.iter().any(|entry| entry.name == rig.name),
        "{ROW}: the pending row was dropped: {listed:?}"
    );
    assert_eq!(listed.errors.len(), 1, "{ROW}: {listed:?}");
}

#[test]
fn d1_a_failure_before_the_store_call_is_not_attempted() {
    const ROW: &str = "D1 a_failure_before_the_store_call_is_not_attempted";
    let rig = fault_rig();
    sync_seam::FAIL.with(|fail| fail.set(true));
    let got = rig.delete();
    sync_seam::FAIL.with(|fail| fail.set(false));
    assert!(
        matches!(got, Err(DeleteRefused::NotAttempted(_))),
        "{ROW}: {got:?}"
    );
    assert!(!rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
}

#[test]
fn d2_a_failure_after_the_store_call_is_unconfirmed() {
    const ROW: &str = "D2 a_failure_after_the_store_call_is_unconfirmed";
    let rig = fault_rig();
    rig.store
        .set_delete(StoreError::Failed("injected".to_owned()));
    let got = rig.delete();
    assert!(
        matches!(got, Err(DeleteRefused::Unconfirmed(_))),
        "{ROW}: {got:?}"
    );
    assert!(rig.store.saw("delete "), "{ROW}: {:?}", rig.store.calls());
}
