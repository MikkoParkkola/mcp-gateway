// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The sweep of a keychain create that may still land: an unmarked intent is
//! converted into a sweep record, and a later sweep deletes the item when it
//! is there, warns at 24 hours and drops the record at 30 days.

use std::path::Path;
use std::time::{Duration, SystemTime};

use super::CredentialError;
use super::login::{Step, Swept, sweep};
use super::login_tests::{NAME, chain, kill_at, listed, login_as, recover_as, soon, stopped};
use super::test_vault::{TestVault, private_tempdir};
use crate::secret_store::{SecretStore as _, StoreError};

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// The entry the intent left under `root` records.
fn intent_entry(root: &Path) -> String {
    let bytes = std::fs::read(root.join("intents").join("p.json")).unwrap();
    let intent: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    intent["entry"].as_str().unwrap().to_owned()
}

/// A login whose create times out after writing its item: one sweep record
/// is left. Returns the recorded entry.
fn timed_out(root: &Path, vault: &TestVault) -> String {
    vault.fail_creates_timed_out();
    let got = login_as(root, chain(vault), NAME, b"late");
    assert_eq!(got, Err(CredentialError::Store(StoreError::TimedOut)));
    vault.allow_creates();
    let records = listed(root, "sweeps");
    assert_eq!(records.len(), 1, "one record: {records:?}");
    records[0].strip_suffix(".json").unwrap().to_owned()
}

fn now() -> SystemTime {
    crate::clock::system_time_or_before_epoch()
}

fn sweep_at(root: &Path, vault: &TestVault, after: Duration) -> Vec<(String, Swept)> {
    sweep(root, chain(vault), NAME, now() + after, soon()).unwrap()
}

fn probed(vault: &TestVault, entry: &str) -> bool {
    vault.log().contains(&format!("exists {entry}"))
}

/// T1: a timed-out create whose item landed: the next sweep deletes it and
/// drops the record.
#[test]
fn t1_a_landed_timed_out_item_is_deleted_by_the_sweep() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    assert!(vault.names().contains(&entry), "landed");
    let got = sweep_at(root.path(), &vault, Duration::ZERO);
    assert_eq!(got, vec![(entry, Swept::Deleted)]);
    assert!(vault.names().is_empty(), "{:?}", vault.names());
    assert!(listed(root.path(), "sweeps").is_empty(), "record dropped");
}

/// T2: an unmarked create found by recovery alone (killed after the create
/// returned, before the mark) becomes a record; the sweep deletes the item.
#[test]
fn t2_recovery_converts_an_unmarked_create_and_the_sweep_deletes_it() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::SecretWritten);
        let got = login_as(root.path(), chain(&vault), NAME, b"new");
        assert_eq!(got, stopped(Step::SecretWritten));
    }
    let entry = intent_entry(root.path());
    assert_eq!(recover_as(root.path(), chain(&vault), NAME), Ok(()));
    assert!(listed(root.path(), "intents").is_empty(), "intent cleared");
    assert_eq!(listed(root.path(), "sweeps"), vec![format!("{entry}.json")]);
    let got = sweep_at(root.path(), &vault, Duration::ZERO);
    assert_eq!(got, vec![(entry, Swept::Deleted)]);
    assert!(vault.names().is_empty());
}

/// T3: a crash after the intent, before the create returned, with the item
/// landing afterwards: recovery converts the intent, and the sweep deletes
/// the item that landed.
#[test]
fn t3_a_crash_before_the_create_returned_is_swept() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::Intended);
        let got = login_as(root.path(), chain(&vault), NAME, b"new");
        assert_eq!(got, stopped(Step::Intended));
    }
    let entry = intent_entry(root.path());
    assert_eq!(recover_as(root.path(), chain(&vault), NAME), Ok(()));
    vault.plant(&entry, b"late");
    let got = sweep_at(root.path(), &vault, Duration::ZERO);
    assert_eq!(got, vec![(entry, Swept::Deleted)]);
    assert!(vault.names().is_empty());
}

/// T4 (unix: a read-only sweeps folder fails the record write): the intent is
/// cleared only after the record is durable, so a failed write keeps it.
#[cfg(unix)]
#[test]
fn t4_a_failed_record_write_keeps_the_intent() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let sweeps = root.path().join("sweeps");
    crate::events::create_private_dir(&sweeps).unwrap();
    std::fs::set_permissions(&sweeps, std::fs::Permissions::from_mode(0o500)).unwrap();
    vault.fail_creates_timed_out();
    let got = login_as(root.path(), chain(&vault), NAME, b"late");
    assert!(got.is_err(), "{got:?}");
    std::fs::set_permissions(&sweeps, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        listed(root.path(), "intents"),
        vec!["p.json"],
        "intent kept"
    );
    assert!(listed(root.path(), "sweeps").is_empty(), "no record");
}

/// T5, T6, T7 and T9: an absent item is probed, then kept by age: under 24
/// hours (and at a negative age, a clock stepped back) silently; from 24
/// hours with a warning; at 30 days a final warning drops the record.
#[test]
fn t5_t9_an_absent_item_is_probed_and_kept_by_age() {
    let cases = [
        (HOUR, Swept::Kept, true),
        (25 * HOUR, Swept::Aging, true),
        (31 * DAY, Swept::Expired, false),
    ];
    for (after, want, kept) in cases {
        let row = format!("{want:?} after {after:?}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        let entry = timed_out(root.path(), &vault);
        assert_eq!(vault.delete(&entry), Ok(()), "{row}: absent");
        let (got, warned) =
            crate::test_log_capture::capture_warnings(|| sweep_at(root.path(), &vault, after));
        assert_eq!(got, vec![(entry.clone(), want)], "{row}");
        assert!(probed(&vault, &entry), "{row}: probed");
        let named = warned.contains(&entry);
        assert_eq!(named, want != Swept::Kept, "{row}: warning {warned:?}");
        assert_eq!(
            listed(root.path(), "sweeps").len(),
            usize::from(kept),
            "{row}"
        );
    }
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    assert_eq!(vault.delete(&entry), Ok(()));
    let past = now() - HOUR;
    let got = sweep(root.path(), chain(&vault), NAME, past, soon()).unwrap();
    assert_eq!(
        got,
        vec![(entry.clone(), Swept::Kept)],
        "clock stepped back"
    );
    assert!(probed(&vault, &entry), "clock stepped back: probed");
    assert_eq!(listed(root.path(), "sweeps").len(), 1);
}

/// T8: a probe that times out or finds the keychain unavailable decides
/// nothing: the record is kept, and a login still works.
#[test]
fn t8_an_undecided_probe_keeps_the_record_and_logins_go_on() {
    for failure in [
        StoreError::TimedOut,
        StoreError::Unavailable("locked".to_owned()),
    ] {
        let row = format!("{failure:?}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        let entry = timed_out(root.path(), &vault);
        vault.fail_exists(Some(failure));
        let got = sweep_at(root.path(), &vault, Duration::ZERO);
        assert_eq!(got, vec![(entry.clone(), Swept::Undecided)], "{row}");
        assert_eq!(listed(root.path(), "sweeps").len(), 1, "{row}: kept");
        assert!(vault.names().contains(&entry), "{row}: not deleted");
        let next = login_as(root.path(), chain(&vault), NAME, b"next");
        assert!(next.is_ok(), "{row}: {next:?}");
    }
}

/// T10: a committed entry (`created` set) is rolled back by recovery and
/// never becomes a record; the positive control in the same row, an unmarked
/// intent, is converted.
#[test]
fn t10_only_an_unmarked_intent_becomes_a_record() {
    for (died, records) in [(Step::Marked, 0), (Step::Intended, 1)] {
        let row = format!("{died:?}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        {
            let _kill = kill_at(died);
            let got = login_as(root.path(), chain(&vault), NAME, b"new");
            assert_eq!(got, stopped(died), "{row}");
        }
        assert_eq!(
            recover_as(root.path(), chain(&vault), NAME),
            Ok(()),
            "{row}"
        );
        assert_eq!(listed(root.path(), "sweeps").len(), records, "{row}");
    }
}

/// T11: a crash after the record is written, before the intent is cleared:
/// the next recovery clears the intent and leaves exactly one record.
#[test]
fn t11_a_crash_between_the_record_and_the_intent_clear_is_finished() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    vault.fail_creates_timed_out();
    {
        let _kill = kill_at(Step::SweepRecorded);
        let got = login_as(root.path(), chain(&vault), NAME, b"late");
        assert_eq!(got, stopped(Step::SweepRecorded));
    }
    vault.allow_creates();
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    assert_eq!(listed(root.path(), "sweeps").len(), 1);
    assert_eq!(recover_as(root.path(), chain(&vault), NAME), Ok(()));
    assert!(listed(root.path(), "intents").is_empty(), "intent cleared");
    assert_eq!(listed(root.path(), "sweeps").len(), 1, "one record");
}

/// T12: a login with a pending record makes no keychain probe or delete for
/// it, and the sweep probes without holding the profile's lock.
#[test]
fn t12_logins_never_probe_and_the_sweep_probes_unlocked() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    let before = vault.log().len();
    assert!(login_as(root.path(), chain(&vault), NAME, b"next").is_ok());
    let during: Vec<String> = vault.log()[before..].to_vec();
    let touched = during.iter().any(|c| c.ends_with(entry.as_str()));
    assert!(!touched, "the login touched the record's entry: {during:?}");
    let (lock, _pin) = super::files::lock_path(root.path(), NAME).unwrap();
    vault.on_call(Box::new(move || {
        let free = crate::fs_lock::ExclusiveFileLock::acquire_until(
            &lock,
            Duration::from_secs(1),
            std::time::Instant::now(),
        );
        assert!(
            free.is_ok(),
            "the sweep held the profile lock while probing or deleting"
        );
    }));
    let got = sweep_at(root.path(), &vault, Duration::ZERO);
    assert_eq!(got, vec![(entry.clone(), Swept::Deleted)]);
    assert!(probed(&vault, &entry), "probed");
    assert!(vault.log().contains(&format!("delete {entry}")), "deleted");
}

/// T13: a create that lands after a first absent probe: the first sweep keeps
/// the record, and the next one deletes the item.
#[test]
fn t13_a_create_landing_after_an_absent_probe_is_deleted_next_time() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    assert_eq!(vault.delete(&entry), Ok(()));
    let first = sweep_at(root.path(), &vault, HOUR);
    assert_eq!(first, vec![(entry.clone(), Swept::Kept)]);
    vault.plant(&entry, b"late");
    let next = sweep_at(root.path(), &vault, 2 * HOUR);
    assert_eq!(next, vec![(entry, Swept::Deleted)]);
    assert!(vault.names().is_empty());
    assert!(listed(root.path(), "sweeps").is_empty());
}

/// T14: a failed delete keeps the record; a crash after a successful delete,
/// before the record is dropped, leaves the record, which the next sweep
/// probes absent and keeps until its horizon.
#[test]
fn t14_a_failed_delete_or_a_crash_after_it_keeps_the_record() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    vault.fail_deletes();
    let got = sweep_at(root.path(), &vault, Duration::ZERO);
    assert_eq!(got, vec![(entry.clone(), Swept::Undecided)]);
    assert_eq!(
        listed(root.path(), "sweeps").len(),
        1,
        "kept after a failed delete"
    );
    vault.allow_deletes();
    {
        let _kill = kill_at(Step::SweepDeleted);
        let got = sweep(root.path(), chain(&vault), NAME, now(), soon());
        assert_eq!(got, stopped(Step::SweepDeleted));
    }
    assert!(vault.names().is_empty(), "deleted");
    assert_eq!(
        listed(root.path(), "sweeps").len(),
        1,
        "record left by the crash"
    );
    let again = sweep_at(root.path(), &vault, HOUR);
    assert_eq!(again, vec![(entry, Swept::Kept)]);
}

/// A keychain create answering `Exists` at the fresh name proves the item is
/// NOT this login's: no record is made, the intent is cleared, and a later
/// sweep leaves the item byte-identical.
#[test]
fn an_item_already_at_the_chosen_name_is_never_queued_for_deletion() {
    let root = private_tempdir().unwrap();
    let vault = std::sync::Arc::new(TestVault::working());
    let dir = root.path().to_path_buf();
    let plant = vault.clone();
    {
        let _hook = super::login_tests::at_step(move |step| {
            if step == Step::Intended {
                plant.plant(&intent_entry(&dir), b"foreign");
            }
            false
        });
        let got = login_as(root.path(), chain(&vault), NAME, b"new");
        assert_eq!(got, Err(CredentialError::Store(StoreError::Exists)));
    }
    assert!(listed(root.path(), "intents").is_empty(), "intent cleared");
    assert!(listed(root.path(), "sweeps").is_empty(), "no record");
    let entry = vault.names().pop().unwrap();
    assert!(sweep_at(root.path(), &vault, Duration::ZERO).is_empty());
    let kept = super::read_secret(chain(&vault), &entry).unwrap();
    assert_eq!(kept.expose_bytes(), b"foreign");
}

/// A record path for the live entry that cannot be removed (a directory sits
/// there) is skipped with a warning, and the profile's other records are
/// still swept.
#[test]
fn an_unremovable_live_record_is_skipped_and_the_rest_are_swept() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    let live = login_as(root.path(), chain(&vault), NAME, b"live")
        .unwrap()
        .entry;
    let blocked = root.path().join("sweeps").join(format!("{live}.json"));
    std::fs::create_dir(&blocked).unwrap();
    let (got, warned) = crate::test_log_capture::capture_warnings(|| {
        sweep(root.path(), chain(&vault), NAME, now(), soon())
    });
    let got = got.expect("the sweep finishes");
    assert_eq!(got, vec![(entry, Swept::Deleted)], "the other record swept");
    assert!(warned.contains(&live), "the live one named: {warned:?}");
    assert!(
        vault.names().contains(&live),
        "the live entry is never deleted"
    );
}

/// A live entry's record that reads as a valid one but cannot be removed (its
/// folder is read-only) is never acted on, on this sweep or the next: the
/// live item is not deleted. A directory at the record path cannot show this,
/// since a fallthrough would only find it unreadable.
#[cfg(unix)]
#[test]
fn a_readable_unremovable_live_record_is_never_acted_on() {
    use std::os::unix::fs::PermissionsExt as _;
    // Root ignores folder permissions, so the removal cannot be made to fail.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let live = login_as(root.path(), chain(&vault), NAME, b"live")
        .unwrap()
        .entry;
    let sweeps = root.path().join("sweeps");
    std::fs::create_dir_all(&sweeps).unwrap();
    std::fs::set_permissions(&sweeps, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = serde_json::json!({ "entry": live, "started_at": 0 }).to_string();
    crate::config_persistence::write_atomic(
        &sweeps.join(format!("{live}.json")),
        record.as_bytes(),
        crate::config_persistence::FileMode::Private,
        crate::config_persistence::Symlink::Replace,
    )
    .unwrap();
    std::fs::set_permissions(&sweeps, std::fs::Permissions::from_mode(0o500)).unwrap();
    let runs: Vec<_> = (0..2)
        .map(|_| {
            crate::test_log_capture::capture_warnings(|| {
                sweep(root.path(), chain(&vault), NAME, now(), soon())
            })
        })
        .collect();
    std::fs::set_permissions(&sweeps, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (got, warned) in runs {
        assert_eq!(got, Ok(Vec::new()), "nothing acted on");
        assert!(warned.contains(&live), "the live one named: {warned:?}");
    }
    assert!(
        vault.names().contains(&live),
        "the live entry is never deleted"
    );
    assert!(!probed(&vault, &live), "the live item is never probed");
    assert_eq!(
        listed(root.path(), "sweeps"),
        vec![format!("{live}.json")],
        "the record stays in place"
    );
}

/// A record that cannot be read as one is skipped with a warning, and the
/// profile's other records are still swept.
#[test]
fn a_corrupt_record_is_skipped_and_the_rest_are_swept() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = timed_out(root.path(), &vault);
    let id = entry.split('.').next().unwrap();
    let corrupt = format!("{id}.{NAME}.{}", "0".repeat(32));
    let target = root.path().join("sweeps").join(format!("{corrupt}.json"));
    let (private, link) = (
        crate::config_persistence::FileMode::Private,
        crate::config_persistence::Symlink::Replace,
    );
    crate::config_persistence::write_atomic(&target, b"{\"started_at\":", private, link).unwrap();
    let (got, warned) =
        crate::test_log_capture::capture_warnings(|| sweep_at(root.path(), &vault, Duration::ZERO));
    assert_eq!(got, vec![(entry, Swept::Deleted)], "the valid record swept");
    assert!(
        warned.contains(&corrupt),
        "the corrupt one named: {warned:?}"
    );
    assert_eq!(
        listed(root.path(), "sweeps"),
        vec![format!("{corrupt}.json")]
    );
}

/// A record of profile `p.b` starts with profile `p`'s prefix but is not in
/// its namespace: a sweep of `p` leaves that item byte-identical and its
/// record in place, and the sweep of `p.b` itself deletes it.
#[test]
fn a_dotted_profile_record_is_never_swept_by_its_prefix_profile() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let other = format!("{NAME}.b");
    vault.fail_creates_timed_out();
    let got = login_as(root.path(), chain(&vault), &other, b"late");
    assert_eq!(got, Err(CredentialError::Store(StoreError::TimedOut)));
    vault.allow_creates();
    let records = listed(root.path(), "sweeps");
    assert_eq!(records.len(), 1, "one record: {records:?}");
    let entry = records[0].strip_suffix(".json").unwrap().to_owned();
    assert!(sweep_at(root.path(), &vault, Duration::ZERO).is_empty());
    let kept = super::read_secret(chain(&vault), &entry).unwrap();
    assert_eq!(kept.expose_bytes(), b"late");
    assert_eq!(listed(root.path(), "sweeps").len(), 1, "record kept");
    let got = sweep(root.path(), chain(&vault), &other, now(), soon()).unwrap();
    assert_eq!(got, vec![(entry, Swept::Deleted)]);
    assert!(vault.names().is_empty());
}
