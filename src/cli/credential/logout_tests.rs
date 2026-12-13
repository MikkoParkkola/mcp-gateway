// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Local logout: the entry goes first, the metadata after, both under the
//! profile's lock, and a stop between them is finished by a second logout.

use std::path::Path;
use std::time::{Duration, Instant};

use super::login::Step;
use super::login_tests::{
    NAME, ORIGIN, at_step, chain, kill_at, listed, login_as, login_files, settled, soon, stopped,
};
use super::logout::{Logged, logout};
use super::test_vault::{TestVault, private_tempdir};
use super::{
    Backend, CredentialError, Profile, files, read_profile, read_secret, write_profile,
    write_secret,
};
use crate::fs_lock::ExclusiveFileLock;
use crate::secret_store::{SecretStore as _, StoreError, StoreKind};

fn out(root: &Path, keychain: Option<Backend<'_>>) -> Result<Logged, CredentialError> {
    logout(root, keychain, NAME, soon())
}

/// L1: on files, logout removes the key file and the profile; a second
/// logout finds none.
#[test]
fn logout_removes_the_key_file_and_the_profile() {
    let root = private_tempdir().unwrap();
    login_files(root.path(), b"k").unwrap();
    assert_eq!(out(root.path(), None), Ok(Logged::Removed), "L1: first");
    settled(root.path(), "L1", None, 0);
    assert!(listed(root.path(), "profiles").is_empty(), "L1: profile");
    assert_eq!(out(root.path(), None), Ok(Logged::NoProfile), "L1: second");
}

/// L2: on the keychain, the vault sees a delete of the profile's entry.
#[test]
fn logout_deletes_the_keychain_entry() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let entry = login_as(root.path(), chain(&vault), NAME, b"k")
        .unwrap()
        .entry;
    assert_eq!(out(root.path(), Some(chain(&vault))), Ok(Logged::Removed));
    assert!(vault.log().contains(&format!("delete {entry}")), "L2 log");
    assert!(vault.names().is_empty(), "L2: vault");
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "L2: profile");
}

/// L3: stopped right after the entry delete, the key is gone and the profile
/// is still there, on both stores. The metadata never goes first.
#[test]
fn the_entry_is_deleted_before_the_metadata() {
    let root = private_tempdir().unwrap();
    login_files(root.path(), b"k").unwrap();
    {
        let _kill = kill_at(Step::EntryDeleted);
        let got = out(root.path(), None);
        assert_eq!(got, stopped(Step::EntryDeleted), "L3 files: the stop");
    }
    assert!(
        listed(root.path(), "credentials").is_empty(),
        "L3 files: key"
    );
    assert!(
        read_profile(root.path(), NAME).unwrap().is_some(),
        "L3 files"
    );

    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    login_as(root.path(), chain(&vault), NAME, b"k").unwrap();
    {
        let _kill = kill_at(Step::EntryDeleted);
        let got = out(root.path(), Some(chain(&vault)));
        assert_eq!(got, stopped(Step::EntryDeleted), "L3 keychain: the stop");
    }
    assert!(vault.names().is_empty(), "L3 keychain: key");
    assert!(
        read_profile(root.path(), NAME).unwrap().is_some(),
        "L3 chain"
    );
}

/// L4: stopped after the first delete, a second logout finishes: Removed,
/// nothing left.
#[test]
fn a_logout_stopped_after_its_first_delete_is_finished_by_the_next() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    login_as(root.path(), chain(&vault), NAME, b"k").unwrap();
    {
        let _kill = kill_at(Step::EntryDeleted);
        assert!(out(root.path(), Some(chain(&vault))).is_err(), "L4: stop");
    }
    assert!(vault.names().is_empty(), "L4: the key goes first");
    assert_eq!(out(root.path(), Some(chain(&vault))), Ok(Logged::Removed));
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "L4: profile");
    assert!(listed(root.path(), "intents").is_empty(), "L4: intents");
    assert_eq!(out(root.path(), Some(chain(&vault))), Ok(Logged::NoProfile));
}

/// L5: a profile whose key is already absent is still removed.
#[test]
fn an_absent_entry_does_not_stop_the_profile_going() {
    let root = private_tempdir().unwrap();
    let planted = |backend, entry: &str| Profile {
        origin: ORIGIN.to_owned(),
        entry: entry.to_owned(),
        backend,
    };
    write_profile(root.path(), NAME, &planted(StoreKind::Files, "p.gone")).unwrap();
    assert_eq!(out(root.path(), None), Ok(Logged::Removed), "L5 files");
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "L5 files");

    let vault = TestVault::working();
    let entry = login_as(root.path(), chain(&vault), NAME, b"k")
        .unwrap()
        .entry;
    vault.delete(&entry).unwrap();
    let got = out(root.path(), Some(chain(&vault)));
    assert_eq!(got, Ok(Logged::Removed), "L5 keychain");
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "L5 keychain");
}

/// L6: a login killed after its secret write, then a logout: the leftover is
/// reconciled first, then the profile goes; nothing is left.
#[test]
fn logout_reconciles_a_leftover_login_first() {
    for relogin in [false, true] {
        let row = format!("L6 relogin {relogin}");
        let root = private_tempdir().unwrap();
        if relogin {
            login_files(root.path(), b"old").unwrap();
        }
        {
            let _kill = kill_at(Step::SecretWritten);
            assert!(login_files(root.path(), b"new").is_err(), "{row}: stop");
        }
        let want = if relogin {
            Logged::Removed
        } else {
            Logged::NoProfile
        };
        assert_eq!(out(root.path(), None), Ok(want), "{row}");
        settled(root.path(), &row, None, 0);
    }
}

/// L7: with no profile, nothing is created and nothing fails.
#[test]
fn logout_without_a_profile_changes_nothing() {
    let root = private_tempdir().unwrap();
    assert_eq!(out(root.path(), None), Ok(Logged::NoProfile));
    for sub in ["credentials", "profiles", "intents"] {
        assert!(listed(root.path(), sub).is_empty(), "L7: {sub}");
    }
    assert!(listed(root.path(), "locks").is_empty(), "L7: no lock made");
}

/// L6, keychain: a first keychain login stopped after its mark, then a
/// logout: the proven entry and the intent both go.
#[test]
fn logout_reconciles_a_leftover_keychain_login() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::Marked);
        assert!(login_as(root.path(), chain(&vault), NAME, b"k").is_err());
    }
    assert_eq!(vault.names().len(), 1, "L6 keychain: setup");
    let got = out(root.path(), Some(chain(&vault)));
    assert_eq!(got, Ok(Logged::NoProfile), "L6 keychain");
    assert!(vault.names().is_empty(), "L6 keychain: entry");
    assert!(
        listed(root.path(), "intents").is_empty(),
        "L6 keychain: intent"
    );
}

/// L8b: the profile's lock is still held between the two deletes.
#[test]
fn the_lock_is_held_between_the_two_deletes() {
    let root = private_tempdir().unwrap();
    login_files(root.path(), b"k").unwrap();
    let (path, _pin) = files::lock_path(root.path(), NAME).unwrap();
    let free = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (seen, reached) = (free.clone(), ran.clone());
    let _hook = at_step(move |step| {
        if step == Step::EntryDeleted {
            let got = ExclusiveFileLock::try_acquire(&path);
            seen.store(got.is_ok(), std::sync::atomic::Ordering::SeqCst);
            reached.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        false
    });
    assert_eq!(out(root.path(), None), Ok(Logged::Removed), "L8b");
    assert!(ran.load(std::sync::atomic::Ordering::SeqCst), "L8b: hook");
    assert!(
        !free.load(std::sync::atomic::Ordering::SeqCst),
        "L8b: lock free"
    );
    let (again, _pin) = files::lock_path(root.path(), NAME).unwrap();
    assert!(
        ExclusiveFileLock::try_acquire(&again).is_ok(),
        "L8b: released"
    );
}

/// L13: a profile copied from another root, naming that root's keychain
/// entry, is refused: the original's key is never deleted.
#[test]
fn a_copied_profile_never_deletes_another_roots_key() {
    let (original, copy) = (private_tempdir().unwrap(), private_tempdir().unwrap());
    let vault = TestVault::working();
    let theirs = login_as(original.path(), chain(&vault), NAME, b"theirs").unwrap();
    login_as(copy.path(), chain(&vault), NAME, b"mine").unwrap();
    write_profile(copy.path(), NAME, &theirs).unwrap();
    let got = out(copy.path(), Some(chain(&vault)));
    assert!(got.is_err(), "L13: {got:?}");
    assert!(vault.names().contains(&theirs.entry), "L13: their key");
    assert!(read_profile(copy.path(), NAME).unwrap().is_some(), "L13");
}

/// L8: two logouts racing one profile: one removes it, the other finds none.
#[test]
fn two_racing_logouts_remove_the_profile_once() {
    let root = private_tempdir().unwrap();
    login_files(root.path(), b"k").unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let runs: Vec<_> = (0..2)
        .map(|_| {
            let (path, barrier) = (root.path().to_path_buf(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let until = Instant::now() + crate::test_wait::HANG_BOUND;
                logout(&path, None, NAME, until)
            })
        })
        .collect();
    let mut got: Vec<_> = runs.into_iter().map(|r| r.join().unwrap()).collect();
    got.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(got, vec![Ok(Logged::NoProfile), Ok(Logged::Removed)], "L8");
    settled(root.path(), "L8", None, 0);
}

/// L9: while another holder has the profile's lock past the deadline, logout
/// fails busy and touches nothing.
#[test]
fn logout_waits_on_the_login_lock_then_fails_busy() {
    let root = private_tempdir().unwrap();
    login_files(root.path(), b"k").unwrap();
    let (path, _pin) = files::lock_path(root.path(), NAME).unwrap();
    let held = ExclusiveFileLock::acquire(&path).unwrap();
    // limit-under-test (fires-only): logout must wait out this deadline while the lock is held
    let wait = Duration::from_millis(300);
    let began = Instant::now();
    let got = logout(root.path(), None, NAME, began + wait);
    assert!(began.elapsed() >= wait, "L9: gave up early");
    assert_eq!(got, Err(CredentialError::Store(StoreError::Busy)), "L9");
    drop(held);
    settled(root.path(), "L9", Some(b"k"), 1);
}

/// L10: a failed keychain delete keeps the profile, so a retry can finish.
#[test]
fn a_failed_entry_delete_keeps_the_profile() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    login_as(root.path(), chain(&vault), NAME, b"k").unwrap();
    vault.fail_deletes();
    assert!(out(root.path(), Some(chain(&vault))).is_err(), "L10: error");
    assert!(read_profile(root.path(), NAME).unwrap().is_some(), "L10");
    assert_eq!(vault.names().len(), 1, "L10: key kept");
    vault.allow_deletes();
    assert_eq!(out(root.path(), Some(chain(&vault))), Ok(Logged::Removed));
}

/// L11: a keychain profile with no keychain to ask is unavailable, never absent.
#[test]
fn an_unreachable_keychain_is_not_an_absent_entry() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    login_as(root.path(), chain(&vault), NAME, b"k").unwrap();
    let got = out(root.path(), None);
    let unavailable = matches!(got, Err(CredentialError::Store(StoreError::Unavailable(_))));
    assert!(unavailable, "L11: {got:?}");
    assert!(read_profile(root.path(), NAME).unwrap().is_some(), "L11");
    assert_eq!(vault.names().len(), 1, "L11: key kept");
}

/// L12: an intent naming another store than the profile is refused, and
/// nothing is deleted.
#[test]
fn an_intent_for_another_store_stops_the_logout() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::SecretWritten);
        assert!(login_as(root.path(), chain(&vault), NAME, b"k").is_err());
    }
    let planted = Profile {
        origin: ORIGIN.to_owned(),
        entry: "p.real".to_owned(),
        backend: StoreKind::Files,
    };
    let files = Backend::Files { root: root.path() };
    write_secret(files, "p.real", b"live").unwrap();
    write_profile(root.path(), NAME, &planted).unwrap();
    let got = out(root.path(), Some(chain(&vault)));
    let refused = CredentialError::Refused("the login intent names another store");
    assert_eq!(got, Err(refused), "L12");
    assert!(read_profile(root.path(), NAME).unwrap().is_some(), "L12");
    assert_eq!(vault.names().len(), 1, "L12: key kept");
    let live = read_secret(files, "p.real").unwrap();
    assert_eq!(live.expose_bytes(), b"live", "L12: the live key");
}
