// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-10118.REPLACE.8 rows R3, R4, R5, R6, R7, R9 (design W6-W12): the
//! previous key's delete fails, finds nothing, runs with an unavailable
//! keychain, or follows a stopped login; recovery deletes only what the intent
//! records and never calls an absent entry a failure.

use super::login::{PreviousKey, Step, login, select_backend};
use super::login_tests::{NAME, ORIGIN, chain, kill_at, listed, login_as, soon, stopped};
use super::logout::{Logged, logout};
use super::test_vault::{TestVault, private_tempdir};
use super::{
    Backend, CredentialError, Profile, read_profile, read_secret, write_profile, write_secret,
};
use crate::secret_store::{SecretStore as _, StoreError, StoreKind};

const OTHER: &str = "https://other.test";

/// A profile with key A, then a login of key B whose delete of A fails.
fn left_behind(root: &std::path::Path, vault: &TestVault) -> (String, String) {
    let old = login_as(root, chain(vault), NAME, b"key-a").unwrap().entry;
    vault.fail_deletes();
    let got = login(root, chain(vault), NAME, OTHER, b"key-b", soon());
    let (profile, previous) = got.unwrap();
    assert_eq!(previous, PreviousKey::Left, "R3: the previous key's fate");
    (old, profile.entry)
}

/// The vault's item names, sorted, to compare whole sets (A3, A4).
fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

/// R3: a failed delete after activation still logs in: both entries exist, the
/// profile names the new one, the intent is kept; the next login deletes the
/// old one and clears it; so does a logout, which leaves no profile.
#[test]
fn a_failed_delete_is_kept_and_finished_by_the_next_login_or_logout() {
    for next_is_logout in [false, true] {
        let row = format!("R3 logout {next_is_logout}");
        let root = private_tempdir().unwrap();
        let vault = TestVault::working();
        let (old, new) = left_behind(root.path(), &vault);
        assert_eq!(
            vault.names(),
            sorted(vec![old.clone(), new.clone()]),
            "{row}: both entries"
        );
        let profile = read_profile(root.path(), NAME).unwrap().unwrap();
        assert_eq!(profile.entry, new, "{row}: the profile names the new key");
        assert_eq!(
            listed(root.path(), "intents"),
            vec!["p.json"],
            "{row}: intent kept"
        );
        vault.allow_deletes();
        if next_is_logout {
            let got = logout(root.path(), Some(chain(&vault)), NAME, soon());
            assert_eq!(got, Ok(Logged::Removed), "{row}");
            assert!(vault.names().is_empty(), "{row}: {:?}", vault.names());
            assert_eq!(
                read_profile(root.path(), NAME),
                Ok(None),
                "{row}: the profile is gone"
            );
        } else {
            let got = login(root.path(), chain(&vault), NAME, OTHER, b"key-c", soon());
            let (third, previous) = got.unwrap();
            assert_eq!(previous, PreviousKey::Removed, "{row}");
            assert_eq!(
                vault.names(),
                vec![third.entry.clone()],
                "{row}: only the newest key"
            );
            let live = read_profile(root.path(), NAME).unwrap().unwrap();
            assert_eq!(live.entry, third.entry, "{row}: the profile names it");
        }
        assert!(listed(root.path(), "intents").is_empty(), "{row}: intent");
    }
}

/// R4: a previous entry already gone counts as deleted.
#[test]
fn a_previous_entry_already_absent_counts_as_deleted() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let old = login_as(root.path(), chain(&vault), NAME, b"key-a")
        .unwrap()
        .entry;
    vault.delete(&old).unwrap();
    let got = login(root.path(), chain(&vault), NAME, OTHER, b"key-b", soon());
    let (profile, previous) = got.unwrap();
    assert_eq!(previous, PreviousKey::Removed);
    assert_eq!(
        vault.names(),
        vec![profile.entry.clone()],
        "R4: the new key only"
    );
    assert!(listed(root.path(), "intents").is_empty(), "R4: intent");
}

/// R5: only the intent's recorded entry goes; an item nothing records stays.
#[test]
fn only_the_recorded_previous_entry_is_deleted() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    assert!(login_as(root.path(), chain(&vault), NAME, b"key-a").is_ok());
    vault.plant("bystander", b"not ours");
    let (profile, _) = login(root.path(), chain(&vault), NAME, OTHER, b"key-b", soon()).unwrap();
    let want = sorted(vec!["bystander".to_owned(), profile.entry]);
    assert_eq!(vault.names(), want, "R5: the bystander and the new key");
}

/// R6: with the keychain unavailable the run changes nothing (profile, items
/// and intent compared whole before and after) and keeps the intent; with the
/// keychain back, the cleanup finishes.
#[test]
fn an_unavailable_keychain_keeps_the_intent_and_deletes_nothing() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    left_behind(root.path(), &vault);
    let state = || {
        let intent = std::fs::read(root.path().join("intents/p.json")).ok();
        (
            read_profile(root.path(), NAME).unwrap(),
            vault.names(),
            listed(root.path(), "intents"),
            intent,
        )
    };
    let before = state();
    let got = logout(root.path(), None, NAME, soon());
    let unavailable = matches!(got, Err(CredentialError::Store(StoreError::Unavailable(_))));
    assert!(unavailable, "R6: {got:?}");
    assert_eq!(state(), before, "R6: the unavailable run changed something");
    assert_eq!(before.2, vec!["p.json"], "R6: the intent is kept");
    vault.allow_deletes();
    assert_eq!(
        logout(root.path(), Some(chain(&vault)), NAME, soon()),
        Ok(Logged::Removed)
    );
    assert!(vault.names().is_empty(), "R6: {:?}", vault.names());
}

/// R7: a create that timed out never reaches the previous key: no delete of it,
/// and the fault was reached (the vault holds the entry the create landed).
#[test]
fn a_timed_out_write_leaves_the_previous_key_alone() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let old = login_as(root.path(), chain(&vault), NAME, b"key-a")
        .unwrap()
        .entry;
    vault.fail_creates_timed_out();
    let got = login(root.path(), chain(&vault), NAME, OTHER, b"key-b", soon());
    assert_eq!(
        got.map(|_| ()),
        Err(CredentialError::Store(StoreError::TimedOut)),
        "R7"
    );
    assert_eq!(
        vault.names().len(),
        2,
        "R7: the timed-out create landed: {:?}",
        vault.names()
    );
    let profile = read_profile(root.path(), NAME).unwrap().unwrap();
    assert_eq!(
        (profile.origin.as_str(), profile.entry),
        (ORIGIN, old.clone())
    );
    assert!(vault.names().contains(&old), "R7: the previous key is gone");
    assert!(
        !vault.log().contains(&format!("delete {old}")),
        "R7: {:?}",
        vault.log()
    );
}

/// R12: a profile restored from elsewhere may name an entry that is not this
/// profile's own (another name, or not `<name>.<32 hex>`): the relogin leaves it
/// alone, on files as on the keychain, and the new key still goes live.
#[test]
fn a_previous_entry_outside_the_profile_key_space_is_left_alone() {
    for foreign in [
        "other.row",
        "p.not-hex",
        "p.0123456789abcdef0123456789abcdeg",
    ] {
        let root = private_tempdir().unwrap();
        let files = Backend::Files { root: root.path() };
        write_secret(files, foreign, b"theirs").unwrap();
        let named = Profile {
            origin: ORIGIN.to_owned(),
            entry: foreign.to_owned(),
            backend: StoreKind::Files,
        };
        write_profile(root.path(), NAME, &named).unwrap();
        let got = login(root.path(), files, NAME, OTHER, b"key-b", soon());
        let (profile, previous) = got.unwrap();
        assert_eq!(previous, PreviousKey::None, "R12 {foreign}");
        let theirs = read_secret(files, foreign).map(|k| k.expose_bytes().to_vec());
        assert_eq!(
            theirs,
            Ok(b"theirs".to_vec()),
            "R12 {foreign}: the foreign entry was deleted"
        );
        assert_eq!(
            profile.origin, OTHER,
            "R12 {foreign}: the new login is live"
        );
        assert!(
            listed(root.path(), "intents").is_empty(),
            "R12 {foreign}: intent"
        );
    }
}

/// R11: a first login stopped on files leaves an intent and no profile; the
/// next login must keep to files even when a keychain now answers, or the
/// leftover intent (which names files) would block it for good. With nothing
/// pending, the same working keychain is chosen (A1: both sides).
#[test]
fn a_stopped_files_login_pins_the_next_selection_to_files() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let files = Backend::Files { root: root.path() };
    {
        let _kill = kill_at(Step::Marked);
        let got = login(root.path(), files, NAME, ORIGIN, b"key-a", soon());
        assert_eq!(got.map(|_| ()), stopped(Step::Marked), "R11: the stop");
    }
    assert_eq!(
        read_profile(root.path(), NAME),
        Ok(None),
        "R11: no profile yet"
    );
    let got = select_backend(root.path(), NAME, Some(chain(&vault)));
    assert!(
        matches!(got, Ok(Backend::Files { .. })),
        "R11: a pending files intent"
    );
    let fresh = private_tempdir().unwrap();
    let got = select_backend(fresh.path(), NAME, Some(chain(&vault)));
    assert!(
        matches!(got, Ok(Backend::Keychain { .. })),
        "R11: nothing pending"
    );
}

/// R9: a login stopped after its key write, then a logout: the logout
/// reconciles first, then removes the profile; nothing is left.
#[test]
fn a_logout_reconciles_a_stopped_login_first() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    assert!(login_as(root.path(), chain(&vault), NAME, b"key-a").is_ok());
    {
        let _kill = kill_at(Step::Marked);
        let got = login(root.path(), chain(&vault), NAME, OTHER, b"key-b", soon());
        assert_eq!(got.map(|_| ()), stopped(Step::Marked), "R9: the stop");
    }
    assert_eq!(vault.names().len(), 2, "R9: both entries before the logout");
    assert_eq!(
        logout(root.path(), Some(chain(&vault)), NAME, soon()),
        Ok(Logged::Removed)
    );
    assert!(vault.names().is_empty(), "R9: {:?}", vault.names());
    assert_eq!(read_profile(root.path(), NAME), Ok(None), "R9: profile");
    assert!(listed(root.path(), "intents").is_empty(), "R9: intent");
}
