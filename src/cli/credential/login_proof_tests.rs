// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The ownership proof a login's rollback deletes on: an entry without it
//! stays byte-identical, an inconclusive check keeps the intent, a late call
//! from an earlier login touches only that login's own name, and the store id
//! keeps roots apart.

use std::path::Path;

use super::login::Step;
use super::login_tests::{
    NAME, at_step, chain, kill_at, listed, login_as, login_files, recover_as, settled,
    settled_chain, stopped,
};
use super::test_vault::{TestVault, private_tempdir};
use super::{Backend, CredentialError, read_secret, write_secret};
use crate::secret_store::{SecretStore as _, StoreError};

/// The entry the intent left under `root` records.
fn intent_entry(root: &Path) -> String {
    let bytes = std::fs::read(root.join("intents").join("p.json")).unwrap();
    let intent: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    intent["entry"].as_str().unwrap().to_owned()
}

fn files_value(root: &Path, entry: &str) -> Vec<u8> {
    let files = Backend::Files { root };
    read_secret(files, entry).unwrap().expose_bytes().to_vec()
}

/// Rows 5 and 7: a foreign file planted at the chosen name after the scratch
/// is written survives byte-identical. Planted with the login going on, the
/// link refuses with `Exists` and no intent or scratch is left; with the login
/// killed there, recovery removes only the scratch.
#[test]
fn a_foreign_file_at_the_chosen_name_survives() {
    for killed in [false, true] {
        let row = format!("killed {killed}");
        let root = private_tempdir().unwrap();
        let dir = root.path().to_path_buf();
        let planted = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let seen = planted.clone();
        let got = {
            let _hook = at_step(move |step| {
                if step != Step::ScratchWritten {
                    return false;
                }
                let entry = intent_entry(&dir);
                let files = Backend::Files { root: &dir };
                assert_eq!(write_secret(files, &entry, b"foreign"), Ok(()));
                *seen.borrow_mut() = entry;
                killed
            });
            login_files(root.path(), b"new")
        };
        let entry = planted.borrow().clone();
        if killed {
            assert_eq!(got, stopped(Step::ScratchWritten), "{row}");
            let files = Backend::Files { root: root.path() };
            assert_eq!(recover_as(root.path(), files, NAME), Ok(()), "{row}");
        } else {
            assert_eq!(
                got,
                Err(CredentialError::Store(StoreError::Exists)),
                "{row}"
            );
        }
        assert_eq!(files_value(root.path(), &entry), b"foreign", "{row}");
        settled(root.path(), &row, None, 1);
    }
}

/// Row 8: an item at the chosen keychain name before the create (the state an
/// `Exists` and a crash before the intent clear leave): recovery has no
/// `created` mark, so it deletes nothing and converts the intent into a sweep
/// record. The item stays byte-identical until a sweep, which may delete it.
#[test]
fn an_unmarked_keychain_item_is_kept_byte_identical() {
    let root = private_tempdir().unwrap();
    let vault = std::rc::Rc::new(TestVault::working());
    let dir = root.path().to_path_buf();
    let plant = vault.clone();
    {
        let _hook = at_step(move |step| {
            if step == Step::Intended {
                plant.plant(&intent_entry(&dir), b"foreign");
            }
            step == Step::Intended
        });
        let got = login_as(root.path(), chain(&vault), NAME, b"new");
        assert_eq!(got, stopped(Step::Intended));
    }
    let entry = intent_entry(root.path());
    assert_eq!(recover_as(root.path(), chain(&vault), NAME), Ok(()));
    let kept = read_secret(chain(&vault), &entry).unwrap();
    assert_eq!(kept.expose_bytes(), b"foreign");
    settled_chain(root.path(), &vault, "row 8", None, 1);
    assert!(vault.log().is_empty(), "{:?}", vault.log());
}

/// Row 9: a keychain create that timed out is a failed create: no `created`
/// mark, so its item, which landed anyway, is kept and the intent cleared; the
/// next login works and keeps it too.
#[test]
fn a_timed_out_create_that_lands_is_kept() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    vault.fail_creates_timed_out();
    let got = login_as(root.path(), chain(&vault), NAME, b"late");
    assert_eq!(got, Err(CredentialError::Store(StoreError::TimedOut)));
    settled_chain(root.path(), &vault, "timed out", None, 1);
    vault.allow_creates();
    assert!(login_as(root.path(), chain(&vault), NAME, b"next").is_ok());
    settled_chain(root.path(), &vault, "next", Some(b"next"), 2);
    let log = vault.log();
    assert!(!log.iter().any(|c| c.starts_with("delete")), "{log:?}");
}

/// Rows 10 and 11: late calls from an earlier login, landing after a newer
/// login finished, touch only the earlier login's own name: a delayed
/// rollback delete and a delayed create both miss the newer entry.
#[test]
fn a_late_call_from_an_earlier_login_touches_only_its_own_name() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::Marked);
        let got = login_as(root.path(), chain(&vault), NAME, b"first");
        assert_eq!(got, stopped(Step::Marked));
    }
    let earlier = intent_entry(root.path());
    let newer = login_as(root.path(), chain(&vault), NAME, b"second").unwrap();
    assert_ne!(newer.entry, earlier, "a fresh name");
    assert_eq!(vault.delete(&earlier), Ok(()), "the late delete");
    vault.plant(&earlier, b"first");
    let live = read_secret(chain(&vault), &newer.entry).unwrap();
    assert_eq!(live.expose_bytes(), b"second", "the newer entry");
    settled_chain(root.path(), &vault, "late", Some(b"second"), 2);
}

/// Row 3: two roots on one keychain each keep only their own items across a
/// crash: a recovery under one root never deletes the other's.
#[test]
fn two_roots_on_one_keychain_keep_their_own_items() {
    let (one, two) = (private_tempdir().unwrap(), private_tempdir().unwrap());
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::Marked);
        let got = login_as(one.path(), chain(&vault), NAME, b"one");
        assert_eq!(got, stopped(Step::Marked));
    }
    assert!(login_as(two.path(), chain(&vault), NAME, b"two").is_ok());
    assert_eq!(recover_as(one.path(), chain(&vault), NAME), Ok(()));
    settled_chain(one.path(), &vault, "one", None, 1);
    settled_chain(two.path(), &vault, "two", Some(b"two"), 1);
}

/// Row 4: a copied root (its store id names another path) refuses keychain
/// logins and writes nothing; two first uses of a root at once publish one id.
#[test]
fn a_copied_root_refuses_and_first_uses_agree_on_one_id() {
    let (root, copy) = (private_tempdir().unwrap(), private_tempdir().unwrap());
    let vault = TestVault::working();
    assert!(login_as(root.path(), chain(&vault), NAME, b"k").is_ok());
    let id = std::fs::read(root.path().join("store").join("id.json")).unwrap();
    crate::events::create_private_dir(&copy.path().join("store")).unwrap();
    let target = copy.path().join("store").join("id.json");
    let (private, link) = (
        crate::config_persistence::FileMode::Private,
        crate::config_persistence::Symlink::Replace,
    );
    crate::config_persistence::write_atomic(&target, &id, private, link).unwrap();
    let got = login_as(copy.path(), chain(&vault), NAME, b"copy");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert_eq!(vault.names().len(), 1, "nothing written");

    let shared = private_tempdir().unwrap();
    let vault = TestVault::working();
    let ids: Vec<String> = std::thread::scope(|s| {
        let runs: Vec<_> = ["a", "b"]
            .map(|name| {
                let (root, vault) = (shared.path(), &vault);
                s.spawn(move || login_as(root, chain(vault), name, b"k").unwrap().entry)
            })
            .into_iter()
            .collect();
        runs.into_iter()
            .map(|run| run.join().unwrap().split('.').next().unwrap().to_owned())
            .collect()
    });
    assert_eq!(ids[0], ids[1], "one id");
}

/// Row 12: an ownership check that cannot decide keeps the intent (and on
/// files the scratch); a later login refuses before writing, and once the
/// check can decide, the next recovery finishes.
#[test]
fn an_inconclusive_check_keeps_the_intent() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    {
        let _kill = kill_at(Step::Marked);
        let got = login_as(root.path(), chain(&vault), NAME, b"new");
        assert_eq!(got, stopped(Step::Marked));
    }
    vault.fail_deletes();
    let got = recover_as(root.path(), chain(&vault), NAME);
    assert!(got.is_err(), "{got:?}");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    let again = login_as(root.path(), chain(&vault), NAME, b"again");
    assert!(again.is_err(), "{again:?}");
    assert_eq!(vault.names().len(), 1, "nothing new written");
    vault.allow_deletes();
    assert_eq!(recover_as(root.path(), chain(&vault), NAME), Ok(()));
    settled_chain(root.path(), &vault, "keychain", None, 0);
}

/// Row 12 on files (unix: a scratch made unreadable fails the identity check).
#[cfg(unix)]
#[test]
fn an_inconclusive_files_check_keeps_the_intent_and_the_scratch() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    {
        let _kill = kill_at(Step::Marked);
        assert_eq!(login_files(root.path(), b"new"), stopped(Step::Marked));
    }
    let scratch = root
        .path()
        .join("credentials")
        .join(format!("{}~new", intent_entry(root.path())));
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o000)).unwrap();
    let got = recover_as(root.path(), files, NAME);
    assert!(got.is_err(), "{got:?}");
    assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
    assert_eq!(
        listed(root.path(), "credentials").len(),
        2,
        "entry and scratch"
    );
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(recover_as(root.path(), files, NAME), Ok(()));
    settled(root.path(), "files", None, 0);
}

/// An intent left by one store is never recovered through another, and a
/// files store at another root than the one holding the lock, intent and
/// profile is refused: both keep the intent and its entry.
#[test]
fn another_store_or_root_is_refused_keeping_the_intent() {
    let root = private_tempdir().unwrap();
    let elsewhere = private_tempdir().unwrap();
    {
        let _kill = kill_at(Step::Marked);
        assert_eq!(login_files(root.path(), b"new"), stopped(Step::Marked));
    }
    let vault = TestVault::working();
    let other = Backend::Files {
        root: elsewhere.path(),
    };
    for backend in [chain(&vault), other] {
        let got = recover_as(root.path(), backend, NAME);
        assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
        assert_eq!(listed(root.path(), "intents"), vec!["p.json"]);
        assert_eq!(listed(root.path(), "credentials").len(), 2);
    }
    assert!(vault.log().is_empty(), "{:?}", vault.log());
    let got = login_as(root.path(), other, "q", b"q");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert!(listed(elsewhere.path(), "credentials").is_empty());
}

/// An intent over the reader's bound is refused before anything is written.
#[test]
fn an_oversized_intent_is_refused_before_writing() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    let origin = "o".repeat(super::MAX_BYTES);
    let got = super::login::login(
        root.path(),
        files,
        NAME,
        &origin,
        b"k",
        super::login_tests::soon(),
    );
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    for sub in ["credentials", "profiles", "intents"] {
        assert!(listed(root.path(), sub).is_empty(), "{sub}");
    }
}

/// A scratch already at the chosen name, hard-linked to a file already at the
/// entry, is not this login's: the login fails `Exists`, both files stay
/// byte-identical, and only the intent is cleared.
#[test]
fn a_scratch_already_there_is_never_taken_as_proof() {
    let root = private_tempdir().unwrap();
    let dir = root.path().to_path_buf();
    {
        let _hook = at_step(move |step| {
            if step == Step::Intended {
                let entry = intent_entry(&dir);
                let files = Backend::Files { root: &dir };
                assert_eq!(write_secret(files, &entry, b"foreign"), Ok(()));
                let keys = dir.join("credentials");
                std::fs::hard_link(keys.join(&entry), keys.join(format!("{entry}~new"))).unwrap();
            }
            false
        });
        let got = login_files(root.path(), b"new");
        assert_eq!(got, Err(CredentialError::Store(StoreError::Exists)));
    }
    let keys = listed(root.path(), "credentials");
    assert_eq!(keys.len(), 2, "entry and foreign scratch kept: {keys:?}");
    let entry = keys[0].clone();
    assert_eq!(files_value(root.path(), &entry), b"foreign");
    assert!(listed(root.path(), "intents").is_empty(), "intent cleared");
}

/// Two distinct roots whose names differ only in bytes that are not UTF-8
/// (both read lossily as U+FFFD) have distinct store id records: one root's
/// id copied into the other refuses keychain logins there.
#[cfg(target_os = "linux")]
#[test]
fn roots_differing_in_non_utf8_bytes_never_share_a_store_id() {
    use std::os::unix::ffi::OsStrExt as _;
    let base = private_tempdir().unwrap();
    let one = base.path().join(std::ffi::OsStr::from_bytes(b"r\xff"));
    let two = base.path().join(std::ffi::OsStr::from_bytes(b"r\xfe"));
    assert_eq!(
        one.to_string_lossy(),
        two.to_string_lossy(),
        "lossy forms collide"
    );
    for root in [&one, &two] {
        crate::events::create_private_dir(root).unwrap();
    }
    let vault = TestVault::working();
    assert!(login_as(&one, chain(&vault), NAME, b"k").is_ok());
    let id = std::fs::read(one.join("store").join("id.json")).unwrap();
    crate::events::create_private_dir(&two.join("store")).unwrap();
    let (private, link) = (
        crate::config_persistence::FileMode::Private,
        crate::config_persistence::Symlink::Replace,
    );
    let target = two.join("store").join("id.json");
    crate::config_persistence::write_atomic(&target, &id, private, link).unwrap();
    let got = login_as(&two, chain(&vault), NAME, b"copy");
    assert!(matches!(got, Err(CredentialError::Refused(_))), "{got:?}");
    assert_eq!(vault.names().len(), 1, "nothing written");
}
