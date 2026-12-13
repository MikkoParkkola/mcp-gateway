// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-10118.REPLACE.8 rows R1, R2, R10 (design W6): a login over an existing
//! profile deletes the previous key's entry after activation, so exactly one
//! entry remains, under a new name; a stop at any step is finished by the next
//! run with the profile pairing one origin with one key.

use super::login::{PreviousKey, Step, login};
use super::login_tests::{
    NAME, ORIGIN, chain, kill_at, listed, live_key, login_as, recover_as, settled, soon, stopped,
};
use super::test_vault::{TestVault, private_tempdir};
use super::{Backend, read_profile, read_secret};

const OTHER: &str = "https://other.test";

/// A login of key B at `OTHER` over a profile holding key A at `ORIGIN`.
fn relogin(root: &std::path::Path, backend: Backend<'_>) -> (String, String) {
    let first = login_as(root, backend, NAME, b"key-a").unwrap().entry;
    let (profile, previous) = login(root, backend, NAME, OTHER, b"key-b", soon()).unwrap();
    assert_eq!(previous, PreviousKey::Removed, "the previous key's fate");
    (first, profile.entry)
}

/// R1 on files: one entry is left, the new one, under another name; the old key
/// can no longer be read, and the profile pairs the new origin with the new key.
#[test]
fn a_relogin_leaves_exactly_the_new_entry_on_files() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    let (old, new) = relogin(root.path(), files);
    assert_ne!(old, new, "R1: the entry name is reused");
    settled(root.path(), "R1 files", Some(b"key-b"), 1);
    assert!(
        read_secret(files, &old).is_err(),
        "R1: the old key is still readable"
    );
    let profile = read_profile(root.path(), NAME).unwrap().unwrap();
    assert_eq!((profile.origin.as_str(), profile.entry), (OTHER, new));
}

/// R1 on the keychain: the vault holds only the new item, and the one delete it
/// saw was of the old entry, made while the live profile already named the new
/// entry (a delete before activation would strand the key after a crash).
#[test]
fn a_relogin_leaves_exactly_the_new_entry_on_the_keychain() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let old = login_as(root.path(), chain(&vault), NAME, b"key-a")
        .unwrap()
        .entry;
    let named_at_delete = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen, path) = (named_at_delete.clone(), root.path().to_path_buf());
    vault.on_call(Box::new(move || {
        let live = read_profile(&path, NAME).unwrap().map(|p| p.entry);
        seen.lock().unwrap().push(live);
    }));
    let (profile, previous) =
        login(root.path(), chain(&vault), NAME, OTHER, b"key-b", soon()).unwrap();
    assert_eq!(previous, PreviousKey::Removed);
    assert_ne!(old, profile.entry, "R1: the entry name is reused");
    assert_eq!(
        vault.names(),
        vec![profile.entry.clone()],
        "R1: the vault's items"
    );
    let deletes: Vec<String> = vault
        .log()
        .into_iter()
        .filter(|c| c.starts_with("delete"))
        .collect();
    assert_eq!(deletes, vec![format!("delete {old}")], "R1: deletes");
    // The hook runs at every exists and delete call; each saw exactly the new
    // entry live, so the delete came after activation and not after a profile
    // went missing or pointed elsewhere.
    let live = named_at_delete.lock().unwrap().clone();
    assert!(!live.is_empty(), "R1: the hook never ran");
    let want = Some(profile.entry.clone());
    assert!(
        live.iter().all(|e| *e == want),
        "R1: a call saw {live:?}, want {want:?}"
    );
}

/// R10: a first login has no previous key: nothing is deleted, one entry exists.
#[test]
fn a_first_login_deletes_nothing() {
    let root = private_tempdir().unwrap();
    let vault = TestVault::working();
    let got = login(root.path(), chain(&vault), NAME, ORIGIN, b"key-a", soon());
    assert_eq!(
        got.map(|(_, previous)| previous).ok(),
        Some(PreviousKey::None)
    );
    assert_eq!(vault.names().len(), 1, "R10: items");
    let log = vault.log();
    assert!(log.iter().all(|c| !c.starts_with("delete")), "R10: {log:?}");
}

/// R2: a relogin stopped at each step and then reconciled (the seam stops right
/// after the reconcile, before any new work): before activation the profile
/// pairs the old origin with the old key, from activation the new origin with
/// the new key, and in every case exactly one entry exists.
#[test]
fn a_relogin_stopped_at_any_step_leaves_one_whole_pair() {
    let steps = [
        (Step::Intended, false),
        (Step::ScratchWritten, false),
        (Step::SecretWritten, false),
        (Step::Marked, false),
        (Step::Activated, true),
        (Step::PreviousDeleted, true),
        (Step::ScratchRemoved, true),
        (Step::Cleared, true),
    ];
    for (step, activated) in steps {
        let row = format!("R2 {step:?}");
        let root = private_tempdir().unwrap();
        let files = Backend::Files { root: root.path() };
        assert!(
            login_as(root.path(), files, NAME, b"key-a").is_ok(),
            "{row}: setup"
        );
        {
            let _kill = kill_at(step);
            let got = login(root.path(), files, NAME, OTHER, b"key-b", soon());
            assert_eq!(got.map(|_| ()), stopped(step), "{row}: the stop");
        }
        assert_eq!(recover_as(root.path(), files, NAME), Ok(()), "{row}");
        let (key, origin) = if activated {
            (&b"key-b"[..], OTHER)
        } else {
            (&b"key-a"[..], ORIGIN)
        };
        settled(root.path(), &row, Some(key), 1);
        let profile = read_profile(root.path(), NAME).unwrap().unwrap();
        assert_eq!(profile.origin, origin, "{row}: origin");
        assert_eq!(
            live_key(root.path(), files, &row).as_deref(),
            Some(key),
            "{row}"
        );
        assert!(listed(root.path(), "intents").is_empty(), "{row}: intent");
    }
}
