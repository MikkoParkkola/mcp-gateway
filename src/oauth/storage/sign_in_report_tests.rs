// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `doctor` counts and names in the sign-in folder, and how it says so.
//! It changes nothing there and shows no token.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use super::{SavedSignIns, report_on};
use crate::oauth::storage::system_keys::{KeyFrom, KeySeen};
use crate::oauth::storage::{MemoryKeys, TokenInfo, TokenStorage};

fn key() -> KeySeen {
    KeySeen {
        from: KeyFrom::PasswordStore,
        id: Some("0123456789abcdef".to_owned()),
        problem: None,
    }
}

fn report(keys: &Arc<MemoryKeys>, folder: &Path) -> SavedSignIns {
    report_on(key(), keys.clone(), folder)
}

fn name_of(path: &Path) -> String {
    let name = path.file_name().expect("a name");
    name.to_string_lossy().into_owned()
}

fn snapshot(folder: &Path) -> BTreeMap<String, Vec<u8>> {
    let files = std::fs::read_dir(folder).expect("the folder");
    files
        .map(|file| file.expect("a file").path())
        .map(|path| (name_of(&path), std::fs::read(&path).expect("bytes")))
        .collect()
}

#[test]
fn the_report_counts_the_encrypted_files_and_names_the_others() {
    let dir = tempfile::tempdir().expect("a folder");
    let keys = MemoryKeys::ready();
    let storage = TokenStorage::with_keys(dir.path().to_path_buf(), keys.clone()).unwrap();
    let token = TokenInfo::from_response("token-marker".to_owned(), None, None, None, None);
    for name in ["one", "two", "three"] {
        storage.save(name, "url", &token).expect("it is saved");
    }
    let damaged = storage.sealed_sign_in_path("three", "url");
    std::fs::write(&damaged, "{").expect("it is damaged");
    // As 3.x leaves it, and half of one that a crash left.
    let plain = storage.token_path("old", "url");
    let text = serde_json::to_vec(&token).expect("a token");
    crate::gateway::test_helpers::write_owner_only(&plain, text).expect("it is written");
    let scratch = dir.path().join(format!("{}.tmp.1", name_of(&plain)));
    std::fs::write(&scratch, "half").expect("a scratch file");
    std::fs::write(dir.path().join("sign_in_key.json"), "{}").expect("another file");
    let before = snapshot(dir.path());

    let found = report(&keys, dir.path());

    assert_eq!(found.encrypted, 3);
    assert_eq!(found.closed, [name_of(&damaged)]);
    assert_eq!(found.not_taken_over, [name_of(&plain), name_of(&scratch)]);
    assert!(snapshot(dir.path()) == before, "doctor changed a file");
    let shown = format!("{:?}", found.shown());
    assert!(!shown.contains("token-marker"), "a token is shown");

    // With the key gone none opens, and still nothing changes.
    keys.lose();
    let found = report(&keys, dir.path());
    assert_eq!((found.encrypted, found.closed.len()), (3, 3));
    assert!(snapshot(dir.path()) == before, "doctor changed a file");
}

#[test]
fn the_report_makes_no_folder() {
    let dir = tempfile::tempdir().expect("a folder");
    let folder = dir.path().join("oauth");
    let found = report(&MemoryKeys::ready(), &folder);
    assert_eq!(found.encrypted, 0);
    assert!(found.closed.is_empty() && found.not_taken_over.is_empty());
    assert!(!folder.exists(), "doctor made the folder");
}

/// Three encrypted sign-ins, all of which open.
fn healthy() -> SavedSignIns {
    SavedSignIns {
        key: key(),
        encrypted: 3,
        closed: Vec::new(),
        not_taken_over: Vec::new(),
    }
}

fn has_all(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "{part:?} is not in: {text}");
    }
}

#[test]
fn the_text_shows_the_key_and_both_counts() {
    let (detail, hint) = healthy().shown();
    has_all(&detail, &["key=password store", "id=0123456789abcdef"]);
    has_all(&detail, &["encrypted=3", "cannot be opened=0"]);
    assert!(hint.is_none(), "{hint:?}");
}

/// Before the first sign-in there is no key yet, and nothing is wrong.
#[test]
fn a_key_that_was_never_needed_is_no_problem() {
    let mut fresh = healthy();
    (fresh.key.id, fresh.encrypted) = (None, 0);
    let (detail, hint) = fresh.shown();
    has_all(&detail, &["when it is first needed"]);
    assert!(hint.is_none(), "{hint:?}");
}

#[test]
fn without_a_key_the_hint_names_both_ways_out() {
    let mut without = healthy();
    without.key = KeySeen {
        from: KeyFrom::Nowhere,
        id: None,
        problem: Some("there is no password store on this system".to_owned()),
    };
    let (detail, hint) = without.shown();
    has_all(&detail, &["key=none", "no password store"]);
    let hint = hint.expect("a hint");
    has_all(&hint, &["password store", "openssl rand"]);
    has_all(&hint, &["secrets.sign_in_key"]);
}

/// With its key back a file opens again, so nobody is told to delete one.
#[test]
fn files_that_cannot_be_opened_are_named_and_never_to_be_deleted() {
    let mut closed = healthy();
    closed.closed = vec!["aa_sign_in.sealed.json".to_owned()];
    let (detail, hint) = closed.shown();
    has_all(&detail, &["cannot be opened=1", "aa_sign_in.sealed.json"]);
    let hint = hint.expect("a hint");
    has_all(&hint, &["key back"]);
    let told = format!("{detail} {hint}").to_lowercase();
    assert!(!told.contains("delete") && !told.contains("remove"));
}

/// Files of 3.x stay for a way back, so the hint says what they are for.
#[test]
fn unencrypted_files_are_listed_by_name() {
    let mut left = healthy();
    left.not_taken_over = vec!["bb_tokens.json".to_owned(), "cc_tokens.json".to_owned()];
    let (detail, hint) = left.shown();
    has_all(&detail, &["not taken over", "bb_tokens.json"]);
    has_all(&detail, &["cc_tokens.json"]);
    has_all(&hint.expect("a hint"), &["not encrypted", "3.5"]);
}

/// Two things are wrong: the hint speaks of both.
#[test]
fn one_problem_does_not_hide_another() {
    let mut both = healthy();
    both.closed = vec!["aa_sign_in.sealed.json".to_owned()];
    both.not_taken_over = vec!["bb_tokens.json".to_owned()];
    has_all(&both.shown().1.expect("a hint"), &["key back", "3.5"]);
}
