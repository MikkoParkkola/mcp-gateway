// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `doctor` looks at the key and leaves the machine exactly as it was. No
//! assertion prints a key.

use super::super::{KeyFrom, KeySeen, OsStore, look_at_key};
use super::*;
use crate::oauth::storage::SignInKey;
use crate::oauth::storage::sign_in_report::saved_sign_ins;

/// The operator's key: 32 times the byte 5, where only its owner reads it.
pub(super) fn own_key(machine: &Machine) -> ConfiguredKey {
    let place = machine.dir.path().join("operator.key");
    let fives = format!("{}BQU=", "BQUF".repeat(10));
    crate::gateway::test_helpers::write_owner_only(&place, fives).expect("a key file");
    let named = format!("file:{}", place.display());
    ConfiguredKey::new(&named, LiveEnv::default().get(), machine.folder())
}

/// Everything on the machine: each path below its folder, files with their
/// bytes, and the names in its password store.
fn all_of(machine: &Machine) -> (BTreeMap<PathBuf, Option<Vec<u8>>>, Vec<String>) {
    let mut found = BTreeMap::new();
    let mut open = vec![machine.dir.path().to_path_buf()];
    while let Some(next) = open.pop() {
        for inside in std::fs::read_dir(&next).expect("it can be listed") {
            let inside = inside.expect("one of its files").path();
            if inside.is_dir() {
                open.push(inside.clone());
                found.insert(inside, None);
            } else {
                let bytes = std::fs::read(&inside).expect("it can be read");
                found.insert(inside, Some(bytes));
            }
        }
    }
    (found, machine.store.names())
}

fn os_of(machine: &Machine) -> OsStore {
    (machine.store.clone(), machine.store.clone())
}

fn look(machine: &Machine, own: Option<&ConfiguredKey>, choice: SecretStoreChoice) -> KeySeen {
    look_at_key(own, choice, Some(&os_of(machine)), &machine.folder())
}

/// No entry, no file, no folder and no lock file, whatever the store says.
#[test]
fn a_machine_without_a_key_stays_as_it_was() {
    use SecretStoreChoice::{Auto, Files, Keychain};

    for with_folder in [false, true] {
        for (mood, choice, from, says) in [
            (Mood::Fine, Auto, KeyFrom::PasswordStore, None),
            (Mood::Fine, Keychain, KeyFrom::PasswordStore, None),
            (Mood::Fine, Files, KeyFrom::Nowhere, Some("secrets.store")),
            (Mood::Locked, Auto, KeyFrom::Nowhere, Some("locked")),
            (Mood::NoTools, Auto, KeyFrom::Nowhere, Some("no tools here")),
        ] {
            let machine = Machine::new(mood);
            if with_folder {
                std::fs::create_dir(machine.folder()).expect("the folder");
                let old = machine.folder().join("0123456789abcdef_tokens.json");
                std::fs::write(old, "{}").expect("a sign-in of 3.x");
            }
            let before = all_of(&machine);

            let seen = look(&machine, None, choice);
            let lock = machine.dir.path().join("vault.lock");
            let os = Some(os_of(&machine));
            let whole = saved_sign_ins(None, choice, os, &machine.folder(), lock);

            assert!(seen.from == from && seen.id.is_none(), "{seen:?}");
            match (says, seen.problem.as_deref()) {
                (None, None) => {}
                (Some(part), Some(problem)) => assert!(problem.contains(part), "{problem}"),
                _ => panic!("{seen:?}"),
            }
            assert!(whole.key == seen, "the whole report sees another key");
            assert_eq!(whole.not_taken_over.len(), usize::from(with_folder));
            assert!(all_of(&machine) == before, "doctor changed the machine");
            assert!(machine.store.values().is_empty(), "a key was made");
        }
    }
    let bare = Machine::new(Mood::Fine);
    let seen = look_at_key(None, Auto, None, &bare.folder());
    assert!(seen.from == KeyFrom::Nowhere, "{seen:?}");
    let problem = seen.problem.expect("a reason");
    assert!(problem.contains("no password store"), "{problem}");
}

/// With `secrets.store: files` too: that moves no key that is there.
#[test]
fn the_key_in_use_is_shown_by_its_id() {
    let machine = Machine::new(Mood::Fine);
    let made = ready(machine.started().active()).expect("a key");
    let before = all_of(&machine);
    for choice in [SecretStoreChoice::Auto, SecretStoreChoice::Files] {
        let seen = look(&machine, None, choice);
        assert!(seen.from == KeyFrom::PasswordStore, "{seen:?}");
        assert_eq!(seen.id.as_deref(), Some(made.as_str()));
        assert!(seen.problem.is_none(), "{seen:?}");
    }
    assert!(all_of(&machine) == before, "doctor changed the machine");
}

/// A lost key is not replaced, and a locked store is not called a loss.
#[test]
fn a_lost_key_and_a_locked_store_are_told_apart() {
    let machine = Machine::new(Mood::Fine);
    let made = ready(machine.started().active()).expect("a key");
    machine.store.turn(Mood::Locked);
    let locked = look(&machine, None, SecretStoreChoice::Auto);
    machine.store.turn(Mood::Fine);
    machine.store.entries.lock().clear();
    let before = all_of(&machine);
    let lost = look(&machine, None, SecretStoreChoice::Auto);
    assert!(all_of(&machine) == before, "doctor changed the machine");

    for (seen, part) in [(locked, "locked"), (lost, "gone")] {
        assert_eq!(seen.id.as_deref(), Some(made.as_str()));
        let problem = seen.problem.expect("a problem");
        assert!(problem.contains(part), "{problem}");
    }

    std::fs::write(machine.named_key(), "{").expect("it is damaged");
    let damaged = look(&machine, None, SecretStoreChoice::Auto);
    assert!(damaged.id.is_none(), "{damaged:?}");
    let problem = damaged.problem.expect("a problem");
    assert!(problem.contains("damaged"), "{problem}");
}

/// It wins over the one in the password store, which is not even asked.
#[test]
fn the_operators_key_is_looked_at_first() {
    let machine = Machine::new(Mood::Fine);
    ready(machine.started().active()).expect("the gateway's own key");
    let own = own_key(&machine);
    let (before, asked) = (all_of(&machine), *machine.store.calls.lock());

    let seen = look(&machine, Some(&own), SecretStoreChoice::Auto);
    assert!(seen.from == KeyFrom::Config, "{seen:?}");
    assert!(seen.id == Some(SignInKey::new([5; 32]).id), "{seen:?}");
    assert!(seen.problem.is_none(), "{seen:?}");
    assert!(!format!("{seen:?}").contains("BQUF"), "the key is shown");
    assert_eq!(*machine.store.calls.lock(), asked, "the store was asked");
    assert!(all_of(&machine) == before, "doctor changed the machine");

    let own = own_key(&machine);
    std::fs::remove_file(machine.dir.path().join("operator.key")).expect("it goes away");
    let seen = look(&machine, Some(&own), SecretStoreChoice::Auto);
    assert!(
        seen.from == KeyFrom::Config && seen.id.is_none(),
        "{seen:?}"
    );
    let problem = seen.problem.expect("a problem");
    assert!(problem.contains("secrets.sign_in_key"), "{problem}");
    assert!(problem.contains("operator.key"), "{problem}");
}
