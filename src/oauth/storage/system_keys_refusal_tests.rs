// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What is refused when a key or a file is not as it was a moment before. No
//! assertion prints a key.

use super::look::own_key;
use super::*;
use crate::oauth::storage::Settled;

/// A password store beside which something else happens at each read.
struct Meddled {
    store: Arc<MemoryStore>,
    meddle: Box<dyn Fn() + Send + Sync>,
}

impl KeychainRead for Meddled {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        let answer = self.store.read(name);
        (self.meddle)();
        answer
    }
}

/// The key source of `machine`, where `meddle` runs after each read.
fn meddled(machine: &Machine, meddle: impl Fn() + Send + Sync + 'static) -> SystemKeys {
    std::fs::create_dir_all(machine.folder()).expect("a sign-in folder");
    let reader = Arc::new(Meddled {
        store: machine.store.clone(),
        meddle: Box::new(meddle),
    });
    let lock = machine.dir.path().join("vault.lock");
    SystemKeys::new(machine.store.clone(), reader, machine.folder(), lock)
}

/// A renewal was settled without encryption, and another gateway encrypted the
/// sign-in before the result came: the encrypted file stays, alone.
#[test]
fn an_unencrypted_save_never_lands_beside_an_encrypted_file() {
    let machine = Machine::new(Mood::Locked);
    let running = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    let plain = running.token_path("one", "url");
    let held = serde_json::to_vec(&token("a")).unwrap();
    crate::gateway::test_helpers::write_owner_only(&plain, held).unwrap();
    let settled = running.settle("one", "url", SaveFor::Renewal).unwrap();
    assert!(matches!(settled, Settled::Plain), "premise: no key was had");

    machine.store.turn(Mood::Fine);
    let other = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    other.save("one", "url", &token("b")).unwrap();
    let sealed = other.sealed_sign_in_path("one", "url");
    let before = std::fs::read(&sealed).unwrap();
    assert!(!plain.exists(), "premise: the encrypted file is alone");

    let saved = running.save_settled("one", "url", &token("c"), &settled);
    assert!(saved.is_err(), "it was saved without encryption");
    let after = std::fs::read(&sealed).unwrap();
    assert!(after == before, "the encrypted file was changed");
    assert!(!plain.exists(), "an unencrypted file was left");
}

/// An entry that is there and holds no key is not a lost key: nothing replaces
/// it.
#[test]
fn a_damaged_entry_is_not_a_lost_key() {
    let machine = Machine::new(Mood::Fine);
    ready(machine.started().active()).expect("a key");
    for value in machine.store.entries.lock().values_mut() {
        *value = b"something else".to_vec();
    }

    assert!(why_not(machine.started().active()).contains("is damaged"));
    assert_eq!(machine.store.names().len(), 1, "another key was made");
}

/// Without the lock that all writers of the store take, no key is made.
#[test]
fn no_key_is_made_without_the_stores_lock() {
    let machine = Machine::new(Mood::Fine);
    std::fs::create_dir_all(machine.folder()).unwrap();
    // A folder where the lock file belongs.
    let lock = machine.dir.path().join("vault.lock");
    std::fs::create_dir(&lock).unwrap();
    let store = machine.store.clone();
    let keys = SystemKeys::new(store.clone(), store, machine.folder(), lock);

    assert!(why_not(keys.active()).contains("lock of the password store"));
    assert!(machine.store.names().is_empty(), "a key was made");
    assert!(!machine.named_key().exists(), "a key was named");
}

/// A key whose name cannot be written is not used: a restart would not find it.
#[test]
fn a_key_that_cannot_be_named_is_not_used() {
    let machine = Machine::new(Mood::Fine);
    let folder = machine.folder();
    // The folder is gone, and a file is in its place.
    let keys = meddled(&machine, move || {
        std::fs::remove_dir_all(&folder).expect("the folder goes");
        std::fs::write(&folder, "").expect("a file in its place");
    });

    assert!(why_not(keys.active()).contains("which key is in use"));
}

/// The file that names the lost key is damaged before a new key is made: it
/// may name another gateway's new key, so none is made.
#[cfg(feature = "webui")]
#[test]
fn a_lost_key_is_not_replaced_once_its_name_cannot_be_read() {
    let machine = Machine::new(Mood::Fine);
    ready(machine.started().active()).expect("a key");
    machine.store.entries.lock().clear();
    let named = machine.named_key();
    let keys = meddled(&machine, move || {
        std::fs::write(&named, "damaged").expect("it can be written");
    });

    assert!(why_not(keys.replace_lost()).contains("which key is in use"));
    assert!(machine.store.names().is_empty(), "a key was made");
}

/// The folder takes files but cannot be opened, so it cannot be flushed. The
/// new key is used all the same, and the log says what was not done.
#[cfg(unix)]
#[test]
fn a_new_key_counts_when_its_folder_cannot_be_flushed() {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new(Mood::Fine);
    let keys = machine.started();
    let allow = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(machine.folder(), mode).expect("the mode is set");
    };
    allow(0o300);
    let privileged = std::fs::File::open(machine.folder()).is_ok();
    let (made, log) = crate::test_log_capture::capture_warnings(|| ready(keys.active()));
    allow(0o700);
    if privileged {
        crate::test_wait::skip_or_fail("a user that file permissions hold back");
        return;
    }
    let made = made.expect("a key");
    assert!(log.contains("Could not flush the directory"), "not logged");
    let named = std::fs::read_to_string(machine.named_key()).expect("its name");
    assert!(named.contains(&made), "the file names another key");
}

/// With no key named, a sign-in on the web page makes the first one.
#[cfg(feature = "webui")]
#[test]
fn replacing_a_key_that_never_was_makes_the_first() {
    let machine = Machine::new(Mood::Fine);
    let made = ready(machine.started().replace_lost()).expect("a key");
    assert_eq!(ready(machine.started().active()), Some(made));
    assert_eq!(machine.store.names().len(), 1);
}

/// A file under neither key: while the store is away, its key may still be
/// there, but only where the gateway once made one.
#[test]
fn a_key_is_lost_only_where_the_store_never_made_one() {
    let machine = Machine::new(Mood::Fine);
    let made = ready(machine.started().active()).expect("the store's key");
    let os: OsStore = (machine.store.clone(), machine.store.clone());
    let keys = key_source(
        Some(own_key(&machine)),
        SecretStoreChoice::Auto,
        Some(os),
        machine.folder(),
        machine.dir.path().join("vault.lock"),
    );
    machine.store.turn(Mood::Locked);

    why_not(keys.named(&made));
    std::fs::remove_file(machine.named_key()).unwrap();
    assert!(matches!(keys.named(&made), KeyAnswer::Lost));
}
