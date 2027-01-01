// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The key that the gateway makes itself and keeps in the system's password
//! store. The store here is in memory. No assertion prints a key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;

use super::{OsStore, SystemKeys, key_source, look_at_key};
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::config::{LiveEnv, SecretStoreChoice};
use crate::oauth::ConfiguredKey;
use crate::oauth::storage::{
    KeyAnswer, KeyWatch, SaveFor, SignInKeys, Stored, TokenInfo, TokenStorage, Unreadable,
};
use crate::secret_store::{SecretStore, StoreError, StoreKind, sync_delete_holding};
use crate::wiped_bytes::WipedBytes;

#[path = "system_keys_look_tests.rs"]
mod look;
#[path = "system_keys_refusal_tests.rs"]
mod refusal;

/// How the store behaves for now.
#[derive(Clone, Copy, PartialEq)]
enum Mood {
    Fine,
    Locked,
    /// Its tools are not installed, or no service answers.
    NoTools,
    /// The entry is there, but may not be read; only macOS answers so.
    Refuses,
    /// A create gets no answer, and may still be carried out later.
    SlowCreate,
    /// A create succeeds, and the entry is not there afterwards.
    Forgets,
    /// A create succeeds, and the entry holds something else.
    Garbles,
}

struct MemoryStore {
    mood: Mutex<Mood>,
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    late: Mutex<Vec<(String, Vec<u8>)>>,
    calls: Mutex<usize>,
}

impl MemoryStore {
    fn new(mood: Mood) -> Arc<Self> {
        Arc::new(Self {
            mood: Mutex::new(mood),
            entries: Mutex::default(),
            late: Mutex::default(),
            calls: Mutex::default(),
        })
    }

    fn turn(&self, mood: Mood) {
        *self.mood.lock() = mood;
    }

    /// Carry out the creates that got no answer.
    fn land(&self) {
        self.entries.lock().extend(self.late.lock().drain(..));
    }

    fn names(&self) -> Vec<String> {
        self.entries.lock().keys().cloned().collect()
    }

    /// Every value this store was ever given and still knows.
    fn values(&self) -> Vec<String> {
        let entries = self.entries.lock();
        let late = self.late.lock();
        let all = entries.values().chain(late.iter().map(|(_, value)| value));
        all.map(|value| String::from_utf8(value.clone()).expect("text"))
            .collect()
    }

    fn call(&self) -> Mood {
        *self.calls.lock() += 1;
        *self.mood.lock()
    }
}

impl KeychainRead for MemoryStore {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        match self.call() {
            Mood::Locked => Err(KeychainError::Locked),
            Mood::NoTools => Err(KeychainError::Unavailable("no tools here".into())),
            Mood::Refuses => Err(KeychainError::Refused("another program's".into())),
            _ => (self.entries.lock().get(name).cloned())
                .map(WipedBytes::new)
                .ok_or(KeychainError::Missing),
        }
    }
}

impl SecretStore for MemoryStore {
    sync_delete_holding!();

    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }

    fn limit(&self) -> usize {
        1024
    }

    fn probe(&self) -> Result<(), StoreError> {
        match self.call() {
            Mood::Locked => Err(StoreError::Unavailable("the keychain is locked".into())),
            Mood::NoTools => Err(StoreError::Unavailable("no tools here".into())),
            _ => Ok(()),
        }
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.probe()?;
        Ok(self.entries.lock().contains_key(name))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        if self.exists(name)? {
            return Err(StoreError::Exists);
        }
        let entry = (name.to_owned(), value.to_vec());
        match self.call() {
            Mood::SlowCreate => {
                self.late.lock().push(entry);
                return Err(StoreError::TimedOut);
            }
            Mood::Forgets => {}
            Mood::Garbles => {
                (self.entries.lock()).insert(entry.0, b"something else".to_vec());
            }
            _ => {
                self.entries.lock().insert(entry.0, entry.1);
            }
        }
        Ok(format!("keychain:{name}"))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.entries.lock().remove(name);
        Ok(())
    }
}

/// One machine: its password store and a sign-in folder.
struct Machine {
    dir: tempfile::TempDir,
    store: Arc<MemoryStore>,
}

impl Machine {
    fn new(mood: Mood) -> Self {
        Self {
            dir: tempfile::tempdir().expect("a folder"),
            store: MemoryStore::new(mood),
        }
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join("oauth")
    }

    fn named_key(&self) -> PathBuf {
        self.folder().join("sign_in_key.json")
    }

    /// The key source of a gateway that has just started here.
    fn started(&self) -> Arc<SystemKeys> {
        std::fs::create_dir_all(self.folder()).expect("a sign-in folder");
        Arc::new(SystemKeys::new(
            self.store.clone(),
            self.store.clone(),
            self.folder(),
            self.dir.path().join("vault.lock"),
        ))
    }
}

fn token(access: &str) -> TokenInfo {
    TokenInfo::from_response(access.to_owned(), None, None, Some(3600), None)
}

/// The id of the key that is ready; `None` for every other answer.
fn ready(answer: KeyAnswer) -> Option<String> {
    match answer {
        KeyAnswer::Ready(key) => Some(key.id.clone()),
        _ => None,
    }
}

fn opens(storage: &TokenStorage, name: &str) -> bool {
    matches!(storage.stored(name, "url"), Stored::Sealed(_))
}

#[test]
fn the_first_use_makes_a_key_and_a_restart_finds_it() {
    let machine = Machine::new(Mood::Fine);
    let made = ready(machine.started().active()).expect("a key");
    let named = std::fs::read_to_string(machine.named_key()).expect("its name");
    assert!(named.contains(&made), "the file names another key");
    for value in machine.store.values() {
        assert!(!named.contains(&value), "the file holds the key");
    }
    let entry = format!("mcp-gateway.sign-in-key.{made}");
    assert_eq!(machine.store.names(), [entry]);
    let again = ready(machine.started().active());
    assert!(again.as_deref() == Some(made.as_str()), "another key");
    assert_eq!(machine.store.names().len(), 1, "a second key was made");
}

/// The store said yes, but what it kept is not the key.
#[test]
fn a_key_that_does_not_read_back_is_never_used() {
    for mood in [Mood::Forgets, Mood::Garbles] {
        let machine = Machine::new(mood);
        let keys = machine.started();
        assert!(matches!(keys.active(), KeyAnswer::Unavailable(_)));
        assert!(!machine.named_key().exists(), "it is named as active");
        machine.store.turn(Mood::Fine);
        assert!(ready(keys.active()).is_some(), "no second try");
    }
}

/// A key is 32 bytes: a shorter or longer entry in the store is none.
#[test]
fn a_stored_key_of_another_length_is_no_key() {
    use base64::Engine as _;

    for (length, fits) in [(31, false), (32, true), (33, false)] {
        let text = base64::engine::general_purpose::STANDARD.encode(vec![9; length]);
        let key = super::key_of(&WipedBytes::new(text.into_bytes()));
        assert_eq!(key.is_some(), fits, "{length} bytes");
    }
}

/// Another gateway makes its key while the first one's create is still open.
/// The late entry harms neither.
#[test]
fn a_create_that_lands_late_replaces_no_key() {
    let machine = Machine::new(Mood::SlowCreate);
    let first = machine.started();
    assert!(matches!(first.active(), KeyAnswer::Unavailable(_)));
    assert!(!machine.named_key().exists(), "an open create is named");

    machine.store.turn(Mood::Fine);
    let second = machine.started();
    let used = ready(second.active()).expect("a key");
    machine.store.land();
    assert_eq!(machine.store.names().len(), 2, "one took the other's name");

    let storage = TokenStorage::with_keys(machine.folder(), second).unwrap();
    storage.save("one", "url", &token("a")).unwrap();
    for keys in [first, machine.started()] {
        assert!(ready(keys.active()).as_ref() == Some(&used), "another key");
        let storage = TokenStorage::with_keys(machine.folder(), keys).unwrap();
        assert!(opens(&storage, "one"));
    }
    assert_eq!(machine.store.names().len(), 2, "one more was made");
}

#[test]
fn a_create_without_an_answer_is_tried_again_with_a_fresh_key() {
    let machine = Machine::new(Mood::SlowCreate);
    let keys = machine.started();
    assert!(ready(keys.active()).is_none());
    machine.store.turn(Mood::Fine);
    let used = ready(keys.active()).expect("a key");
    machine.store.land();
    let names = machine.store.names();
    assert_eq!(names.len(), 2, "the open create's name was used again");
    assert!(names.iter().any(|name| name.ends_with(&used)));
}

/// Nothing makes a key in place of a lost one by itself.
#[test]
fn a_lost_key_is_told_from_one_that_never_was() {
    let machine = Machine::new(Mood::Fine);
    ready(machine.started().active()).expect("a key");
    machine.store.entries.lock().clear();
    let keys = machine.started();
    assert!(matches!(keys.active(), KeyAnswer::Lost));
    assert!(machine.store.names().is_empty(), "a new key was made");
}

/// An entry that may not be read is still there: the key is not lost, and
/// nothing takes its place.
#[test]
fn a_key_that_may_not_be_read_is_not_lost() {
    let machine = Machine::new(Mood::Fine);
    let used = ready(machine.started().active()).expect("a key");
    let named = std::fs::read(machine.named_key()).expect("its name");
    machine.store.turn(Mood::Refuses);
    let keys = machine.started();
    assert!(matches!(keys.active(), KeyAnswer::Unavailable(_)));
    assert!(matches!(keys.named(&used), KeyAnswer::Unavailable(_)));
    #[cfg(feature = "webui")]
    assert!(matches!(keys.replace_lost(), KeyAnswer::Unavailable(_)));
    assert_eq!(machine.store.names().len(), 1, "a new key was made");
    let after = std::fs::read(machine.named_key()).unwrap();
    assert!(after == named, "another key is named");
    machine.store.turn(Mood::Fine);
    assert!(ready(keys.active()) == Some(used), "it does not come back");
}

/// Each sealed file names its key, so it opens without the file that names the
/// active one, and saving it again makes no key.
#[test]
fn a_sealed_file_opens_and_saves_without_the_file_that_names_the_key() {
    let machine = Machine::new(Mood::Fine);
    let storage = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    storage.save("one", "url", &token("a")).unwrap();
    std::fs::remove_file(machine.named_key()).unwrap();

    let storage = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    assert!(opens(&storage, "one"));
    storage.save("one", "url", &token("b")).unwrap();
    assert!(opens(&storage, "one"));
    assert_eq!(machine.store.names().len(), 1, "a new key was made");
}

/// Only a person's sign-in replaces a lost key. Another gateway takes the new
/// one for its next save, and still opens what it opened before.
#[cfg(feature = "webui")]
#[test]
fn a_key_replaced_by_one_gateway_is_used_by_the_other() {
    let machine = Machine::new(Mood::Fine);
    let running = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    running.save("old", "url", &token("a")).unwrap();
    machine.store.entries.lock().clear();

    let new = ready(machine.started().replace_lost()).expect("a new key");
    running.save("next", "url", &token("b")).unwrap();

    let sealed = std::fs::read_to_string(running.sealed_sign_in_path("next", "url")).unwrap();
    assert!(sealed.contains(&new), "sealed with the lost key");
    assert!(opens(&running, "old"), "the key it held is forgotten");
}

/// The key was replaced, and the new one cannot be had now. The gateway still
/// holds the lost one, and must not seal anything with it.
#[cfg(feature = "webui")]
#[test]
fn a_result_is_never_settled_on_a_key_that_was_replaced() {
    let machine = Machine::new(Mood::Fine);
    let running = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    running.save("one", "url", &token("a")).unwrap();
    machine.store.entries.lock().clear();
    ready(machine.started().replace_lost()).expect("a new key");
    let before = std::fs::read(running.sealed_sign_in_path("one", "url")).unwrap();

    machine.store.turn(Mood::Locked);
    assert!(running.settle("one", "url", SaveFor::Renewal).is_err());
    let after = std::fs::read(running.sealed_sign_in_path("one", "url")).unwrap();
    assert!(after == before, "the file was changed");
}

/// What was settled before a request holds at the save, and nobody is asked.
#[test]
fn a_settled_save_asks_the_store_nothing() {
    let machine = Machine::new(Mood::Fine);
    let storage = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    storage.save("one", "url", &token("a")).unwrap();
    let settled = storage.settle("one", "url", SaveFor::Renewal).unwrap();
    let asked = *machine.store.calls.lock();
    machine.store.turn(Mood::Locked);
    std::fs::remove_file(machine.named_key()).unwrap();

    storage
        .save_settled("one", "url", &token("b"), &settled)
        .unwrap();

    assert_eq!(*machine.store.calls.lock(), asked, "the store was asked");
    let saved = storage.stored("one", "url").token().expect("it opens");
    assert!(saved.access_token == "b", "the old one is there");
}

/// Each refusal has its own reason, and none is kept.
#[test]
fn a_store_that_cannot_be_used_gives_its_reason_until_it_can() {
    let machine = Machine::new(Mood::Locked);
    let keys = machine.started();
    assert!(why_not(keys.active()).contains("mcp-gateway doctor"));
    machine.store.turn(Mood::SlowCreate);
    assert!(why_not(keys.active()).contains("did not answer in time"));
    machine.store.turn(Mood::Fine);
    assert!(ready(keys.active()).is_some(), "a refusal was kept");
}

/// A key was made here, and its store is away: that does not prove it lost.
#[test]
fn a_key_whose_store_is_away_is_not_lost() {
    let machine = Machine::new(Mood::Fine);
    ready(machine.started().active()).expect("a key");
    for mood in [Mood::NoTools, Mood::Locked] {
        machine.store.turn(mood);
        why_not(machine.started().active());
    }
}

fn why_not(answer: KeyAnswer) -> String {
    let KeyAnswer::Unavailable(why) = answer else {
        panic!("ready, or lost");
    };
    assert!(!why.is_empty(), "no reason");
    why
}

#[test]
fn a_key_is_in_no_log_line_and_no_reason() {
    for mood in [Mood::Fine, Mood::SlowCreate, Mood::Garbles] {
        let machine = Machine::new(mood);
        let (answer, log) = crate::test_log_capture::capture_at(tracing::Level::TRACE, || {
            machine.started().active()
        });
        let why = match answer {
            KeyAnswer::Unavailable(why) => why,
            _ => String::new(),
        };
        for value in machine.store.values() {
            assert!(!log.contains(&value), "a key was logged");
            assert!(!why.contains(&value), "a reason shows a key");
        }
    }
}

/// `secrets.store: files` is honoured where a password store exists: it is not
/// even asked, and the reason names the setting. A system without one says so.
#[test]
fn files_and_a_system_without_a_store_each_give_their_reason() {
    let machine = Machine::new(Mood::Fine);
    let lock = machine.dir.path().join("vault.lock");
    let os = Some((
        machine.store.clone() as Arc<dyn SecretStore + Send + Sync>,
        machine.store.clone() as Arc<dyn KeychainRead>,
    ));
    for (choice, os, reason) in [
        (SecretStoreChoice::Files, os, "secrets.store"),
        (SecretStoreChoice::Auto, None, "no password store"),
        (SecretStoreChoice::Keychain, None, "no password store"),
    ] {
        let keys = key_source(None, choice, os, machine.folder(), lock.clone());
        assert!(why_not(keys.active()).contains(reason), "{reason}");
    }
    assert_eq!(*machine.store.calls.lock(), 0, "the store was asked");
}

/// The operator names a key after the gateway has made its own: what is sealed
/// already still opens, and the next save is sealed with the operator's key.
#[test]
fn a_file_sealed_with_the_stores_key_opens_beside_a_configured_one() {
    use base64::Engine as _;

    let machine = Machine::new(Mood::Fine);
    let before = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    before.save("one", "url", &token("a")).unwrap();

    let path = machine.dir.path().join("key");
    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    crate::gateway::test_helpers::write_owner_only(&path, text).unwrap();
    let reference = format!("file:{}", path.display());
    let own = ConfiguredKey::new(&reference, LiveEnv::default().get(), machine.folder());
    let named = ready(own.active()).expect("the operator's key");
    let os = Some((
        machine.store.clone() as Arc<dyn SecretStore + Send + Sync>,
        machine.store.clone() as Arc<dyn KeychainRead>,
    ));
    let lock = machine.dir.path().join("vault.lock");
    let keys = key_source(
        Some(own),
        SecretStoreChoice::Auto,
        os,
        machine.folder(),
        lock,
    );

    // The operator's key wins: the file that names the other one is not used.
    let active = ready(keys.active()).expect("a key");
    assert!(active == named, "the store's key is active");
    std::fs::write(machine.named_key(), "damaged").unwrap();
    let active = ready(keys.active()).expect("a key");
    assert!(active == named, "sign_in_key.json was looked at");

    let after = TokenStorage::with_keys(machine.folder(), keys).unwrap();
    assert!(opens(&after, "one"), "only one source was asked");
    after.save("one", "url", &token("b")).unwrap();
    let sealed = std::fs::read_to_string(after.sealed_sign_in_path("one", "url")).unwrap();
    assert!(sealed.contains(&named), "sealed with the store's key");
}

/// While the operator's key is away, a renewal goes on under the key its file
/// names; once it is there, the file moves over to it.
#[test]
fn a_renewal_goes_on_while_the_configured_key_is_away() {
    use base64::Engine as _;

    let machine = Machine::new(Mood::Fine);
    let started = machine.started();
    let made = ready(started.active()).expect("the store's key");
    let before = TokenStorage::with_keys(machine.folder(), started).unwrap();
    before.save("one", "url", &token("a")).unwrap();

    let path = machine.dir.path().join("key");
    let reference = format!("file:{}", path.display());
    let own = ConfiguredKey::new(&reference, LiveEnv::default().get(), machine.folder());
    let os = Some((
        machine.store.clone() as Arc<dyn SecretStore + Send + Sync>,
        machine.store.clone() as Arc<dyn KeychainRead>,
    ));
    let lock = machine.dir.path().join("vault.lock");
    let auto = SecretStoreChoice::Auto;
    let keys = key_source(Some(own), auto, os, machine.folder(), lock);
    let storage = TokenStorage::with_keys(machine.folder(), Arc::clone(&keys)).unwrap();
    let renewed_with = || match storage.settle("one", "url", SaveFor::Renewal) {
        Ok(crate::oauth::storage::Settled::Sealed(key)) => Some(key.id.clone()),
        _ => None,
    };
    let holds = |access: &str| {
        let again = TokenStorage::with_keys(machine.folder(), Arc::clone(&keys)).unwrap();
        matches!(again.stored("one", "url"), Stored::Sealed(held) if held.access_token == access)
    };

    assert!(renewed_with() == Some(made), "the renewal was refused");
    assert!(
        storage.settle("two", "url", SaveFor::NewSignIn).is_err(),
        "a new sign-in went under the store's key"
    );
    storage.save("one", "url", &token("b")).unwrap();
    assert!(holds("b"), "not opened while the operator's key is away");

    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    crate::gateway::test_helpers::write_owner_only(&path, text).unwrap();
    let named = ready(keys.active()).expect("the operator's key");
    assert!(holds("b"), "not opened once the operator's key is there");
    assert!(renewed_with() == Some(named), "the file did not move over");
    storage.save("one", "url", &token("c")).unwrap();
    assert!(holds("c"), "not opened after it moved over");
}

/// The way out of a lost key without the web page: a key of one's own, a
/// restart, and the server removed and added again.
#[test]
fn a_key_of_ones_own_gets_a_removed_server_out_of_a_lost_one() {
    use base64::Engine as _;

    let machine = Machine::new(Mood::Fine);
    let before = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    before.save("one", "url", &token("a")).unwrap();
    machine.store.entries.lock().clear();
    let path = machine.dir.path().join("key");
    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    crate::gateway::test_helpers::write_owner_only(&path, text).unwrap();
    let restarted = |own: Option<ConfiguredKey>| {
        let os = Some((
            machine.store.clone() as Arc<dyn SecretStore + Send + Sync>,
            machine.store.clone() as Arc<dyn KeychainRead>,
        ));
        let lock = machine.dir.path().join("vault.lock");
        let keys = key_source(own, SecretStoreChoice::Auto, os, machine.folder(), lock);
        TokenStorage::with_keys(machine.folder(), keys).unwrap()
    };

    let without = restarted(None);
    without.delete("one", "url").unwrap();
    let refused = without.settle("one", "url", SaveFor::NewSignIn);
    assert!(refused.is_err(), "premise: removing alone is no way out");

    let reference = format!("file:{}", path.display());
    let own = ConfiguredKey::new(&reference, LiveEnv::default().get(), machine.folder());
    let with = restarted(Some(own));
    let settled = with.settle("one", "url", SaveFor::NewSignIn).unwrap();
    with.save_settled("one", "url", &token("b"), &settled)
        .unwrap();
    assert!(opens(&with, "one"));
}

/// The first look runs on a thread for blocking work, where the store may wait
/// too; a runtime with several threads allows that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sweep_gets_its_key_from_the_store_on_several_threads() {
    let machine = Machine::new(Mood::Fine);
    let watch = Arc::new(KeyWatch::new(machine.started()));
    let storage = TokenStorage::with_keys(machine.folder(), watch.clone()).unwrap();
    let plain = storage.token_path("one", "url");
    let text = serde_json::to_vec(&token("a")).unwrap();
    crate::gateway::test_helpers::write_owner_only(&plain, text).unwrap();
    std::fs::write(plain.with_extension("refresh.lock"), "").unwrap();
    let storage = Arc::new(storage);

    let sweep = crate::oauth::client::sweep_when_ready(Arc::clone(&storage), watch);
    let limit = std::time::Duration::from_secs(10);
    let done = tokio::time::timeout(limit, sweep).await;

    assert!(done.is_ok(), "the sweep did not end");
    assert!(opens(&storage, "one"), "it was not encrypted");
    assert!(!plain.exists(), "the unencrypted file stayed");
}

/// A caller of a tool can meet this reason: no path in it, but in the log.
#[test]
fn a_damaged_key_name_file_is_told_without_its_path() {
    let machine = Machine::new(Mood::Fine);
    let keys = machine.started();
    std::fs::write(machine.named_key(), "{").unwrap();
    let path = machine.named_key().display().to_string();
    let (told, log) = crate::test_log_capture::capture_warnings(|| why_not(keys.active()));
    assert!(!told.contains(&path), "a caller learns the path");
    assert!(log.contains(&path), "the log does not name the file");
}

/// Two uses in a row with `keys`: what a caller reads, and how many log lines
/// hold `words`.
fn told_twice(keys: &SystemKeys, words: &str) -> (String, usize) {
    let (told, log) = crate::test_log_capture::capture_warnings(|| {
        why_not(keys.active());
        why_not(keys.active())
    });
    let lines = log.lines().filter(|line| line.contains(words));
    (told, lines.count())
}

/// Every use of a sign-in asks, so the log says it once, and again only when
/// the key could be had in between.
#[test]
fn a_damaged_key_name_file_is_logged_once_each_time_it_breaks() {
    let machine = Machine::new(Mood::Fine);
    let keys = machine.started();
    ready(keys.active()).expect("a key");
    let good = std::fs::read(machine.named_key()).unwrap();
    for time in ["first", "second"] {
        std::fs::write(machine.named_key(), "{").unwrap();
        let (_, lines) = told_twice(&keys, "is damaged");
        assert_eq!(lines, 1, "the {time} time");
        std::fs::write(machine.named_key(), &good).unwrap();
        ready(keys.active()).expect("the key is back");
    }
}

/// The store's own words may name an entry or show how the machine is set up.
#[test]
fn what_the_password_store_says_is_for_the_log_and_doctor() {
    for (key_made, mood, words) in [
        (true, Mood::NoTools, "no tools here"),
        (true, Mood::Refuses, "another program's"),
        (false, Mood::NoTools, "no tools here"),
    ] {
        let machine = Machine::new(Mood::Fine);
        let os: OsStore = (machine.store.clone(), machine.store.clone());
        if key_made {
            ready(machine.started().active()).expect("a key");
        }
        machine.store.turn(mood);
        let (told, lines) = told_twice(&machine.started(), words);
        assert!(!told.contains(words), "a caller reads {words:?}");
        assert!(told.contains("mcp-gateway doctor"), "no place to look");
        assert_eq!(lines, 1, "{words:?} in the log");
        let seen = look_at_key(None, SecretStoreChoice::Auto, Some(&os), &machine.folder());
        let problem = seen.problem.expect("a problem");
        assert!(problem.contains(words), "doctor hides {words:?}");
    }
}

/// Whoever can write the files can put anything there. Only an id of our own
/// form is looked for, and nothing else gets into a message.
#[test]
fn a_key_id_of_another_form_is_damage_and_is_not_looked_for() {
    let machine = Machine::new(Mood::Fine);
    let storage = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    storage.save("one", "url", &token("a")).unwrap();
    let path = storage.sealed_sign_in_path("one", "url");
    let text = std::fs::read(&path).unwrap();
    let mut file: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let asked = *machine.store.calls.lock();
    for foreign in ["", "call us", "0123456789ABCDEF", "0123456789abcde"] {
        file["key_id"] = foreign.into();
        std::fs::write(&path, file.to_string()).unwrap();
        let found = storage.stored("one", "url");
        assert!(
            matches!(found, Stored::Unreadable(Unreadable::Damaged)),
            "{foreign:?} counts as a key"
        );
        let named = serde_json::json!({ "key_id": foreign }).to_string();
        std::fs::write(machine.named_key(), named).unwrap();
        why_not(machine.started().active());
    }
    assert_eq!(*machine.store.calls.lock(), asked, "the store was asked");
}

/// The file may lie on a disk that is not mounted now.
#[cfg(unix)]
#[test]
fn a_key_name_file_that_leads_nowhere_is_not_a_missing_one() {
    let machine = Machine::new(Mood::Fine);
    let keys = machine.started();
    let target = machine.dir.path().join("unmounted/file");
    std::os::unix::fs::symlink(target, machine.named_key()).unwrap();
    why_not(keys.active());
    assert!(machine.store.names().is_empty(), "a key was made");
    assert!(machine.named_key().is_symlink(), "the link was replaced");
}

/// The user turns the store off for new secrets. The key that is there stays
/// in use: sign-ins open and are saved with it, and no other key is made.
#[test]
fn sealed_sign_ins_outlive_a_switch_to_files() {
    let machine = Machine::new(Mood::Fine);
    let before = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    before.save("one", "url", &token("a")).unwrap();
    let names = machine.store.names();

    let after = TokenStorage::with_keys(machine.folder(), switched_to_files(&machine)).unwrap();
    assert!(opens(&after, "one"));
    after.save("one", "url", &token("b")).unwrap();
    assert!(opens(&after, "one"));
    assert!(machine.store.names() == names, "a key was made");
}

/// Then the store cannot be read: the reason names what the user can set.
#[test]
fn after_a_switch_to_files_an_unreadable_key_names_the_settings() {
    let machine = Machine::new(Mood::Fine);
    let before = TokenStorage::with_keys(machine.folder(), machine.started()).unwrap();
    before.save("one", "url", &token("a")).unwrap();
    for mood in [Mood::Locked, Mood::NoTools] {
        machine.store.turn(mood);
        let keys = switched_to_files(&machine);
        let after = TokenStorage::with_keys(machine.folder(), keys).unwrap();
        let Stored::Unreadable(why) = after.stored("one", "url") else {
            panic!("it opened, or counts as missing");
        };
        let why = why.to_string();
        for part in ["secrets.store", "secrets.sign_in_key"] {
            assert!(why.contains(part), "the message lacks {part:?}");
        }
    }
}

/// No config names the key's entry. In the list of saved secrets it would count
/// as unused, and an administrator would be offered to delete it.
#[test]
fn the_key_is_never_offered_as_an_unused_secret() {
    use crate::secret_store::{NewSecret, Vault, save_secrets, unused_entries};

    let machine = Machine::new(Mood::Fine);
    let config_dir = machine.dir.path();
    let vault = Vault::with_lock(config_dir, config_dir.join("vault.lock"));
    let spare = [NewSecret {
        field: "auth.bearer_token",
        value: b"spare",
    }];
    save_secrets(&vault, &*machine.store, &spare, |_| std::io::Result::Ok(()))
        .expect("another secret is saved");
    let id = ready(machine.started().active()).expect("a key");
    let entry = format!("mcp-gateway.sign-in-key.{id}");
    assert!(machine.store.names().contains(&entry), "it is not stored");

    let none_named = std::collections::BTreeSet::new();
    let unused = unused_entries(&vault, &[&*machine.store], &none_named).expect("the list");
    assert_eq!(unused.len(), 1, "the other secret is what the list finds");
    assert!(unused[0].name != entry, "the key is offered for deletion");
    for file in std::fs::read_dir(config_dir).expect("the config folder") {
        let path = file.expect("a file").path();
        if path.is_file() {
            let text = String::from_utf8_lossy(&std::fs::read(&path).expect("text")).into_owned();
            assert!(!text.contains(&id), "{} lists the key", path.display());
        }
    }
}

fn switched_to_files(machine: &Machine) -> Arc<dyn SignInKeys> {
    let os = Some((
        machine.store.clone() as Arc<dyn SecretStore + Send + Sync>,
        machine.store.clone() as Arc<dyn KeychainRead>,
    ));
    let lock = machine.dir.path().join("vault.lock");
    key_source(None, SecretStoreChoice::Files, os, machine.folder(), lock)
}
