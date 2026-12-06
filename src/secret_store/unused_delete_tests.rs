// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Deleting one unused entry: re-checked under the vault lock, one store at a time, the deleting mark written before the store is asked to remove it.

use super::Deleted;
use super::tests::{index_bytes, list, quiet, rig, saved, secret_path, soon, sources};
#[cfg(unix)]
use super::tests::{save_field, scoped_removal};
use super::{DeleteRefused, NamingSources, delete_unused};
use crate::gateway::test_helpers::write_owner_only;
#[cfg(unix)]
use crate::secret_store::fresh_name;
use crate::secret_store::index::Index;
use crate::secret_store::{
    FilesStore, NewSecret, SaveError, SecretStore, StoreError, StoreKind, Vault, save_secrets,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// In-memory keychain store. `exists` and `delete` can be faulted after a save.
pub(super) struct Fault {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    calls: Mutex<Vec<String>>,
    exists_error: Mutex<Option<StoreError>>,
    delete_error: Mutex<Option<StoreError>>,
    /// Answers `exists` gives in turn before the override above is read.
    exists_replies: Mutex<std::collections::VecDeque<Result<bool, StoreError>>>,
    /// Runs inside the next `delete`, before it answers.
    on_delete: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Runs inside the next `settle_absent`, before it answers.
    on_settle: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    settle_error: Mutex<Option<StoreError>>,
}

impl Fault {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::default(),
            calls: Mutex::default(),
            exists_error: Mutex::default(),
            delete_error: Mutex::default(),
            exists_replies: Mutex::default(),
            on_delete: Mutex::default(),
            on_settle: Mutex::default(),
            settle_error: Mutex::default(),
        }
    }

    /// Runs `hook` inside the next `delete` call.
    pub(super) fn on_delete(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_delete.lock().expect("delete hook") = Some(Box::new(hook));
    }

    /// Runs `hook` inside the next `settle_absent` call.
    pub(super) fn on_settle(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_settle.lock().expect("settle hook") = Some(Box::new(hook));
    }

    pub(super) fn set_settle(&self, error: StoreError) {
        *self.settle_error.lock().expect("settle fault") = Some(error);
    }

    /// Queues answers for the next `exists` calls, one per call.
    pub(super) fn script_exists(&self, replies: Vec<Result<bool, StoreError>>) {
        self.exists_replies
            .lock()
            .expect("exists script")
            .extend(replies);
    }

    pub(super) fn land(&self, name: &str) {
        self.entries
            .lock()
            .expect("entries")
            .insert(name.to_owned(), b"v".to_vec());
    }

    pub(super) fn set_exists(&self, error: StoreError) {
        *self.exists_error.lock().expect("exists fault") = Some(error);
    }

    pub(super) fn clear_exists(&self) {
        *self.exists_error.lock().expect("exists fault") = None;
    }

    pub(super) fn set_delete(&self, error: StoreError) {
        *self.delete_error.lock().expect("delete fault") = Some(error);
    }

    pub(super) fn clear(&self) {
        self.calls.lock().expect("calls").clear();
    }

    pub(super) fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls").clone()
    }

    pub(super) fn saw(&self, prefix: &str) -> bool {
        self.calls().iter().any(|call| call.starts_with(prefix))
    }

    fn note(&self, what: &str, name: &str) {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("{what} {name}"));
    }
}

impl SecretStore for Fault {
    crate::secret_store::sync_delete_holding!();
    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }

    fn limit(&self) -> usize {
        4096
    }

    fn probe(&self) -> Result<(), StoreError> {
        Ok(())
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.note("exists", name);
        if let Some(reply) = self
            .exists_replies
            .lock()
            .expect("exists script")
            .pop_front()
        {
            return reply;
        }
        if let Some(error) = self.exists_error.lock().expect("exists fault").clone() {
            return Err(error);
        }
        Ok(self.entries.lock().expect("entries").contains_key(name))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        self.note("create", name);
        let mut entries = self.entries.lock().expect("entries");
        if entries.contains_key(name) {
            return Err(StoreError::Exists);
        }
        entries.insert(name.to_owned(), value.to_vec());
        Ok(format!("keychain:{name}"))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.note("delete", name);
        let hook = self.on_delete.lock().expect("delete hook").take();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(error) = self.delete_error.lock().expect("delete fault").clone() {
            return Err(error);
        }
        self.entries.lock().expect("entries").remove(name);
        Ok(())
    }

    fn settle_absent(&self, name: &str) -> Result<(), StoreError> {
        self.note("settle", name);
        let hook = self.on_settle.lock().expect("settle hook").take();
        if let Some(hook) = hook {
            hook();
        }
        self.settle_error
            .lock()
            .expect("settle fault")
            .clone()
            .map_or(Ok(()), Err)
    }
}

pub(super) fn fault_entry() -> (
    tempfile::TempDir,
    Vault,
    Fault,
    String,
    Vec<u8>,
    NamingSources,
) {
    let (dir, vault) = rig();
    // The fault store reports the keychain kind; these rows test the delete's own checks,
    // which the macOS and Windows keychain guard would refuse before reaching.
    super::seam::GUARD_KEYCHAIN.with(|cell| cell.set(Some(false)));
    let store = Fault::new();
    save_secrets(
        &vault,
        &store,
        &[NewSecret {
            field: "f",
            value: b"v",
        }],
        |_| Ok::<_, &str>(()),
    )
    .expect("save");
    let name = Index::at(dir.path())
        .live()
        .expect("index")
        .into_iter()
        .next()
        .expect("one indexed name")
        .name;
    store.clear();
    let index = index_bytes(dir.path());
    let sources = quiet(dir.path());
    (dir, vault, store, name, index, sources)
}

/// The delete every row here makes: `name` from `store`, deadline [`soon`].
pub(super) fn delete_now(
    vault: &Vault,
    store: &dyn SecretStore,
    name: &str,
    sources: &NamingSources,
) -> Result<Deleted, DeleteRefused> {
    delete_unused(vault, store, name, sources, soon())
}

/// Whether a delete was refused as a plain failure, on either side of the store call.
pub(super) fn refused_as_failed(got: &Result<Deleted, DeleteRefused>) -> bool {
    matches!(
        got,
        Err(DeleteRefused::NotAttempted(_) | DeleteRefused::Unconfirmed(_))
    )
}

/// The ops of the lines a delete appended after `before` ("other" for a
/// created or removal line), each checked to be about `name` in `store`: a
/// line for another entry or store fails the row.
fn ops_written(dir: &std::path::Path, before: &[u8], name: &str, store: &str) -> Vec<String> {
    let all = index_bytes(dir);
    assert!(
        all.starts_with(before),
        "the lines before the delete changed:\n{}",
        String::from_utf8_lossy(&all)
    );
    String::from_utf8_lossy(&all[before.len()..])
        .lines()
        .map(|line| {
            let parsed: serde_json::Value = serde_json::from_str(line).expect("an index line");
            assert_eq!(parsed["name"], name, "a line for another entry: {line}");
            assert_eq!(parsed["store"], store, "a line for another store: {line}");
            parsed["op"].as_str().unwrap_or("other").to_owned()
        })
        .collect()
}

/// [`fault_entry`]'s parts by name, for rows that only delete it.
pub(super) struct Rig {
    pub(super) dir: tempfile::TempDir,
    pub(super) vault: Vault,
    pub(super) store: Fault,
    pub(super) name: String,
    pub(super) index: Vec<u8>,
    pub(super) sources: NamingSources,
}

pub(super) fn fault_rig() -> Rig {
    let (dir, vault, store, name, index, sources) = fault_entry();
    Rig {
        dir,
        vault,
        store,
        name,
        index,
        sources,
    }
}

impl Rig {
    pub(super) fn delete(&self) -> Result<Deleted, DeleteRefused> {
        delete_now(&self.vault, &self.store, &self.name, &self.sources)
    }
}

/// The vault lock, held on another thread. A same-thread flock does not
/// exclude the caller that is about to delete.
pub(super) struct LockHold {
    release: Option<mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

pub(super) fn hold_vault(lock: PathBuf) -> LockHold {
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let held = crate::config_persistence::lock::lock_file_blocking(
            &lock,
            "the secret vault",
            Instant::now() + Duration::from_secs(5),
        )
        .expect("hold the vault lock");
        held_tx.send(()).expect("held");
        let _ = release_rx.recv();
        drop(held);
    });
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the vault lock is held");
    LockHold {
        release: Some(release_tx),
        handle: Some(handle),
    }
}

impl LockHold {
    pub(super) fn release(mut self) {
        self.join();
    }

    fn join(&mut self) {
        if let Some(tx) = self.release.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.join().expect("vault lock holder");
        }
    }
}

impl Drop for LockHold {
    fn drop(&mut self) {
        if let Some(tx) = self.release.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn delete_removes_one_entry() {
    const ROW: &str = "delete_removes_one_entry";
    let (dir, vault) = rig();
    let store = FilesStore::new(dir.path());
    let first = save_field(&vault, dir.path(), "auth.bearer_token", b"one");
    let second = save_field(&vault, dir.path(), "key_server.admin_token", b"two");
    let sources = quiet(dir.path());
    let got = delete_unused(&vault, &store, &first, &sources, soon());
    assert_eq!(got, Ok(Deleted::Removed), "{ROW}: {got:?}");
    assert!(
        !secret_path(dir.path(), &first).exists(),
        "{ROW}: file remains"
    );
    let listed = list(&vault, &[&store]);
    assert!(
        listed.iter().all(|entry| entry.name != first),
        "{ROW}: still listed: {listed:?}"
    );
    assert!(
        listed.iter().any(|entry| entry.name == second),
        "{ROW}: other entry dropped: {listed:?}"
    );
    let text = std::fs::read_to_string(dir.path().join("secrets-index.jsonl")).expect("index");
    assert!(
        scoped_removal(&text, &first),
        "{ROW}: removal line is not store-scoped:\n{text}"
    );
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn delete_keeps_same_name_in_other_store() {
    const ROW: &str = "delete_keeps_same_name_in_other_store";
    let (dir, vault) = rig();
    // The fault store reports the keychain kind; this row tests the delete's own
    // store scoping, which the macOS and Windows keychain guard would refuse first.
    super::seam::GUARD_KEYCHAIN.with(|cell| cell.set(Some(false)));
    let files = FilesStore::new(dir.path());
    let name = save_field(&vault, dir.path(), "f", b"v");
    let fault = Fault::new();
    fault.land(&name);
    Index::at(dir.path())
        .append_created(&name, StoreKind::Keychain)
        .expect("index");
    let sources = quiet(dir.path());
    let got = delete_unused(&vault, &files, &name, &sources, soon());
    assert_eq!(got, Ok(Deleted::Removed), "{ROW}: {got:?}");
    assert!(
        !secret_path(dir.path(), &name).exists(),
        "{ROW}: files entry remains"
    );
    let listed = list(&vault, &[&files, &fault]);
    assert_eq!(listed.len(), 1, "{ROW}: {listed:?}");
    assert_eq!(listed[0].name, name, "{ROW}: {listed:?}");
    assert_eq!(listed[0].store, StoreKind::Keychain, "{ROW}: {listed:?}");
    let again = delete_unused(&vault, &fault, &name, &sources, soon());
    assert_eq!(
        again,
        Ok(Deleted::Removed),
        "{ROW}: keychain delete {again:?}"
    );
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn delete_refuses_unlisted_and_mismatch() {
    const ROW: &str = "delete_refuses_unlisted_and_mismatch";
    let (dir, vault) = rig();
    let files = FilesStore::new(dir.path());
    let sources = quiet(dir.path());
    let ghost = fresh_name("missing", 1, 1);
    let before = index_bytes(dir.path());
    let got = delete_unused(&vault, &files, &ghost, &sources, soon());
    assert_eq!(
        got,
        Err(DeleteRefused::NotListed),
        "{ROW}: unlisted {got:?}"
    );
    assert_eq!(index_bytes(dir.path()), before, "{ROW}: index changed");
    let only = fresh_name("other", 2, 2);
    Index::at(dir.path())
        .append_created(&only, StoreKind::Keychain)
        .expect("index");
    let before = index_bytes(dir.path());
    let got = delete_unused(&vault, &files, &only, &sources, soon());
    assert_eq!(
        got,
        Err(DeleteRefused::StoreMismatch),
        "{ROW}: mismatch {got:?}"
    );
    assert_eq!(index_bytes(dir.path()), before, "{ROW}: index changed");
}

#[cfg(tp4)]
#[test]
fn delete_refuses_bad_names() {
    const ROW: &str = "delete_refuses_bad_names";
    let (dir, vault) = rig();
    let gateway = dir.path().join("gateway.yaml");
    let before = b"k: clean\n".to_vec();
    write_owner_only(&gateway, &before).expect("yaml");
    std::fs::create_dir_all(dir.path().join("secrets")).expect("secrets");
    let store = FilesStore::new(dir.path());
    let sources = sources(dir.path());
    for bad in ["../gateway.yaml", "a/b"] {
        let got = delete_unused(&vault, &store, bad, &sources, soon());
        assert_eq!(got, Err(DeleteRefused::BadName), "{ROW} {bad}: {got:?}");
    }
    assert_eq!(
        std::fs::read(&gateway).expect("yaml"),
        before,
        "{ROW}: gateway.yaml changed"
    );
    let del = store.delete("../gateway.yaml");
    let after = std::fs::read(&gateway).ok();
    assert!(
        del.is_err(),
        "{ROW}: files delete accepted '../gateway.yaml': {del:?}"
    );
    assert_eq!(
        after.as_deref(),
        Some(before.as_slice()),
        "{ROW}: gateway.yaml changed"
    );
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn delete_refuses_named() {
    const ROW: &str = "delete_refuses_named";
    let (dir, vault, name) = saved();
    let suffix = name.rsplit('.').next().expect("suffix");
    write_owner_only(dir.path().join("gateway.yaml"), format!("k: {suffix}\n")).expect("yaml");
    let path = secret_path(dir.path(), &name);
    let file = std::fs::read(&path).expect("entry");
    let index = index_bytes(dir.path());
    let got = delete_unused(
        &vault,
        &FilesStore::new(dir.path()),
        &name,
        &sources(dir.path()),
        soon(),
    );
    assert_eq!(got, Err(DeleteRefused::Named), "{ROW}: {got:?}");
    assert_eq!(
        std::fs::read(&path).expect("entry"),
        file,
        "{ROW}: entry changed"
    );
    assert_eq!(index_bytes(dir.path()), index, "{ROW}: index changed");
}

#[cfg(tp4)]
#[test]
fn delete_failure_ends_its_mark_and_writes_no_removal() {
    const ROW: &str = "delete_failure_ends_its_mark_and_writes_no_removal";
    let (dir, vault, store, name, index, sources) = fault_entry();
    store.set_delete(StoreError::Failed("injected delete failure".to_owned()));
    let got = delete_now(&vault, &store, &name, &sources);
    assert!(
        store.saw("delete "),
        "{ROW}: delete was not asked: {:?}",
        store.calls()
    );
    assert!(refused_as_failed(&got), "{ROW}: {got:?}");
    // The delete's mark, then the end the refusal wrote; never a removal.
    let ops = ops_written(dir.path(), &index, &name, store.kind().as_str());
    assert_eq!(ops, ["deleting", "delete_ended"], "{ROW}: {ops:?}");
    let listed = list(&vault, &[&store]);
    assert_eq!(listed.len(), 1, "{ROW}: {listed:?}");
    assert_eq!(listed[0].name, name, "{ROW}: dropped");
}

#[cfg(tp4)]
#[test]
fn exists_error_writes_no_line() {
    const ROW: &str = "exists_error_writes_no_line";
    let (dir, vault, store, name, index, sources) = fault_entry();
    store.set_exists(StoreError::TimedOut);
    let got = delete_now(&vault, &store, &name, &sources);
    assert!(
        store.saw("exists "),
        "{ROW}: exists was not asked: {:?}",
        store.calls()
    );
    assert!(
        matches!(got, Err(DeleteRefused::TimedOut | DeleteRefused::NotAttempted(_))),
        "{ROW}: {got:?}"
    );
    assert_eq!(index_bytes(dir.path()), index, "{ROW}: index changed");
    store.clear_exists();
    let listed = list(&vault, &[&store]);
    assert_eq!(listed.len(), 1, "{ROW}: {listed:?}");
    assert_eq!(
        listed[0].name, name,
        "{ROW}: dropped once the fault cleared"
    );
}

#[cfg(tp4)]
#[test]
fn delete_timed_out_keeps_listing() {
    const ROW: &str = "delete_timed_out_keeps_listing";
    let (dir, vault, store, name, index, sources) = fault_entry();
    store.set_delete(StoreError::TimedOut);
    let got = delete_now(&vault, &store, &name, &sources);
    assert_eq!(got, Err(DeleteRefused::TimedOut), "{ROW}: {got:?}");
    // Only the mark: the call may still land, so nothing ends it here.
    let ops = ops_written(dir.path(), &index, &name, store.kind().as_str());
    assert_eq!(ops, ["deleting"], "{ROW}: {ops:?}");
    let listed = list(&vault, &[&store]);
    assert_eq!(listed.len(), 1, "{ROW}: {listed:?}");
    assert_eq!(listed[0].name, name, "{ROW}: dropped");
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn already_gone_writes_the_line() {
    const ROW: &str = "already_gone_writes_the_line";
    let (dir, vault, name) = saved();
    std::fs::remove_file(secret_path(dir.path(), &name)).expect("remove by hand");
    let sources = quiet(dir.path());
    let store = FilesStore::new(dir.path());
    let got = delete_now(&vault, &store, &name, &sources);
    assert_eq!(got, Ok(Deleted::AlreadyGone), "{ROW}: {got:?}");
    let text = std::fs::read_to_string(dir.path().join("secrets-index.jsonl")).expect("index");
    assert!(
        scoped_removal(&text, &name),
        "{ROW}: no store-scoped removal line:\n{text}"
    );
    let again = delete_now(&vault, &store, &name, &sources);
    assert_eq!(
        again,
        Ok(Deleted::AlreadyGone),
        "{ROW}: second call {again:?}"
    );
}

#[cfg(tp4)]
#[cfg(unix)]
#[test]
fn delete_waits_for_the_vault_alone() {
    const ROW: &str = "delete_waits_for_the_vault_alone";
    let (dir, vault, name) = saved();
    let path = secret_path(dir.path(), &name);
    let file = std::fs::read(&path).expect("entry");
    let index = index_bytes(dir.path());
    let sources = quiet(dir.path());
    let hold = hold_vault(vault.lock_path().to_path_buf());
    let started = Instant::now();
    let got = delete_unused(
        &vault,
        &FilesStore::new(dir.path()),
        &name,
        &sources,
        started + Duration::from_millis(200),
    );
    let waited = started.elapsed();
    hold.release();
    assert_eq!(got, Err(DeleteRefused::Busy), "{ROW}: {got:?}");
    // Far below the store's 30 s lock wait: the delete gave up at its own deadline.
    assert!(waited < Duration::from_secs(10), "{ROW}: waited {waited:?}");
    assert_eq!(
        std::fs::read(&path).expect("entry"),
        file,
        "{ROW}: entry changed"
    );
    assert_eq!(index_bytes(dir.path()), index, "{ROW}: index changed");
}

/// Off Unix every files-store delete is refused before the lock. The entry and the index stay.
#[cfg(tp4)]
#[cfg(not(unix))]
#[test]
fn files_delete_refused_off_unix() {
    const ROW: &str = "files_delete_refused_off_unix";
    let (dir, vault, name) = saved();
    let path = secret_path(dir.path(), &name);
    let file = std::fs::read(&path).unwrap_or_else(|error| panic!("{ROW}: entry: {error}"));
    let index = index_bytes(dir.path());
    let got = delete_unused(
        &vault,
        &FilesStore::new(dir.path()),
        &name,
        &quiet(dir.path()),
        soon(),
    );
    let text = match &got {
        Err(DeleteRefused::NotAttempted(text)) => text.as_str(),
        other => panic!("{ROW}: {other:?}"),
    };
    assert!(text.contains("links"), "{ROW}: {text}");
    let again = std::fs::read(&path).unwrap_or_else(|error| panic!("{ROW}: entry: {error}"));
    assert_eq!(again, file, "{ROW}: entry changed");
    assert_eq!(index_bytes(dir.path()), index, "{ROW}: index changed");
}

/// A refused commit rolls the new keychain entry back. The removal line names
/// that store.
#[cfg(tp4)]
#[test]
fn rollback_writes_a_store_scoped_line() {
    const ROW: &str = "rollback_writes_a_store_scoped_line";
    let (dir, vault) = rig();
    let store = Fault::new();
    let saved = save_secrets(
        &vault,
        &store,
        &[NewSecret {
            field: "f",
            value: b"v",
        }],
        |_| Err::<(), &str>("commit refused"),
    );
    assert!(
        matches!(saved, Err(SaveError::Commit(_))),
        "{ROW}: {saved:?}"
    );
    let text = std::fs::read_to_string(dir.path().join("secrets-index.jsonl"))
        .unwrap_or_else(|error| panic!("{ROW}: index: {error}"));
    let created = text
        .lines()
        .find(|line| line.contains("created_at"))
        .unwrap_or_else(|| panic!("{ROW}: no created line:\n{text}"));
    let created: serde_json::Value = serde_json::from_str(created)
        .unwrap_or_else(|error| panic!("{ROW}: created line: {error}"));
    let name = created["name"].as_str().unwrap_or("");
    assert!(!name.is_empty(), "{ROW}: created name:\n{text}");
    let removals: Vec<_> = text
        .lines()
        .filter(|line| line.contains(name) && line.contains("removed_at"))
        .collect();
    assert_eq!(removals.len(), 1, "{ROW}: {text}");
    let parsed: serde_json::Value = serde_json::from_str(removals[0])
        .unwrap_or_else(|error| panic!("{ROW}: removal line: {error}"));
    assert_eq!(parsed["name"].as_str(), Some(name), "{ROW}: {text}");
    assert_eq!(parsed["store"].as_str(), Some("keychain"), "{ROW}: {text}");
}

/// A removal line for a name the store still holds is not an entry that is
/// already gone. The delete refuses and leaves the entry.
#[cfg(tp4)]
#[test]
fn retired_name_still_held_is_not_already_gone() {
    const ROW: &str = "retired_name_still_held_is_not_already_gone";
    let (dir, vault, store, name, _index, sources) = fault_entry();
    Index::at(dir.path())
        .append_removed_in(&name, StoreKind::Keychain)
        .unwrap_or_else(|error| panic!("{ROW}: retire: {error:?}"));
    let got = delete_now(&vault, &store, &name, &sources);
    assert_eq!(got, Err(DeleteRefused::NotListed), "{ROW}: {got:?}");
    assert_eq!(store.exists(&name), Ok(true), "{ROW}: entry is gone");
}

/// A retired name whose store cannot answer is not reported gone: the store's
/// error decides, and nothing is written.
#[cfg(tp4)]
#[test]
fn retired_name_with_a_failing_store_is_not_already_gone() {
    const ROW: &str = "retired_name_with_a_failing_store_is_not_already_gone";
    let (dir, vault, store, name, _index, sources) = fault_entry();
    Index::at(dir.path())
        .append_removed_in(&name, StoreKind::Keychain)
        .unwrap_or_else(|error| panic!("{ROW}: retire: {error:?}"));
    let before = index_bytes(dir.path());
    store.set_exists(StoreError::TimedOut);
    let got = delete_now(&vault, &store, &name, &sources);
    assert_eq!(got, Err(DeleteRefused::TimedOut), "{ROW}: {got:?}");
    assert_eq!(index_bytes(dir.path()), before, "{ROW}: index changed");
}
