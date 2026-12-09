// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A keychain stand-in for the store's rows: both the writer and the reader,
//! with a set limit and probe answer, its entries in memory and a log of the
//! calls that change them. No row touches a real keychain.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::config::keychain::{KeychainError, KeychainRead};
use crate::secret_store::{SecretStore, StoreError, StoreKind};
use crate::wiped_bytes::WipedBytes;

/// A temporary folder for a row, reachable by its owner only. `tempfile`
/// leaves a new folder's mode to the umask, and under a umask such as 002 the
/// store is right to refuse a group-writable root or folder above it, so every
/// unix row makes its folders through this instead. On unix it lives in
/// `/tmp` (sticky, so the ancestry rule accepts it), not `$TMPDIR`, which a
/// build host may point at a group-writable folder.
pub(super) fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // ponytail: fixed `/tmp`; take a configured base if a host lacks one.
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
    }
    #[cfg(not(unix))]
    tempfile::tempdir()
}

pub(super) struct TestVault {
    limit: usize,
    probe: Result<(), StoreError>,
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    log: Mutex<Vec<String>>,
    fail_deletes: std::sync::atomic::AtomicBool,
    creates_time_out: std::sync::atomic::AtomicBool,
    exists_fails: Mutex<Option<StoreError>>,
    on_exists: Mutex<Option<ExistsHook>>,
}

/// Run at every `exists` and `delete` call, before it answers.
pub(super) type ExistsHook = Box<dyn Fn() + Send>;

impl TestVault {
    /// A vault that keeps up to `limit` bytes and answers the probe with `probe`.
    pub(super) fn new(limit: usize, probe: Result<(), StoreError>) -> Self {
        Self {
            limit,
            probe,
            entries: Mutex::new(BTreeMap::new()),
            log: Mutex::new(Vec::new()),
            fail_deletes: std::sync::atomic::AtomicBool::new(false),
            creates_time_out: std::sync::atomic::AtomicBool::new(false),
            exists_fails: Mutex::new(None),
            on_exists: Mutex::new(None),
        }
    }

    /// From now on every `exists` answers `failure` (or works again on `None`).
    pub(super) fn fail_exists(&self, failure: Option<StoreError>) {
        *self.exists_fails.lock().unwrap() = failure;
    }

    /// Runs `hook` at every `exists` and `delete` call, before it answers.
    pub(super) fn on_call(&self, hook: ExistsHook) {
        *self.on_exists.lock().unwrap() = Some(hook);
    }

    /// From now on every create writes its entry and then answers
    /// `TimedOut`, as a keychain call that finished after its bound would.
    pub(super) fn fail_creates_timed_out(&self) {
        self.creates_time_out
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Creates answer Ok again.
    pub(super) fn allow_creates(&self) {
        self.creates_time_out
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// From now on every delete fails and removes nothing.
    pub(super) fn fail_deletes(&self) {
        self.fail_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Deletes work again.
    pub(super) fn allow_deletes(&self) {
        self.fail_deletes
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// The names the vault holds now, in order.
    pub(super) fn names(&self) -> Vec<String> {
        self.entries.lock().unwrap().keys().cloned().collect()
    }

    /// A vault with a working probe and the macOS keychain's limit.
    pub(super) fn working() -> Self {
        Self::new(65_535, Ok(()))
    }

    /// Plants `value` as `name` without logging it, as an earlier save would.
    pub(super) fn plant(&self, name: &str, value: &[u8]) {
        self.entries
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.to_vec());
    }

    /// The calls that probed or changed the vault, in order: `exists <name>`,
    /// `create <name>`, `delete <name>`.
    pub(super) fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl SecretStore for TestVault {
    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }

    fn limit(&self) -> usize {
        self.limit
    }

    fn probe(&self) -> Result<(), StoreError> {
        self.probe.clone()
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        if let Some(hook) = self.on_exists.lock().unwrap().as_ref() {
            hook();
        }
        self.log.lock().unwrap().push(format!("exists {name}"));
        if let Some(failure) = self.exists_fails.lock().unwrap().clone() {
            return Err(failure);
        }
        Ok(self.entries.lock().unwrap().contains_key(name))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(name) {
            return Err(StoreError::Exists);
        }
        entries.insert(name.to_owned(), value.to_vec());
        self.log.lock().unwrap().push(format!("create {name}"));
        if self
            .creates_time_out
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::TimedOut);
        }
        Ok(format!("keychain:{name}"))
    }

    /// An absent entry is removed already, as the real keychains answer.
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        if let Some(hook) = self.on_exists.lock().unwrap().as_ref() {
            hook();
        }
        if self.fail_deletes.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Failed(
                "the test vault refuses deletes".to_owned(),
            ));
        }
        self.entries.lock().unwrap().remove(name);
        self.log.lock().unwrap().push(format!("delete {name}"));
        Ok(())
    }

    crate::secret_store::sync_delete_holding!();
}

impl KeychainRead for TestVault {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        self.entries
            .lock()
            .unwrap()
            .get(name)
            .map(|value| WipedBytes::new(value.clone()))
            .ok_or(KeychainError::Missing)
    }
}
