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

pub(super) struct TestVault {
    limit: usize,
    probe: Result<(), StoreError>,
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    log: Mutex<Vec<String>>,
}

impl TestVault {
    /// A vault that keeps up to `limit` bytes and answers the probe with `probe`.
    pub(super) fn new(limit: usize, probe: Result<(), StoreError>) -> Self {
        Self {
            limit,
            probe,
            entries: Mutex::new(BTreeMap::new()),
            log: Mutex::new(Vec::new()),
        }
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

    /// The calls that changed the vault, in order: `create <name>`, `delete <name>`.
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
        Ok(self.entries.lock().unwrap().contains_key(name))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(name) {
            return Err(StoreError::Exists);
        }
        entries.insert(name.to_owned(), value.to_vec());
        self.log.lock().unwrap().push(format!("create {name}"));
        Ok(format!("keychain:{name}"))
    }

    /// An absent entry is removed already, as the real keychains answer.
    fn delete(&self, name: &str) -> Result<(), StoreError> {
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
