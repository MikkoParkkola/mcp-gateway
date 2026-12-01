// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The writer's pending check: a config that names a secret entry whose
//! delete has not ended is refused, after the config's own checks and before
//! any intent, entry or byte (ADR-028 rule 6).

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use super::{ReplaceError, SecretStep};
use crate::secret_store::{FilesStore, MarkStores, StoreError, Vault, WriterCheck, writer_check};

/// Refuses `candidate` when it names an entry whose delete has not ended. The
/// vault is the save's own, or this config's; the stores a mark may belong to
/// are this config's files store and the platform's keychain, opened only
/// when the candidate names a mark.
pub(super) fn refuse_pending_named(
    target: &Path,
    candidate: &[u8],
    step: Option<&SecretStep>,
    deadline: Instant,
) -> Result<(), ReplaceError> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    let open = || -> Result<(Vault, MarkStores), StoreError> {
        #[cfg(test)]
        if let Some(found) = seam::stores_for(dir) {
            return Ok(found);
        }
        let vault = match step {
            Some(step) => step.vault.clone(),
            None => Vault::for_config_dir(dir)?,
        };
        let mut stores: MarkStores = vec![Arc::new(FilesStore::new(dir))];
        stores.extend(crate::config::keychain::os_secret_store());
        Ok((vault, stores))
    };
    match writer_check(dir, open, candidate, deadline) {
        Ok(WriterCheck::Clear) => Ok(()),
        Ok(WriterCheck::StillPending(class)) => Err(ReplaceError::SecretBeingDeleted { class }),
        Err(StoreError::Busy) => Err(ReplaceError::Busy),
        Err(error) => Err(ReplaceError::Failed(error.reason())),
    }
}

/// Rows put a test vault and test stores in place of the platform's, by
/// config directory, so the writer's check probes a fault store.
#[cfg(test)]
pub(crate) mod seam {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::secret_store::{MarkStores, Vault};

    static STORES: Mutex<Option<HashMap<PathBuf, (Vault, MarkStores)>>> = Mutex::new(None);

    /// The writer's check for configs in `dir` uses `vault` and `stores`.
    pub(crate) fn set(dir: &Path, vault: Vault, stores: MarkStores) {
        let mut slots = STORES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots
            .get_or_insert_with(HashMap::new)
            .insert(dir.to_path_buf(), (vault, stores));
    }

    pub(super) fn stores_for(dir: &Path) -> Option<(Vault, MarkStores)> {
        let slots = STORES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.as_ref()?.get(dir).cloned()
    }
}

#[cfg(all(test, feature = "webui"))]
#[path = "replace_pending_tests.rs"]
mod tests;
