// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A delete whose store call can outlive its caller: the intent line before
//! the call, the per-name in-flight lock, the outcome lines, and the probe
//! that settles a mark once no call can be running (ADR-028 rule 6).

use super::delete_tests::{Fault, LockHold, fault_entry, hold_vault};
use super::tests::{index_bytes, quiet, rig, soon};
use super::{DeleteRefused, Deleted, delete_unused};
use crate::secret_store::index::{Index, sync_seam};
use crate::secret_store::inflight::lock_path;
use crate::secret_store::{SecretStore, StoreError, StoreKind, Vault, fresh_name, unused_entries};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a row waits on another thread or a child before calling it hung.
const HUNG: Duration = Duration::from_secs(10);

fn index_text(dir: &Path) -> String {
    String::from_utf8(index_bytes(dir)).expect("the index is text")
}

/// One raw index line for (`name`, `store`), written as a delete would.
fn op_line(name: &str, store: &str, op: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","op":"{op}","at":1}}"#)
}

fn created_line(name: &str, store: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","created_at":7}}"#)
}

fn removed_line(name: &str, store: &str) -> String {
    format!(r#"{{"name":"{name}","store":"{store}","removed_at":9}}"#)
}

/// Appends `line` to the index as it is, with no reader in between.
fn plant(dir: &Path, line: &str) {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("secrets-index.jsonl"))
        .expect("open the index");
    writeln!(file, "{line}").expect("plant a line");
}

/// Plants a mark on (`name`, keychain) and checks it from the raw text first,
/// so a row's later failure is its own assertion, not a missing fixture.
fn plant_mark(dir: &Path, name: &str) {
    plant(dir, &op_line(name, "keychain", "deleting"));
    let text = index_text(dir);
    assert_eq!(
        text.matches(r#""op":"deleting""#).count(),
        1,
        "fixture: one planted mark:\n{text}"
    );
}

fn pending(dir: &Path) -> Vec<(String, String)> {
    Index::at(dir)
        .pending()
        .expect("pending")
        .into_iter()
        .map(|mark| (mark.name, mark.store))
        .collect()
}

fn live_names(dir: &Path) -> Vec<String> {
    Index::at(dir)
        .live()
        .expect("live")
        .into_iter()
        .map(|row| row.name)
        .collect()
}

/// `name`'s in-flight lock file, with its directory made owner-only.
fn lock_of(dir: &Path, name: &str) -> PathBuf {
    let path = lock_path(dir, name).expect("a generated name");
    let parent = path.parent().expect("lock dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let made = std::fs::DirBuilder::new().mode(0o700).create(parent);
        assert!(
            made.is_ok() || parent.is_dir(),
            "fixture: lock dir {made:?}"
        );
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(parent).expect("fixture: lock dir");
    path
}

/// The listing, which probes every mark first. An `exists` error is the
/// listing's own failure, not this helper's.
fn listing_probe(vault: &Vault, store: &dyn SecretStore) {
    let _ = unused_entries(vault, &[store], &BTreeSet::new());
}

/// Whether a try of `lock` from another thread finds it held.
fn held_elsewhere(lock: &Path) -> bool {
    let lock = lock.to_path_buf();
    std::thread::spawn(move || {
        matches!(
            crate::config_persistence::lock::lock_file_blocking(
                &lock,
                "the in-flight lock",
                std::time::Instant::now(),
            ),
            Err(crate::config_persistence::lock::NotLocked::Busy)
        )
    })
    .join()
    .expect("lock try")
}
