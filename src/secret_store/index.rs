// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The entry index, `<config dir>/secrets-index.jsonl` (ADR-028 rule 6).
//!
//! Every name a save is about to create is appended and synced, with its
//! directory, before the create runs, so a crash between the two leaves a
//! name the listing can still check. A rolled-back name is appended as
//! removed. No store is ever enumerated: that would return values.

use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{StoreError, StoreKind, failed, now_ms};

/// One index line: a created entry, or the removal of one.
#[derive(Serialize, Deserialize)]
struct Line {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed_at: Option<u64>,
    /// A delete's own lines: `deleting` before its store call, `delete_ended`
    /// when the store refused it; `at` is when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    at: Option<u64>,
}

/// The `op` of a delete's intent line.
const DELETING: &str = "deleting";
/// The `op` of a line ending an intent whose store call refused the delete.
const DELETE_ENDED: &str = "delete_ended";

/// The index of one config directory.
#[derive(Clone)]
pub(super) struct Index {
    path: PathBuf,
}

impl Index {
    /// The index beside `config_dir`'s `secrets/`, outside it.
    pub(super) fn at(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join("secrets-index.jsonl"),
        }
    }

    /// Whether the index file is there.
    pub(super) fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Records that `name` is about to be created in `kind`, durably.
    pub(super) fn append_created(&self, name: &str, kind: StoreKind) -> Result<(), StoreError> {
        self.append(&Line {
            name: name.to_owned(),
            store: Some(kind.as_str().to_owned()),
            created_at: Some(now_ms()),
            removed_at: None,
            op: None,
            at: None,
        })
    }

    /// Records that `name` was removed from `kind` alone: the same name in the
    /// other store stays live.
    pub(super) fn append_removed_in(&self, name: &str, kind: StoreKind) -> Result<(), StoreError> {
        self.append(&Line {
            name: name.to_owned(),
            store: Some(kind.as_str().to_owned()),
            created_at: None,
            removed_at: Some(now_ms()),
            op: None,
            at: None,
        })
    }

    /// Records, durably, that a delete of `name` from `kind` is about to call
    /// the store: until a later line ends it, the name is pending.
    pub(super) fn append_deleting(&self, name: &str, kind: StoreKind) -> Result<(), StoreError> {
        self.append_op(name, kind, DELETING)
    }

    /// Records that the store refused the delete of `name` from `kind`: the
    /// entry is still there, and no call is left running.
    pub(super) fn append_ended(&self, name: &str, kind: StoreKind) -> Result<(), StoreError> {
        self.append_op(name, kind, DELETE_ENDED)
    }

    fn append_op(&self, name: &str, kind: StoreKind, op: &str) -> Result<(), StoreError> {
        self.append(&Line {
            name: name.to_owned(),
            store: Some(kind.as_str().to_owned()),
            created_at: None,
            removed_at: None,
            op: Some(op.to_owned()),
            at: Some(now_ms()),
        })
    }

    /// The directory this index lives in: the config directory.
    pub(super) fn dir(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }

    fn append(&self, line: &Line) -> Result<(), StoreError> {
        let mut file = match crate::config_persistence::create_new_private(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .open(&self.path)
                .map_err(|e| failed("cannot open the secrets index", &e))?,
            Err(e) => return Err(failed("cannot create the secrets index", &e)),
        };
        let mut text = serde_json::to_string(line)
            .map_err(|e| StoreError::Failed(format!("cannot encode an index line: {e}")))?;
        // A torn last line from a crash is closed first, so it stays one
        // unreadable line instead of corrupting this one.
        if !ends_with_newline(&mut file).map_err(|e| failed("cannot read the secrets index", &e))? {
            text.insert(0, '\n');
        }
        text.push('\n');
        file.write_all(text.as_bytes())
            .map_err(|e| failed("cannot write the secrets index", &e))?;
        sync_file(&file).map_err(|e| failed("cannot sync the secrets index", &e))?;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        sync_dir(dir).map_err(|e| failed("cannot sync the secrets index directory", &e))
    }

    /// Every name created and not removed, in index order. A removal line that
    /// names a store retires only that store's row; one without (a save's
    /// rollback, an older line) retires every row of the name. Unreadable lines,
    /// such as a torn last one, are skipped.
    pub(super) fn live(&self) -> Result<Vec<Live>, StoreError> {
        let mut live: Vec<Live> = Vec::new();
        for line in self.lines()? {
            // A delete's own lines create nothing and remove nothing.
            if line.op.is_some() {
                continue;
            }
            if line.removed_at.is_some() {
                live.retain(|entry| {
                    entry.name != line.name
                        || line
                            .store
                            .as_ref()
                            .is_some_and(|store| *store != entry.store)
                });
            } else if let Some(store) = line.store {
                live.push(Live {
                    name: line.name,
                    store,
                    created_at_ms: line.created_at.unwrap_or(0),
                });
            }
        }
        Ok(live)
    }

    /// Whether `name` was ever created in `kind`, live or removed since: a
    /// delete repeated after its removal line finds the entry already gone.
    pub(super) fn recorded_in(&self, name: &str, kind: StoreKind) -> Result<bool, StoreError> {
        Ok(self.lines()?.iter().any(|line| {
            line.name == name
                && line.removed_at.is_none()
                && line.op.is_none()
                && line.store.as_deref() == Some(kind.as_str())
        }))
    }

    /// Every (name, store) a delete marked and no later line ended, oldest
    /// mark first.
    pub(super) fn pending(&self) -> Result<Vec<Pending>, StoreError> {
        let mut pending: Vec<Pending> = Vec::new();
        for line in self.lines()? {
            let ends = line.removed_at.is_some() || line.op.as_deref() == Some(DELETE_ENDED);
            if ends {
                // Scoped to its store; an unscoped removal ends every mark of the name.
                pending.retain(|mark| {
                    mark.name != line.name
                        || line
                            .store
                            .as_ref()
                            .is_some_and(|store| *store != mark.store)
                });
            } else if line.op.as_deref() == Some(DELETING)
                && let Some(store) = line.store
                && !pending
                    .iter()
                    .any(|p| p.name == line.name && p.store == store)
            {
                pending.push(Pending {
                    name: line.name,
                    store,
                    at_ms: line.at.unwrap_or(0),
                });
            }
        }
        Ok(pending)
    }

    /// Every readable line, in order. Unreadable lines, such as a torn last
    /// one, are skipped; a missing index has none.
    fn lines(&self) -> Result<Vec<Line>, StoreError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(failed("cannot read the secrets index", &e)),
        };
        Ok(text
            .lines()
            .filter_map(|l| serde_json::from_str::<Line>(l).ok())
            .collect())
    }
}

/// A name the index says was created and not removed: a candidate, since a
/// crash between a delete and its removal line leaves one whose entry is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Live {
    pub(super) name: String,
    pub(super) store: String,
    pub(super) created_at_ms: u64,
}

/// A delete's mark: its store call may still be running, so the entry is
/// neither surely there nor surely gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pending {
    pub(super) name: String,
    pub(super) store: String,
    pub(super) at_ms: u64,
}

/// Whether `file` is empty or ends in a newline.
fn ends_with_newline(file: &mut std::fs::File) -> std::io::Result<bool> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(true);
    }
    file.seek(std::io::SeekFrom::Start(len - 1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

#[cfg(not(test))]
fn sync_file(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()
}

#[cfg(not(test))]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    crate::events::sync_dir(dir)
}

#[cfg(test)]
use sync_seam::{sync_dir, sync_file};

/// Records every index sync on this thread, and can fail them, so a test can
/// show the line is durable before any create (ADR-028 rule 6).
#[cfg(test)]
pub(super) mod sync_seam {
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    thread_local! {
        pub(in crate::secret_store) static SYNCED: RefCell<Vec<&'static str>> =
            const { RefCell::new(Vec::new()) };
        pub(in crate::secret_store) static FAIL: Cell<bool> = const { Cell::new(false) };
    }

    fn record(what: &'static str) -> std::io::Result<()> {
        SYNCED.with(|synced| synced.borrow_mut().push(what));
        if FAIL.with(Cell::get) {
            return Err(std::io::Error::other("injected sync failure"));
        }
        Ok(())
    }

    pub(super) fn sync_file(file: &std::fs::File) -> std::io::Result<()> {
        record("index")?;
        file.sync_all()
    }

    pub(super) fn sync_dir(dir: &Path) -> std::io::Result<()> {
        record("index dir")?;
        crate::events::sync_dir(dir)
    }
}
