// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The candidates a migration offers: every eligible file under every root,
//! read once, with what an operator needs to judge it. Nothing is chosen for
//! them, and loading never writes a lock.

use std::path::Path;

use serde_json::{Value, json};

use super::loader::relative_of;
use super::reader::{self, Bounds};
use super::verify::parsed_name;

/// The most the snapshot holds, counted in the bytes its candidates take when
/// encoded for the operator (metadata and escaped content): the design's 64 MiB
/// of content, counted the strict way.
pub(crate) const SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// One eligible file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// The root as configured: the lock's first key.
    pub(crate) root: String,
    /// The path below the root: the lock's second key.
    pub(crate) path: String,
    /// SHA-256 of the file's bytes.
    pub(crate) digest: String,
    /// Whether the file carries an in-file pin (information only: a pin that
    /// verifies is not evidence).
    pub(crate) pinned: bool,
    /// The capability name its bytes parse to.
    pub(crate) name: Option<String>,
    /// Why the file cannot be chosen: it does not parse.
    pub(crate) unselectable: Option<String>,
    /// The file's content, as text.
    pub(crate) content: String,
}

impl Candidate {
    /// What the candidates route answers for this file. Never preselected.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "root": self.root,
            "path": self.path,
            "digest": self.digest,
            "pin": if self.pinned { "present" } else { "none" },
            "name": self.name,
            "selectable": self.unselectable.is_none(),
            "reason": self.unselectable,
            "selected": false,
            "content": self.content,
        })
    }
}

/// The candidates, in root then path order, and whether the bound or an
/// unreadable corner left some out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) files: Vec<Candidate>,
    pub(crate) partial: bool,
}

impl Snapshot {
    /// The candidate at (`root`, `path`), if the snapshot holds it.
    pub(crate) fn find(&self, root: &str, path: &str) -> Option<&Candidate> {
        self.files
            .iter()
            .find(|file| file.root == root && file.path == path)
    }
    /// The snapshot as the parts a keyed digest covers: the partial flag and
    /// one part per retained file. A file the bound left out is told by
    /// `partial`; an accept covers only the files shown, so a file left out
    /// can never be chosen.
    pub(crate) fn digest_parts(&self) -> Vec<String> {
        let mut parts = vec![format!("partial={}", self.partial)];
        parts.extend(
            self.files
                .iter()
                .map(|file| format!("{}\0{}\0{}", file.root, file.path, file.digest)),
        );
        parts
    }
}

/// Read every eligible file under `roots` within [`SNAPSHOT_BYTES`]. Blocking.
/// The walk is itself bounded by the reader's limits (10,000 files, 1 MiB each,
/// 64 MiB staged per root), so the cut below never follows an unbounded read;
/// roots are read one at a time, so one root's staging is held beside the
/// retained candidates, never several.
pub(crate) fn take(roots: &[String]) -> Snapshot {
    take_within(roots, SNAPSHOT_BYTES)
}

/// [`take`] with the bound given, so a row can reach it.
pub(crate) fn take_within(roots: &[String], bound: usize) -> Snapshot {
    let mut snapshot = Snapshot::default();
    let mut used = 0usize;
    for root in roots.iter().filter(|root| !root.is_empty()) {
        let Ok(walk) = reader::walk(Path::new(root), &Bounds::DEFAULT) else {
            snapshot.partial = true;
            continue;
        };
        if !walk.coverage.complete() || !walk.unread.is_empty() {
            snapshot.partial = true;
        }
        let mut found: Vec<Candidate> = walk
            .files
            .into_iter()
            .map(|file| candidate(root, &file))
            .collect();
        found.sort_by(|a, b| a.path.cmp(&b.path));
        for file in found {
            let size = file.to_json().to_string().len();
            if used + size > bound {
                snapshot.partial = true;
                return snapshot;
            }
            used += size;
            snapshot.files.push(file);
        }
    }
    snapshot
}

fn candidate(root: &str, file: &reader::ReadFile) -> Candidate {
    let path = relative_of(root, &file.path);
    let source = Path::new(root).join(&path);
    let text = String::from_utf8_lossy(&file.bytes).into_owned();
    let (name, unselectable) = match parsed_name(&file.bytes, &source.to_string_lossy()) {
        Ok(name) => (Some(name), None),
        Err(why) => (None, Some(why)),
    };
    Candidate {
        root: root.to_owned(),
        path,
        digest: crate::hashing::sha256_hex(&file.bytes),
        pinned: carries_pin(&text),
        name,
        unselectable,
        content: text,
    }
}

/// Whether the file's top level holds a `sha256` pin.
fn carries_pin(text: &str) -> bool {
    matches!(
        crate::yaml::from_str::<crate::yaml::Value>(text),
        Ok(crate::yaml::Value::Mapping(map)) if map.contains_key("sha256")
    )
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
