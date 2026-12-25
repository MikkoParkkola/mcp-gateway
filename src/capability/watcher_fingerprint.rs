// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Fingerprint of the watched capability trees for the stale check.
//!
//! The loop in [`super`](super) compares this against the fingerprint taken
//! before the last complete reload; on drift it reloads through the normal
//! debounced path. See the parent module's docs for the check and its limits.

use std::path::{Path, PathBuf};

use super::super::lock_place::Observed;

/// A snapshot of the watched capability files: the sorted `(directory index,
/// relative path, length, mtime)` tuples for every `*.yaml`/`*.yml` under the
/// watched roots. A `Vec`, not a hash: exact, and the trees are small.
pub(super) type Fingerprint = Vec<(usize, String, u64, u128)>;

/// One stale-check observation: the watched trees and the lock's state beside
/// them. `tree` is `None` when the tree walk gave up at its bounds. `lock` is
/// `None` when the backend has no config path, so there is no lock to watch.
/// Two snapshots are equal only when both parts are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) tree: Option<Fingerprint>,
    pub(super) lock: Option<Observed>,
}

impl Snapshot {
    /// Whether this snapshot shows a change from `base`: the lock differs, or
    /// both trees are known and differ. A tree that is unknown on either side
    /// is not a difference by itself.
    pub(super) fn drifted_from(&self, base: &Self) -> bool {
        self.lock != base.lock
            || matches!((&self.tree, &base.tree), (Some(now), Some(then)) if now != then)
    }

    /// The baseline once a complete reload that started from `self` is in:
    /// its lock always, its tree only when it has one, so a known tree is
    /// never replaced by an unknown one.
    pub(super) fn advance(self, base: Option<Self>) -> Self {
        Self {
            tree: self.tree.or_else(|| base.and_then(|base| base.tree)),
            lock: self.lock,
        }
    }

    /// Neither a tree nor a lock: nothing was seen.
    pub(super) fn is_empty(&self) -> bool {
        self.tree.is_none() && self.lock.is_none()
    }
}

/// Deepest level below a watched root the fingerprint descends to. This is
/// a backstop for deep real trees.
const FINGERPRINT_MAX_DEPTH: u32 = 16;
/// Most directory entries the fingerprint visits across all watched roots.
const FINGERPRINT_MAX_ENTRIES: usize = 10_000;

/// Fingerprint the watched directories: the sorted `(directory index,
/// relative path, length, mtime in nanoseconds since the Unix epoch)` of
/// every `*.yaml`/`*.yml`, recursive.
///
/// Mirrors the loader: hidden names are skipped, and file or directory is
/// decided with [`std::fs::metadata`], which follows symlinks. A missing
/// directory contributes nothing and an unreadable entry is skipped. Past
/// [`FINGERPRINT_MAX_DEPTH`] levels or [`FINGERPRINT_MAX_ENTRIES`] visited
/// entries the walk gives up and returns `None`. A symlink cycle (a
/// directory whose canonical path equals one of its ancestors') ends the
/// walk at its first repeat on every platform, and returns `None` like the
/// bounds; the depth bound is a backstop for deep real trees. Each
/// directory is read through its canonical path, so only one entry's own
/// link chain counts against the OS link limit; a single chain longer than
/// that limit cannot resolve and is skipped like any unreadable entry; that
/// is a named limit. Two links to the same directory that is not an
/// ancestor are both walked. A bind mount of an ancestor onto its own child
/// is untested (a test needs root).
pub(super) fn fingerprint(dirs: &[String]) -> Option<Fingerprint> {
    let mut found: Fingerprint = Vec::new();
    let mut visited: usize = 0;
    for (index, dir) in dirs.iter().enumerate() {
        // The root is depth 0; each subdirectory descends one level.
        let Ok(root_canon) = std::fs::canonicalize(dir) else {
            continue;
        };
        let mut stack: Vec<(PathBuf, PathBuf, u32, Vec<PathBuf>)> =
            vec![(PathBuf::from(dir), root_canon.clone(), 0, vec![root_canon])];
        while let Some((logical, canonical, depth, ancestors)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&canonical) else {
                continue;
            };
            for entry in entries {
                let Ok(entry) = entry else { continue };
                visited += 1;
                if visited > FINGERPRINT_MAX_ENTRIES {
                    return None;
                }
                let name = entry.file_name();
                if name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let logical_path = logical.join(&name);
                let real_path = canonical.join(&name);
                // Follows symlinks, like the loader's `path.is_dir()`.
                let Ok(metadata) = std::fs::metadata(&real_path) else {
                    continue;
                };
                if metadata.is_dir() {
                    if depth + 1 > FINGERPRINT_MAX_DEPTH {
                        return None;
                    }
                    let Ok(child_canon) = std::fs::canonicalize(&real_path) else {
                        continue;
                    };
                    if ancestors.contains(&child_canon) {
                        return None;
                    }
                    let mut ancestors_plus = ancestors.clone();
                    ancestors_plus.push(child_canon.clone());
                    stack.push((logical_path, child_canon, depth + 1, ancestors_plus));
                    continue;
                }
                let is_yaml = logical_path
                    .extension()
                    .is_some_and(|ext| ext == "yaml" || ext == "yml");
                if !is_yaml {
                    continue;
                }
                let Ok(modified) = metadata.modified() else {
                    continue;
                };
                let nanos = match modified.duration_since(std::time::UNIX_EPOCH) {
                    Ok(elapsed) => elapsed.as_nanos(),
                    Err(_) => 0,
                };
                let relative = match logical_path.strip_prefix(Path::new(dir)) {
                    Ok(relative) => relative.to_string_lossy().into_owned(),
                    Err(_) => continue,
                };
                found.push((index, relative, metadata.len(), nanos));
            }
        }
    }
    // `read_dir` order is unspecified; the comparison needs a canonical one.
    found.sort();
    Some(found)
}

/// The stale-check snapshot: the watched capability trees, with the lock's
/// observed state beside them, whether or not the tree walk gave up. `None`
/// only when there is nothing to compare: no tree and no lock to watch.
pub(super) fn with_lock(
    dirs: &[String],
    lock: Option<(PathBuf, Vec<String>)>,
    walk: fn(&[String]) -> Option<Fingerprint>,
) -> Option<Snapshot> {
    let tree = walk(dirs);
    let lock = lock.map(|(config, roots)| super::super::lock_place::observe(&config, &roots));
    Some(Snapshot { tree, lock }).filter(|seen| !seen.is_empty())
}

/// Whether a file event at `path` is worth a reload: the lock or a
/// projection's generation link in the lock's directory, or a YAML file. A
/// YAML file beside the lock is the config's neighbour, not a capability,
/// unless that directory is itself a root.
pub(super) fn relevant(lock_dir: Option<&Path>, roots: &[String], path: &Path) -> bool {
    if lock_dir.is_some_and(|dir| is_lock_path(dir, path)) {
        return true;
    }
    let yaml = path
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml");
    let neighbour = lock_dir.is_some_and(|dir| {
        path.parent().is_some_and(|parent| same_dir(parent, dir))
            && !roots.iter().any(|root| same_dir(Path::new(root), dir))
    });
    yaml && !neighbour
}

/// Whether two paths name one directory. A file event arrives under the
/// directory's real path (macOS reports `/private/var` for `/var`), while the
/// watch was registered under the configured spelling, so the two are compared
/// by what they resolve to when they differ.
fn same_dir(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(real_a), Ok(real_b)) if real_a == real_b
        )
}

/// Whether `path` is the lock, or a projection's generation link (`..data`,
/// its temporary, a `..2026_x` directory), directly in `dir`.
pub(super) fn is_lock_path(dir: &Path, path: &Path) -> bool {
    path.parent().is_some_and(|parent| same_dir(parent, dir))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            // Knock-out: no event of the lock or its projection counts.
            .is_some_and(str::is_empty)
}
