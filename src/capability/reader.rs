// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one reader for capability files: every byte the gateway judges as a
//! capability comes through here, at startup, on reload, in the rug-pull scan
//! and in a single-file parse.
//!
//! What it promises, on every platform it builds for:
//! - nothing outside the configured root is read: each step is opened relative
//!   to a directory already held inside the root, and a link is resolved to a
//!   root-relative path before it is followed;
//! - a special file (a FIFO, a device) is never read and never blocks: the
//!   open is non-blocking and the handle must be a regular file;
//! - the walk stops at fixed bounds, and a stop is reported as coverage, a
//!   lower bound on what was not examined, never as a failed root.
//!
//! Blocking: call it off the async workers.

use std::path::{Path, PathBuf};

#[cfg(unix)]
#[path = "reader_unix.rs"]
mod sys;
#[cfg(not(unix))]
#[path = "reader_other.rs"]
mod sys;

/// Fixed walk bounds. Constants, not settings: nobody tunes them, they keep a
/// hostile or broken root from stalling or exhausting the gateway.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// Directory levels below the root.
    pub(crate) depth: usize,
    /// Capability files read per root.
    pub(crate) files: usize,
    /// Bytes in one capability file.
    pub(crate) file_bytes: u64,
    /// Directory entries listed per root: files, directories and links alike.
    pub(crate) entries: usize,
    /// Directories opened per root.
    pub(crate) dirs: usize,
    /// Links followed per root. Unix only: Windows follows no link.
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "Windows follows no link inside a root")
    )]
    pub(crate) hops: usize,
    /// Links followed while resolving one path. Unix only.
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "Windows follows no link inside a root")
    )]
    pub(crate) hops_per_path: usize,
    /// Bytes of file content one walk keeps at once.
    pub(crate) staging_bytes: u64,
}

impl Bounds {
    pub(crate) const DEFAULT: Self = Self {
        depth: 16,
        files: 10_000,
        file_bytes: 1024 * 1024,
        entries: 50_000,
        dirs: 5_000,
        hops: 64,
        hops_per_path: 8,
        staging_bytes: 64 * 1024 * 1024,
    };
}

/// One capability file read whole.
#[derive(Debug)]
pub(crate) struct ReadFile {
    /// The lexical path under the root: the link's own path for a link, never
    /// its target, so keys stay what an operator wrote.
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    /// The folder that was held open when the file was read, as
    /// [`folder_id`] names one; `None` where the filesystem reports none.
    pub(crate) folder: Option<(u64, u128)>,
}

/// A capability-named path that was not read, and why.
#[derive(Debug)]
pub(crate) struct Unread {
    pub(crate) path: PathBuf,
    pub(crate) why: Why,
}

/// Why a path was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// A link that resolves outside the root.
    OutsideRoot,
    /// Not a regular file (a FIFO, a socket, a device, a directory).
    NotRegular,
    /// Over [`Bounds::file_bytes`].
    TooLarge,
    /// Not examined: resolving it would pass a bound (link hops, directories
    /// opened). Not a judgement on the file.
    Bounded(Bound),
    /// The open or the read failed, of this kind. Not a judgement on the
    /// file.
    Failed(std::io::ErrorKind),
    /// The root itself did not open, of this kind: nothing under it was
    /// looked at, so this says nothing about the entry asked for.
    Root(std::io::ErrorKind),
}

impl Why {
    /// Whether this says nothing about the file: a failed read, or a path
    /// left unexamined at a bound. Every other reason is a finding. The unix
    /// walker reports an unfollowed link by it; Windows follows no link.
    #[cfg(any(unix, test))]
    pub(crate) const fn unjudged(self) -> bool {
        matches!(self, Self::Failed(_) | Self::Root(_) | Self::Bounded(_))
    }
}

/// The bound a walk stopped at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bound {
    Depth,
    Files,
    Entries,
    Dirs,
    /// Unix only: Windows follows no link, so neither a hop nor a cycle.
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "Windows follows no link inside a root")
    )]
    Hops,
    Staging,
    /// A directory reached again below itself. Unix only.
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "Windows follows no link inside a root")
    )]
    Cycle,
}

/// What a walk covered.
#[derive(Debug, Default)]
pub(crate) struct Coverage {
    /// Each bound hit, in the order first hit.
    pub(crate) bounds: Vec<Bound>,
    /// At least this many listed entries were not examined: a lower bound,
    /// because what lies below an unopened directory was never counted.
    pub(crate) not_examined_at_least: usize,
    /// Directories under the root that could not be opened or listed (an I/O
    /// error, not a bound). The loader fails the root on any, as it did before
    /// the reader: what lies below them is unknown.
    pub(crate) unlisted: usize,
    /// The first of them in walk order (names are visited sorted), with the
    /// operation that failed and why: what the root error names, so an
    /// operator sees which path to look at and what failed on it.
    pub(crate) first_unlisted: Option<(Unread, &'static str)>,
}

impl Coverage {
    /// Whether every entry under the root was examined.
    pub(crate) fn complete(&self) -> bool {
        self.bounds.is_empty() && self.unlisted == 0
    }

    /// Count one directory that could not be opened or listed, keeping the
    /// first one's path, the operation that failed (`open`, `list`, `identity
    /// check`, `metadata lookup`) and the reason.
    pub(crate) fn unlist(&mut self, path: PathBuf, operation: &'static str, why: Why) {
        self.unlisted += 1;
        self.first_unlisted
            .get_or_insert((Unread { path, why }, operation));
    }

    /// The first unlisted directory as one phrase for an error line, in walk
    /// order. The path is written as escaped bytes between quotes, so a name
    /// that is not valid UTF-8 (unix) or UTF-16 (Windows) prints
    /// unambiguously, never lossily.
    pub(crate) fn first_unlisted_detail(&self) -> Option<String> {
        let (first, operation) = self.first_unlisted.as_ref()?;
        let escaped = first.path.as_os_str().as_encoded_bytes().escape_ascii();
        Some(format!(
            "first in walk order: \"{escaped}\": {operation}: {:?}",
            first.why
        ))
    }

    pub(crate) fn hit(&mut self, bound: Bound) {
        if !self.bounds.contains(&bound) {
            self.bounds.push(bound);
        }
    }
}

/// One root's walk.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    pub(crate) files: Vec<ReadFile>,
    pub(crate) unread: Vec<Unread>,
    pub(crate) coverage: Coverage,
}

/// Whether `name` is a capability file name: `*.yaml` or `*.yml`, not hidden.
pub(crate) fn capability_name(name: &str) -> bool {
    !name.starts_with('.')
        && Path::new(name)
            .extension()
            .is_some_and(|ext| ext == "yaml" || ext == "yml")
}

/// Walk `root`, reading every capability file under it within `bounds`.
///
/// # Errors
///
/// The root itself cannot be opened as a directory. The root may be a link:
/// it is the operator's own configured path.
pub(crate) fn walk(root: &Path, bounds: &Bounds) -> std::io::Result<Walk> {
    sys::walk(root, bounds)
}

/// [`walk`] with a failure injected at one named directory (unix rows).
#[cfg(all(test, unix))]
pub(crate) fn walk_with_fault(
    root: &Path,
    bounds: &Bounds,
    fault: sys::Fault,
) -> std::io::Result<Walk> {
    sys::walk_with_fault(root, bounds, fault)
}

/// Read one capability file at `path` given on its own, with no root to
/// confine it to (a single-file parse): the open never blocks, the handle must
/// be a regular file, and the size is bounded. Walks that know their root use
/// [`walk`] or [`read_in`], which also confine.
pub(crate) fn read_one(path: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    sys::read_one(path, bounds)
}

/// The identity of the folder at `path`, links followed: the one a walk
/// stores for each file it reads from that folder.
#[cfg(feature = "webui")]
pub(crate) fn folder_id(path: &Path) -> Option<(u64, u128)> {
    sys::folder_id(path)
}

/// One file read by [`read_located`]: its bytes, which file it was, and every
/// directory and link the resolution passed through.
#[derive(Debug)]
pub(crate) struct Located {
    pub(crate) bytes: Vec<u8>,
    /// (device, file id) of the file read: (`st_dev`, `st_ino`) on unix,
    /// (volume serial number, 128-bit file id) on Windows. `None` where the
    /// filesystem reports none.
    pub(crate) id: Option<(u64, u128)>,
    /// Root-relative paths, after links, of each directory entered, each link
    /// crossed and the file itself, in the order met.
    pub(crate) trail: Vec<PathBuf>,
}

/// Read `relative` under `root` as [`read_in`] does, reporting where the read
/// went. The lock's placement is judged from this, so the lock is read by the
/// same confined walk as every capability file.
#[cfg(not(test))]
pub(crate) fn read_located(root: &Path, relative: &Path, bounds: &Bounds) -> Result<Located, Why> {
    sys::read_located(root, relative, bounds)
}

/// [`read_located`] calling `hook` with the number of components resolved so
/// far, before each next one: a row moves the files under a walk with it.
#[cfg(test)]
pub(crate) fn read_located_hooked(
    root: &Path,
    relative: &Path,
    bounds: &Bounds,
    hook: &dyn Fn(usize),
) -> Result<Located, Why> {
    sys::read_located(root, relative, bounds, Some(hook))
}

/// Read `relative` under `root` with the walk's confinement: each step is
/// resolved from the root, and a link out of it is not followed. For a file
/// re-read after a walk found it (a recorded pin mismatch).
#[cfg(any(feature = "webui", all(test, unix)))]
pub(crate) fn read_in(root: &Path, relative: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    sys::read_in(root, relative, bounds)
}

/// `file`, a path the walk produced under one of `roots` (each as configured),
/// as the MOST SPECIFIC root that contains it and the path below that root.
/// With nested roots the innermost one wins, so a re-read is never confined
/// more loosely than the walk that produced the record (it can only be
/// stricter, which fails closed). `None` when no root contains it.
#[cfg(any(feature = "webui", test))]
pub(crate) fn split_root<'a>(roots: &'a [String], file: &'a str) -> Option<(&'a str, &'a str)> {
    roots
        .iter()
        .filter_map(|root| {
            let trimmed = root.trim_end_matches(std::path::is_separator);
            let rest = file.strip_prefix(trimmed)?;
            let rest = rest.strip_prefix(std::path::is_separator)?;
            Some((trimmed.len(), root.as_str(), rest))
        })
        .max_by_key(|(len, _, _)| *len)
        .map(|(_, root, rest)| (root, rest))
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "reader_tests.rs"]
mod tests;
