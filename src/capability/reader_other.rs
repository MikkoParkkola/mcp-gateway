// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Windows walk: each directory is held by handle and listed through it, and
//! each entry is opened relative to that handle (`NtCreateFile` with
//! `RootDirectory`, `FILE_OPEN_REPARSE_POINT`), so no path is resolved again.
//! No reparse point (a symlink or a junction) inside a root is followed:
//! one is refused by its attributes, at the listing and again on the open
//! handle. Unix follows links that stay inside the root; Windows follows none.

use std::fs::File;
use std::io::Read as _;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
};

use crate::win_acl::{Relative, list_dir, open_in};

use super::{Bound, Bounds, Located, ReadFile, Unread, Walk, Why, capability_name};

fn failed(error: &std::io::Error) -> Why {
    Why::Failed(error.kind())
}

pub(super) fn read_one(path: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    let file = crate::private_fs::open_file_read(path).map_err(|e| failed(&e))?;
    read_held(file, bounds.file_bytes)
}

#[cfg(any(feature = "webui", all(test, unix)))]
pub(super) fn read_in(root: &Path, relative: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    #[cfg(test)]
    return read_located(root, relative, bounds, None).map(|located| located.bytes);
    #[cfg(not(test))]
    read_located(root, relative, bounds).map(|located| located.bytes)
}

/// No link is followed here, so the trail is the path asked for; the step
/// hook is never called.
pub(super) fn read_located(
    root: &Path,
    relative: &Path,
    bounds: &Bounds,
    #[cfg(test)] _hook: Option<&dyn Fn(usize)>,
) -> Result<Located, Why> {
    let mut ctx = Ctx::new(bounds);
    let mut dir = open_root(root).map_err(|e| Why::Root(e.kind()))?;
    let parts: Vec<_> = relative.components().collect();
    let Some((last, dirs)) = parts.split_last() else {
        return Err(Why::NotRegular);
    };
    for part in dirs {
        let std::path::Component::Normal(name) = part else {
            return Err(Why::OutsideRoot);
        };
        let name = name
            .to_str()
            .ok_or(Why::Failed(std::io::ErrorKind::InvalidData))?;
        ctx.charge().map_err(Why::Bounded)?;
        dir = Ctx::open_dir(&dir, name).map_err(|(_, why)| why)?;
    }
    let std::path::Component::Normal(name) = last else {
        return Err(Why::OutsideRoot);
    };
    let name = name
        .to_str()
        .ok_or(Why::Failed(std::io::ErrorKind::InvalidData))?;
    let file = open_in(&dir, name, Relative::ReadFile).map_err(|e| failed(&e))?;
    // Read from the open handle, so it names the file just opened; `None`
    // where the volume reports no id.
    let id = crate::win_acl::file_identity(&file).ok();
    let bytes = read_held(file, bounds.file_bytes)?;
    Ok(Located {
        bytes,
        id,
        trail: vec![relative.to_path_buf()],
    })
}

/// Hold `root`. The root is the operator's own path: it alone is opened
/// following links.
fn open_root(root: &Path) -> std::io::Result<File> {
    let held = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    if !held.metadata()?.is_dir() {
        return Err(std::io::Error::other("not a directory"));
    }
    Ok(held)
}

/// The folder at `path`, links followed, named as a walk names the folder it
/// reads a file from.
#[cfg(feature = "webui")]
pub(super) fn folder_id(path: &Path) -> Option<(u64, u128)> {
    crate::win_acl::file_identity(&open_root(path).ok()?).ok()
}

/// The size of an open handle if it is a regular file, not a reparse point.
fn size_of(file: &File) -> Result<u64, Why> {
    let meta = file.metadata().map_err(|e| failed(&e))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Why::OutsideRoot);
    }
    if !meta.is_file() {
        return Err(Why::NotRegular);
    }
    Ok(meta.len())
}

/// Read an open handle whole: a regular file, not a reparse point, at most
/// `limit` bytes.
fn read_held(file: File, limit: u64) -> Result<Vec<u8>, Why> {
    if size_of(&file)? > limit {
        return Err(Why::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(&e))?;
    if bytes.len() as u64 > limit {
        return Err(Why::TooLarge);
    }
    Ok(bytes)
}

struct Stop;

struct Ctx<'a> {
    bounds: &'a Bounds,
    out: Walk,
    files: usize,
    entries: usize,
    dirs: usize,
    staged: u64,
}

pub(super) fn walk(root: &Path, bounds: &Bounds) -> std::io::Result<Walk> {
    let held = open_root(root)?;
    let mut ctx = Ctx::new(bounds);
    let _ = ctx.visit(&held, root, 0);
    Ok(ctx.out)
}

impl<'a> Ctx<'a> {
    fn new(bounds: &'a Bounds) -> Self {
        Self {
            bounds,
            out: Walk::default(),
            files: 0,
            entries: 0,
            dirs: 0,
            staged: 0,
        }
    }
}

impl Ctx<'_> {
    fn skipped(&mut self, bound: Bound, count: usize) {
        self.out.coverage.hit(bound);
        self.out.coverage.not_examined_at_least += count;
    }

    fn unread(&mut self, path: PathBuf, why: Why) {
        self.out.unread.push(Unread { path, why });
    }

    /// A directory that could not be opened or listed (an error, not a bound):
    /// what lies below it is unknown. Counted, with its path, the operation
    /// that failed and its reason, and reported unread.
    fn unlisted(&mut self, path: PathBuf, operation: &'static str, why: Why) {
        self.out.coverage.unlist(path.clone(), operation, why);
        self.unread(path, why);
    }

    /// An entry whose name is not valid UTF-16 (an unpaired surrogate) cannot
    /// name a capability file. A hidden one is never walked, whatever its name.
    /// One the walk would have traversed as a directory is never opened, so
    /// what is below it is unknown: unlisted, unless [`Self::admit`] refuses
    /// it (a depth or directory-budget bound hit). A reparse point is not
    /// traversed (as for a valid name), and any
    /// other entry is only reported unread.
    fn invalid_name(
        &mut self,
        path: PathBuf,
        name: &std::ffi::OsStr,
        attributes: u32,
        depth: usize,
    ) {
        use std::os::windows::ffi::OsStrExt as _;
        if name.encode_wide().next() == Some(u16::from(b'.')) {
            return;
        }
        let why = Why::Failed(std::io::ErrorKind::InvalidData);
        let traversed = attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0;
        if !traversed {
            self.unread(path, why);
        } else if self.enter_allowed(&path, depth) {
            self.unlisted(path, "name", why);
        }
    }

    /// Charge one directory-open slot. `Err(Bound::Dirs)` (recorded) when the
    /// budget is spent. The only place a slot is charged: `open_dir` opens a
    /// directory somebody already charged.
    fn charge(&mut self) -> Result<(), Bound> {
        self.dirs += 1;
        if self.dirs > self.bounds.dirs {
            self.skipped(Bound::Dirs, 1);
            return Err(Bound::Dirs);
        }
        Ok(())
    }

    /// The one decision of whether the walk enters a directory found in a
    /// directory at `depth`: the depth limit, then the directory budget, which
    /// it charges when it admits. The bound it hits is recorded and returned.
    fn admit(&mut self, depth: usize) -> Result<(), Bound> {
        if depth + 1 > self.bounds.depth {
            self.skipped(Bound::Depth, 1);
            return Err(Bound::Depth);
        }
        self.charge()
    }

    /// [`Self::admit`] for a listed directory at `path`: whether it is
    /// entered. A directory refused for want of a slot is reported unread, as
    /// it always was; one past the depth limit is only a bound hit. The normal
    /// traversal and every failure path decide through this one function, so
    /// a directory that fails is admitted, and refused, exactly like one that
    /// does not.
    fn enter_allowed(&mut self, path: &Path, depth: usize) -> bool {
        match self.admit(depth) {
            Ok(()) => true,
            Err(bound) => {
                if bound == Bound::Dirs {
                    self.unread(path.to_path_buf(), Why::Bounded(bound));
                }
                false
            }
        }
    }

    fn visit(&mut self, dir: &File, lexical: &Path, depth: usize) -> Result<(), Stop> {
        // Listed only up to what is left of the entry budget, so a wide
        // directory is never buffered past it.
        let left = self.bounds.entries.saturating_sub(self.entries);
        let (mut listed, over) = match list_dir(dir, left) {
            Ok(listed) => listed,
            Err(e) => {
                self.unlisted(lexical.to_path_buf(), "list", failed(&e));
                return Ok(());
            }
        };
        self.entries += listed.len();
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in listed {
            let path = lexical.join(&entry.name);
            let Some(name) = entry.name.to_str() else {
                self.invalid_name(path, &entry.name, entry.attributes, depth);
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let wanted = capability_name(name);
            if entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                if wanted {
                    self.unread(path, Why::OutsideRoot);
                }
            } else if entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                self.enter(dir, name, path, depth)?;
            } else if wanted {
                self.read_file(dir, name, path)?;
            }
        }
        if over {
            // At least the entry over the budget; the rest were never listed.
            self.skipped(Bound::Entries, 1);
            return Err(Stop);
        }
        Ok(())
    }

    fn enter(&mut self, dir: &File, name: &str, path: PathBuf, depth: usize) -> Result<(), Stop> {
        if !self.enter_allowed(&path, depth) {
            return Ok(());
        }
        let child = match Self::open_dir(dir, name) {
            Ok(child) => child,
            Err((operation, why)) => {
                // A directory that cannot be opened (not a bound): what lies
                // below it is unknown.
                if matches!(why, Why::Failed(_)) {
                    self.unlisted(path, operation, why);
                } else {
                    self.unread(path, why);
                }
                return Ok(());
            }
        };
        self.visit(&child, &path, depth + 1)
    }

    /// Open a subdirectory the caller has already been admitted for (this
    /// charges nothing), and judge it again on the handle: a junction swapped
    /// in after the listing is refused, never walked.
    fn open_dir(dir: &File, name: &str) -> Result<File, (&'static str, Why)> {
        let child = open_in(dir, name, Relative::ListDir).map_err(|e| ("open", failed(&e)))?;
        let meta = child
            .metadata()
            .map_err(|e| ("metadata lookup", failed(&e)))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(("open", Why::OutsideRoot));
        }
        Ok(child)
    }

    fn read_file(&mut self, dir: &File, name: &str, path: PathBuf) -> Result<(), Stop> {
        if self.files >= self.bounds.files {
            self.skipped(Bound::Files, 1);
            return Err(Stop);
        }
        self.files += 1;
        let file = match open_in(dir, name, Relative::ReadFile) {
            Ok(file) => file,
            Err(e) => {
                self.unread(path, failed(&e));
                return Ok(());
            }
        };
        let size = match size_of(&file) {
            Ok(size) if size > self.bounds.file_bytes => Err(Why::TooLarge),
            other => other,
        };
        let size = match size {
            Ok(size) => size,
            Err(why) => {
                self.unread(path, why);
                return Ok(());
            }
        };
        // Judged before the read: no read allocates past the staging cap.
        let left = self.bounds.staging_bytes.saturating_sub(self.staged);
        if size > left {
            self.skipped(Bound::Staging, 1);
            return Err(Stop);
        }
        // The folder handle this read went through, which names the place.
        let folder = crate::win_acl::file_identity(dir).ok();
        match read_held(file, self.bounds.file_bytes.min(left)) {
            Ok(bytes) => {
                self.staged += bytes.len() as u64;
                self.out.files.push(ReadFile {
                    path,
                    bytes,
                    folder,
                });
            }
            Err(why) => self.unread(path, why),
        }
        Ok(())
    }
}
