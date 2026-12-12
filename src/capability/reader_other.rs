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

use super::{Bound, Bounds, ReadFile, Unread, Walk, Why, capability_name};

fn failed(error: &std::io::Error) -> Why {
    Why::Failed(error.kind())
}

pub(super) fn read_one(path: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    let file = crate::private_fs::open_file_read(path).map_err(|e| failed(&e))?;
    read_held(file, bounds)
}

/// Read an open handle whole: a regular file, not a reparse point, within the
/// size bound.
fn read_held(file: File, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    let meta = file.metadata().map_err(|e| failed(&e))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Why::OutsideRoot);
    }
    if !meta.is_file() {
        return Err(Why::NotRegular);
    }
    if meta.len() > bounds.file_bytes {
        return Err(Why::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(bounds.file_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(&e))?;
    if bytes.len() as u64 > bounds.file_bytes {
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
    // The root is the operator's own path: it alone is opened following.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    if !held.metadata()?.is_dir() {
        return Err(std::io::Error::other("not a directory"));
    }
    let mut ctx = Ctx {
        bounds,
        out: Walk::default(),
        files: 0,
        entries: 0,
        dirs: 0,
        staged: 0,
    };
    let _ = ctx.visit(&held, root, 0);
    Ok(ctx.out)
}

impl Ctx<'_> {
    fn skipped(&mut self, bound: Bound, count: usize) {
        self.out.coverage.hit(bound);
        self.out.coverage.not_examined_at_least += count;
    }

    fn unread(&mut self, path: PathBuf, why: Why) {
        self.out.unread.push(Unread { path, why });
    }

    fn visit(&mut self, dir: &File, lexical: &Path, depth: usize) -> Result<(), Stop> {
        let mut listed = match list_dir(dir) {
            Ok(listed) => listed,
            Err(e) => {
                self.unread(lexical.to_path_buf(), failed(&e));
                return Ok(());
            }
        };
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        let count = listed.len();
        for (at, entry) in listed.into_iter().enumerate() {
            self.entries += 1;
            if self.entries > self.bounds.entries {
                self.skipped(Bound::Entries, count - at);
                return Err(Stop);
            }
            if entry.name.starts_with('.') {
                continue;
            }
            let path = lexical.join(&entry.name);
            let wanted = capability_name(&entry.name);
            if entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                if wanted {
                    self.unread(path, Why::OutsideRoot);
                }
            } else if entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                self.enter(dir, &entry.name, path, depth)?;
            } else if wanted {
                self.read_file(dir, &entry.name, path)?;
            }
        }
        Ok(())
    }

    fn enter(&mut self, dir: &File, name: &str, path: PathBuf, depth: usize) -> Result<(), Stop> {
        if depth + 1 > self.bounds.depth {
            self.skipped(Bound::Depth, 1);
            return Ok(());
        }
        self.dirs += 1;
        if self.dirs > self.bounds.dirs {
            self.skipped(Bound::Dirs, 1);
            return Err(Stop);
        }
        let child = match open_in(dir, name, Relative::ListDir) {
            Ok(child) => child,
            Err(e) => {
                self.unread(path, failed(&e));
                return Ok(());
            }
        };
        // Judged again on the handle: a junction swapped in after the listing
        // is refused, never walked.
        match child.metadata() {
            Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {
                self.visit(&child, &path, depth + 1)
            }
            Ok(_) => Ok(()),
            Err(e) => {
                self.unread(path, failed(&e));
                Ok(())
            }
        }
    }

    fn read_file(&mut self, dir: &File, name: &str, path: PathBuf) -> Result<(), Stop> {
        if self.files >= self.bounds.files {
            self.skipped(Bound::Files, 1);
            return Err(Stop);
        }
        self.files += 1;
        let read = open_in(dir, name, Relative::ReadFile)
            .map_err(|e| failed(&e))
            .and_then(|file| read_held(file, self.bounds));
        match read {
            Ok(bytes) => {
                let size = bytes.len() as u64;
                if self.staged + size > self.bounds.staging_bytes {
                    self.skipped(Bound::Staging, 1);
                    return Err(Stop);
                }
                self.staged += size;
                self.out.files.push(ReadFile { path, bytes });
            }
            Err(why) => self.unread(path, why),
        }
        Ok(())
    }
}
