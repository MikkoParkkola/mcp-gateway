// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's home and the one root every home lies under.
//!
//! The invariant of this module and of everything that removes under the
//! root: remove nothing unless it is ours by identity and verified
//! unmounted. A [`PreviewDir`] holds its directory and that directory's
//! parent open from the moment it makes them, removes only through those
//! descriptors (never by a path name, so nothing swapped in at the path is
//! touched), never enters a directory on another device (a mount), and
//! unlinks the leaf itself only while the name still names the directory it
//! holds.
//!
//! The root is the canonical temporary directory joined with a fixed name:
//! a real directory, owned by the gateway's user, mode exactly 0700, made
//! that way on first use and checked again on every use. Only [`Root::open`]
//! makes a [`Root`], only a [`Root`] makes a [`PreviewDir`] (a fresh leaf at
//! exactly R/<gateway dir>/<preview dir>), and only a [`PreviewDir`] makes a
//! [`PreviewHome`]: the preview directory itself, or the image mounted in it.
//! A home is therefore canonical and strictly below the root. The Seatbelt
//! profile allows reading and writing the home, so this chain is what keeps
//! that allow from reaching anything else.

use std::ffi::CString;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::preview_sandbox::Refusal;

/// The root's name inside the canonical temporary directory.
const ROOT_NAME: &str = "mcp-gateway-previews";

/// The checked preview home root.
#[derive(Clone, Debug)]
pub(crate) struct Root {
    path: PathBuf,
}

impl Root {
    /// The root under `temp` (production passes the system's temporary
    /// directory): made owner-only when missing, then checked whether it was
    /// just made or found.
    pub(crate) fn open(temp: &Path) -> Result<Self, Refusal> {
        let base = std::fs::canonicalize(temp).map_err(|e| {
            Refusal::Step(format!(
                "finding the temporary directory for the preview home ({e})"
            ))
        })?;
        let path = base.join(ROOT_NAME);
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(Refusal::Step(format!("making the preview home root ({e})")));
            }
        }
        let root = Self { path };
        root.check()?;
        Ok(root)
    }

    /// Check the root again, as every use does.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        private_dir(&self.path, "the preview home root")
    }

    /// The root's canonical path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// `dir` is a real directory (never a link), owned by this process's user,
/// with mode exactly 0700 (no other permission or special bit); otherwise
/// the preview refuses, naming `role`.
pub(crate) fn private_dir(dir: &Path, role: &str) -> Result<(), Refusal> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| Refusal::Step(format!("reading {role} ({e})")))?;
    let mine = meta.uid() == rustix::process::geteuid().as_raw();
    if !meta.file_type().is_dir() || !mine || meta.mode() & 0o7777 != 0o700 {
        return Err(Refusal::Step(format!(
            "{role} is not a private directory of this user (a real directory, mode 0700)"
        )));
    }
    Ok(())
}

/// `candidate`, canonicalized, when it lies strictly below `root` by path
/// components; a refusal otherwise.
pub(crate) fn under_root(root: &Root, candidate: &Path) -> Result<PathBuf, Refusal> {
    let refused =
        || Refusal::Step("the preview home is not inside the preview home root".to_owned());
    let canonical = std::fs::canonicalize(candidate).map_err(|_| refused())?;
    if canonical == root.path || !canonical.starts_with(&root.path) {
        return Err(refused());
    }
    Ok(canonical)
}

/// A preview directory this gateway made: a fresh leaf, mode 0700, at
/// exactly R/<gateway dir>/<name>, held open with its parent from the moment
/// it was made. The only directory image work and its cleanup ever touch.
#[derive(Debug)]
pub(crate) struct PreviewDir {
    root: Root,
    path: PathBuf,
    name: CString,
    parent: OwnedFd,
    dir: OwnedFd,
    /// The held directory's device and inode, what the leaf's name must
    /// still resolve to before the leaf is unlinked.
    identity: (i128, u64),
}

/// Directory descriptor flags: never follows a link at the last component.
fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// A device and inode pair, comparable across systems whose `st_dev` types
/// differ.
fn identity_of(stat: &rustix::fs::Stat) -> (i128, u64) {
    (i128::from(stat.st_dev), stat.st_ino)
}

impl PreviewDir {
    /// Make `name` (one plain path component) in `gateway`, which must be a
    /// private directory directly in the root; the root is checked again
    /// first. The gateway directory is opened, the leaf is made in it
    /// relative to that descriptor (failing on an existing name, so never
    /// reused) and opened without following a link; a leaf that is not a
    /// private directory is removed again and refused.
    pub(crate) fn make(root: &Root, gateway: &Path, name: &str) -> Result<Self, Refusal> {
        root.check()?;
        let plain = matches!(
            Path::new(name).components().collect::<Vec<_>>()[..],
            [Component::Normal(_)]
        ) && !name.contains('/');
        if !plain {
            return Err(Refusal::Step(
                "a preview directory name must be one plain component".to_owned(),
            ));
        }
        let parent_path = under_root(root, gateway)?;
        if parent_path.parent() != Some(root.path()) {
            return Err(Refusal::Step(
                "a preview directory's parent is not a gateway directory in the root".to_owned(),
            ));
        }
        private_dir(&parent_path, "this gateway's preview directory")?;
        let failed = |e: rustix::io::Errno| {
            Refusal::Step(format!(
                "making a preview directory ({})",
                std::io::Error::from(e)
            ))
        };
        let parent = rustix::fs::openat(rustix::fs::CWD, &parent_path, dir_flags(), Mode::empty())
            .map_err(failed)?;
        let c_name = CString::new(name).map_err(|_| {
            Refusal::Step("a preview directory name must be one plain component".to_owned())
        })?;
        rustix::fs::mkdirat(&parent, c_name.as_c_str(), Mode::from_raw_mode(0o700))
            .map_err(failed)?;
        let opened = rustix::fs::openat(&parent, c_name.as_c_str(), dir_flags(), Mode::empty())
            .and_then(|dir| rustix::fs::fstat(&dir).map(|stat| (dir, stat)));
        // A directory that cannot be opened is left in place: without its
        // identity, nothing proves the name still names what was made.
        let (dir, stat) = opened.map_err(failed)?;
        // What was just made is ours, private and empty; anything else was
        // swapped in between the make and the open.
        let mine = stat.st_uid == rustix::process::geteuid().as_raw();
        let fresh = mine && u32::from(stat.st_mode) & 0o7777 == 0o700 && is_empty(&dir);
        if !fresh {
            let same = rustix::fs::statat(&parent, c_name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|now| identity_of(&now) == identity_of(&stat));
            if same && mine {
                let _ = rustix::fs::unlinkat(&parent, c_name.as_c_str(), AtFlags::REMOVEDIR);
            }
            return Err(Refusal::Step(
                "a new preview directory is not a fresh private directory of this user".to_owned(),
            ));
        }
        Ok(Self {
            root: root.clone(),
            path: parent_path.join(name),
            name: c_name,
            parent,
            identity: identity_of(&stat),
            dir,
        })
    }

    /// The directory's path, for reading and for the profile; removal never
    /// goes through it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The root it was made under.
    pub(crate) fn root(&self) -> &Root {
        &self.root
    }

    /// Remove everything in the held directory, then the directory itself,
    /// all through the held descriptors: a link inside is unlinked, never
    /// followed; a directory on another device (a mount still attached) stops
    /// the removal there, leaving the rest in place; the leaf is unlinked
    /// only if its name still resolves to the held directory. True when the
    /// directory is gone.
    pub(crate) fn remove(&self) -> bool {
        if clear(&self.dir).is_err() {
            return false;
        }
        self.still_ours()
            && rustix::fs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR).is_ok()
    }

    /// The leaf's name in the held parent, and the stored path as a whole,
    /// both still resolve to the held directory: nothing was swapped in at
    /// the leaf or above it. Every step that acts on the path (the image
    /// tool's create, attach and detach, and the profile's home) checks it
    /// first.
    pub(crate) fn still_ours(&self) -> bool {
        let at_parent = rustix::fs::statat(
            &self.parent,
            self.name.as_c_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        );
        let by_path = rustix::fs::lstat(&self.path);
        at_parent.is_ok_and(|stat| identity_of(&stat) == self.identity)
            && by_path.is_ok_and(|stat| identity_of(&stat) == self.identity)
    }
}

/// `dir` holds nothing but `.` and `..`; an unreadable listing is not empty.
fn is_empty(dir: &OwnedFd) -> bool {
    let Ok(mut listing) = rustix::fs::Dir::read_from(dir) else {
        return false;
    };
    while let Some(entry) = listing.read() {
        match entry {
            Ok(e) if matches!(e.file_name().to_bytes(), b"." | b"..") => {}
            _ => return false,
        }
    }
    true
}

/// Empty `dir` through its descriptor, depth first. Never follows a link;
/// when any directory in `dir` is on another device (a mount), refuses
/// (`EBUSY`) before removing anything at that level, and a child directory
/// is entered only when the opened directory is still the one scanned, on
/// `dir`'s device (a mount made between the scan and the open is refused).
fn clear(dir: &OwnedFd) -> rustix::io::Result<()> {
    let own = rustix::fs::fstat(dir)?;
    let mut listing = rustix::fs::Dir::read_from(dir)?;
    let mut entries = Vec::new();
    while let Some(entry) = listing.read() {
        let name = entry?.file_name().to_owned();
        if name.as_bytes() != b"." && name.as_bytes() != b".." {
            let stat = rustix::fs::statat(dir, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)?;
            let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
            if is_dir && stat.st_dev != own.st_dev {
                return Err(rustix::io::Errno::BUSY);
            }
            entries.push((name, is_dir.then(|| identity_of(&stat))));
        }
    }
    for (name, scanned) in entries {
        if let Some(scanned) = scanned {
            let child = rustix::fs::openat(dir, name.as_c_str(), dir_flags(), Mode::empty())?;
            let opened = rustix::fs::fstat(&child)?;
            if identity_of(&opened) != scanned || opened.st_dev != own.st_dev {
                return Err(rustix::io::Errno::BUSY);
            }
            clear(&child)?;
            rustix::fs::unlinkat(dir, name.as_c_str(), AtFlags::REMOVEDIR)?;
        } else {
            rustix::fs::unlinkat(dir, name.as_c_str(), AtFlags::empty())?;
        }
    }
    Ok(())
}

/// A checked preview home: canonical, strictly under the root, made only
/// from a [`PreviewDir`].
#[derive(Debug)]
pub(crate) struct PreviewHome {
    path: PathBuf,
}

impl PreviewHome {
    /// The preview directory itself as the home, for a preview that needs no
    /// image; at the same depth as the image route's directory, so the
    /// free-space listing and the sweep see one layout.
    pub(crate) fn fresh(dir: &PreviewDir) -> Result<Self, Refusal> {
        dir.root().check()?;
        let path = under_root(dir.root(), dir.path())?;
        // The leaf resolves to itself and is still the directory made:
        // nothing was swapped in at its name.
        if path != dir.path() || !dir.still_ours() {
            return Err(Refusal::Step(
                "the preview directory is no longer the one this gateway made".to_owned(),
            ));
        }
        Ok(Self { path })
    }

    /// The image's mount point `mount` inside `dir` as the home: `dir` must
    /// still be the directory made, and `mount` a directory that is a mount
    /// point (on another device than `dir`).
    pub(crate) fn mounted(dir: &PreviewDir, mount: &Path) -> Result<Self, Refusal> {
        dir.root().check()?;
        let path = under_root(dir.root(), mount)?;
        let mounted = match (std::fs::metadata(dir.path()), std::fs::metadata(&path)) {
            (Ok(d), Ok(m)) => m.is_dir() && m.dev() != d.dev() && path.parent() == Some(dir.path()),
            _ => false,
        };
        if !mounted || !dir.still_ours() {
            return Err(Refusal::Step(
                "the preview home image is not mounted where it was attached".to_owned(),
            ));
        }
        Ok(Self { path })
    }

    /// The home's canonical path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
