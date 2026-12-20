// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's home and the one root every home lies under.
//!
//! The invariant: teardown removes one regular file and two empty
//! directories, never a tree. Everything a preview writes lives inside its
//! own disk image; the preview directory holds only the image file and the
//! empty mount point (mode 0000, so nothing lands in it if the volume goes
//! away). Teardown, after the volume is verified gone, removes the mount
//! point with rmdir, then unlinks the image (only a regular file), then
//! removes the preview directory with rmdir, all through the descriptors a
//! [`PreviewDir`] holds from the moment it makes the directory. rmdir
//! refuses a non-empty or mounted directory, so a leftover or a live mount
//! stops teardown instead of being entered. Each step counts an entry that
//! is already gone as done, so a teardown cut short can run again.
//!
//! The root is the canonical temporary directory joined with a fixed name:
//! a real directory, owned by the gateway's user, mode exactly 0700, made
//! that way on first use and checked again on every use. Only [`Root::open`]
//! makes a [`Root`], only a [`Root`] makes a [`PreviewDir`] (a fresh leaf at
//! exactly R/<gateway dir>/<preview dir>), and only a [`PreviewDir`] makes a
//! [`PreviewHome`]: the image mounted in it.
//! A home is therefore canonical and strictly below the root. The Seatbelt
//! profile allows reading and writing the home, so this chain is what keeps
//! that allow from reaching anything else.

use std::ffi::{CStr, CString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::preview_sandbox::Refusal;

/// The root's name inside the canonical temporary directory.
const ROOT_NAME: &str = "mcp-gateway-previews";

/// The disk image's file name in a preview directory.
const IMAGE_NAME: &CStr = c"home.sparseimage";

/// The mount point's name in a preview directory; mounted, it is the home.
const MOUNT_NAME: &CStr = c"home";

/// `name` as a path component (both names are plain ASCII).
fn component(name: &CStr) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(name.to_bytes()))
}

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
        // A directory that cannot be opened, or that is not what a fresh
        // make leaves (ours, mode 0700), is left in place: without proof the
        // name still names what was made, nothing is removed.
        let (dir, stat) = opened.map_err(failed)?;
        let mine = stat.st_uid == rustix::process::geteuid().as_raw();
        if !mine || u32::from(stat.st_mode) & 0o7777 != 0o700 {
            return Err(Refusal::Step(
                "a new preview directory is not a private directory of this user".to_owned(),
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

    /// The image file's path, for the tool.
    pub(crate) fn image_path(&self) -> PathBuf {
        self.path.join(component(IMAGE_NAME))
    }

    /// The mount point's path: the home once the image is mounted there.
    pub(crate) fn mount_path(&self) -> PathBuf {
        self.path.join(component(MOUNT_NAME))
    }

    /// Make the empty mount point in the held directory with mode 0000: a
    /// mounted volume's own root covers it, and if the volume goes away
    /// while the preview runs, nothing can be written into the bare folder.
    pub(crate) fn make_mount_point(&self) -> Result<PathBuf, Refusal> {
        rustix::fs::mkdirat(&self.dir, MOUNT_NAME, Mode::empty())
            .and_then(|()| {
                rustix::fs::chmodat(
                    &self.dir,
                    MOUNT_NAME,
                    Mode::empty(),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
            })
            .map_err(|e| {
                Refusal::Step(format!(
                    "making the preview home's mount point ({})",
                    std::io::Error::from(e)
                ))
            })?;
        Ok(self.mount_path())
    }

    /// Make the image file owner-only (mode 0600): opened through the held
    /// directory without following a link, and refused unless it is a
    /// regular file.
    pub(crate) fn restrict_image(&self) -> Result<(), Refusal> {
        let failed = |e: rustix::io::Errno| {
            Refusal::Step(format!(
                "making the preview home image owner-only ({})",
                std::io::Error::from(e)
            ))
        };
        let file = rustix::fs::openat(
            &self.dir,
            IMAGE_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(failed)?;
        let stat = rustix::fs::fstat(&file).map_err(failed)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(failed(rustix::io::Errno::INVAL));
        }
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).map_err(failed)
    }

    /// Tear the directory down once its volume is verified gone: rmdir the
    /// mount point, unlink the image (only if it is a regular file), rmdir
    /// the directory (only while its name still resolves to the held one),
    /// all through the held descriptors. An entry already gone counts as
    /// done; the first step that cannot complete stops the rest and is named.
    pub(crate) fn teardown(&self) -> Result<(), Left> {
        gone_or(
            rustix::fs::unlinkat(&self.dir, MOUNT_NAME, AtFlags::REMOVEDIR),
            Left::MountPoint,
        )?;
        match rustix::fs::statat(&self.dir, IMAGE_NAME, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                gone_or(
                    rustix::fs::unlinkat(&self.dir, IMAGE_NAME, AtFlags::empty()),
                    Left::Image,
                )?;
            }
            _ => return Err(Left::Image),
        }
        if !self.still_ours() {
            // Already removed, or replaced: either way not ours to remove.
            let gone = matches!(
                rustix::fs::statat(
                    &self.parent,
                    self.name.as_c_str(),
                    AtFlags::SYMLINK_NOFOLLOW
                ),
                Err(rustix::io::Errno::NOENT)
            );
            return if gone { Ok(()) } else { Err(Left::Directory) };
        }
        gone_or(
            rustix::fs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR),
            Left::Directory,
        )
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

/// The teardown step that could not complete: what stays, for the sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Left {
    /// The mount point is not empty (something was written into it) or is
    /// still mounted; the image stays too, so the volume can be found.
    MountPoint,
    /// The image name is not a regular file, or could not be unlinked.
    Image,
    /// The preview directory is not empty, or its name no longer resolves
    /// to the directory made.
    Directory,
}

/// A removal that succeeded, or found the entry already gone, is done.
fn gone_or(removed: rustix::io::Result<()>, left: Left) -> Result<(), Left> {
    match removed {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(_) => Err(left),
    }
}

/// A checked preview home: canonical, strictly under the root, made only
/// from a [`PreviewDir`].
#[derive(Debug)]
pub(crate) struct PreviewHome {
    path: PathBuf,
}

impl PreviewHome {
    /// The image's mount point inside `dir` as the home: `dir` must still be
    /// the directory made, and its mount point a directory with a volume
    /// mounted on it (on another device than `dir`).
    pub(crate) fn mounted(dir: &PreviewDir) -> Result<Self, Refusal> {
        dir.root().check()?;
        let path = under_root(dir.root(), &dir.mount_path())?;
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
