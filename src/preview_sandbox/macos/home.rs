// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's home and the one root every home lies under.
//!
//! The root is the canonical temporary directory joined with a fixed name:
//! a real directory, owned by the gateway's user, mode exactly 0700, made
//! that way on first use and checked again on every use. Only [`Root::open`]
//! makes a [`Root`], only a [`Root`] makes a [`PreviewDir`] (a fresh leaf at
//! exactly R/<gateway dir>/<preview dir>), and only a [`PreviewDir`] makes a
//! [`PreviewHome`]: the preview directory itself, or the image mounted in it.
//! A home is therefore canonical and strictly below the root, and every
//! cleanup is confined to a preview directory this gateway made. The Seatbelt
//! profile allows reading and writing the home, so this chain is what keeps
//! that allow from reaching anything else.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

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

/// A preview directory this gateway just made: a fresh leaf, mode 0700, at
/// exactly R/<gateway dir>/<name>. The only directory image work and its
/// cleanup ever touch.
#[derive(Debug)]
pub(crate) struct PreviewDir {
    root: Root,
    path: PathBuf,
}

impl PreviewDir {
    /// Make `name` in `gateway`, which must be a private directory directly
    /// in the root; the root is checked again first. The create fails on an
    /// existing path (never reused) and goes through the checked canonical
    /// parent; a result that is not mode 0700 is removed and refused.
    pub(crate) fn make(root: &Root, gateway: &Path, name: &str) -> Result<Self, Refusal> {
        root.check()?;
        let parent = under_root(root, gateway)?;
        if parent.parent() != Some(root.path()) {
            return Err(Refusal::Step(
                "a preview directory's parent is not a gateway directory in the root".to_owned(),
            ));
        }
        private_dir(&parent, "this gateway's preview directory")?;
        let path = parent.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| Refusal::Step(format!("making a preview directory ({e})")))?;
        if let Err(refusal) = private_dir(&path, "a new preview directory") {
            let _ = std::fs::remove_dir(&path);
            return Err(refusal);
        }
        Ok(Self {
            root: root.clone(),
            path,
        })
    }

    /// The directory's path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The root it was made under.
    pub(crate) fn root(&self) -> &Root {
        &self.root
    }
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
        Ok(Self {
            path: under_root(dir.root(), dir.path())?,
        })
    }

    /// The image's mount point `mount` inside `dir` as the home: it must be a
    /// directory that is a mount point (on another device than `dir`).
    pub(crate) fn mounted(dir: &PreviewDir, mount: &Path) -> Result<Self, Refusal> {
        let path = under_root(dir.root(), mount)?;
        let mounted = match (std::fs::metadata(dir.path()), std::fs::metadata(&path)) {
            (Ok(d), Ok(m)) => m.is_dir() && m.dev() != d.dev() && path.parent() == Some(dir.path()),
            _ => false,
        };
        if !mounted {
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
