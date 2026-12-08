// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A private directory held by handle (unix): judged once through the handle,
//! then every entry operation goes through the same handle, so what was
//! judged is what is used.

use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

/// A directory opened once, judged and used through the same handle.
pub(crate) struct HeldDir {
    dir: File,
}

/// Why [`HeldDir::open_owned`] refused a directory.
#[derive(Debug)]
pub(crate) enum Refused {
    /// A link, or anything else that is not a directory.
    NotDir,
    /// A directory of another account.
    ForeignOwner,
    /// It could not be opened or inspected.
    Io(io::Error),
}

/// What one fstat of the held directory says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DirStat {
    pub(crate) uid: u32,
    pub(crate) mode: u32,
    /// (`st_dev`, `st_ino`): which directory this is.
    pub(crate) id: (u64, u64),
}

impl HeldDir {
    /// Opens `path` as a directory without following a link at its last
    /// component, then judges the handle: a directory owned by `owner`.
    /// `Ok(None)`: nothing is there.
    pub(crate) fn open_owned(path: &Path, owner: u32) -> Result<Option<Self>, Refused> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(rustix::fs::CWD, path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) if e == Errno::NOENT => return Ok(None),
            // A link at the last component (ELOOP) or not a directory.
            Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                return Err(Refused::NotDir);
            }
            Err(e) => return Err(Refused::Io(e.into())),
        };
        let held = Self {
            dir: File::from(fd),
        };
        if held.stat().map_err(Refused::Io)?.uid != owner {
            return Err(Refused::ForeignOwner);
        }
        after_dir_judged(path);
        Ok(Some(held))
    }

    /// A second handle to the same directory (dup): holding one keeps the
    /// directory's inode alive, so its (`st_dev`, `st_ino`) cannot be reused.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            dir: self.dir.try_clone()?,
        })
    }

    /// One fstat of the held directory.
    pub(crate) fn stat(&self) -> io::Result<DirStat> {
        let meta = self.dir.metadata()?;
        Ok(DirStat {
            uid: meta.uid(),
            mode: meta.mode(),
            id: (meta.dev(), meta.ino()),
        })
    }

    /// fchmod of the held directory.
    pub(crate) fn set_mode(&self, mode: u32) -> io::Result<()> {
        self.dir
            .set_permissions(std::fs::Permissions::from_mode(mode))
    }

    /// Whether `name` is in the held directory; a link is seen, not followed.
    pub(crate) fn exists(&self, name: &str) -> io::Result<bool> {
        match rustix::fs::statat(&self.dir, entry(name)?, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(e) if e == Errno::NOENT => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// A new owner-only (0600) file `name` in the held directory; a name that
    /// is there already, a link included, is `AlreadyExists`.
    pub(crate) fn create_private(&self, name: &str) -> io::Result<File> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(&self.dir, entry(name)?, flags, Mode::RUSR | Mode::WUSR)?;
        Ok(File::from(fd))
    }

    /// Removes `name` from the held directory.
    pub(crate) fn unlink(&self, name: &str) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(
            &self.dir,
            entry(name)?,
            AtFlags::empty(),
        )?)
    }

    /// fsync of the held directory.
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.dir.sync_all()
    }

    /// Tries to take back `name` while it is still `file`, in two steps:
    /// compare the entry's device and inode (seen without following a link)
    /// with `file`'s, then unlink it by name. `Ok(false)`: another entry was
    /// there and is left alone; a name already gone is `Ok(true)`; an error
    /// means the entry may remain.
    ///
    /// An entry swapped in between the two steps is a residual window: it
    /// needs permission to replace an entry in the held directory. The store
    /// assumes a private (owner-only) directory, which the owner check at
    /// open supports but does not prove. No portable call unlinks by inode.
    pub(crate) fn unlink_if_same(&self, name: &str, file: &File) -> io::Result<bool> {
        let ours = rustix::fs::fstat(file)?;
        match rustix::fs::statat(&self.dir, entry(name)?, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(now) if now.st_dev == ours.st_dev && now.st_ino == ours.st_ino => {}
            Ok(_) => return Ok(false),
            Err(e) if e == Errno::NOENT => return Ok(true),
            Err(e) => return Err(e.into()),
        }
        match self.unlink(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            done => done.map(|()| true),
        }
    }
}

/// `name` as one entry of the held directory: never a path, `.` or `..`.
fn entry(name: &str) -> io::Result<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not one directory entry name",
        ));
    }
    Ok(name)
}

/// Fired once a directory is judged and before any entry operation, while
/// only the handle pins it. A no-op outside tests.
pub(crate) fn after_dir_judged(path: &Path) {
    #[cfg(test)]
    seam::fire(path);
    #[cfg(not(test))]
    let _ = path;
}

/// Fired just before a missing directory is made, while nothing is held yet.
/// A no-op outside tests.
pub(crate) fn before_mkdir(path: &Path) {
    #[cfg(test)]
    seam::fire(path);
    #[cfg(not(test))]
    let _ = path;
}

/// Fired just before a store takes back an entry it made, once it found the
/// path no longer names the held directory. A no-op outside tests.
pub(crate) fn before_take_back(path: &Path) {
    #[cfg(test)]
    seam::fire(path);
    #[cfg(not(test))]
    let _ = path;
}

/// Test builds only: one armed hook per thread, fired once at the next seam
/// point reached on the calling thread, whichever it is: [`after_dir_judged`],
/// [`before_mkdir`] or [`before_take_back`]. A row can swap the directory
/// between a judge and a use, or arm the next point from inside a hook.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnOnce(&Path)>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Arm `hook` for the next seam point reached on the calling thread (any
    /// of the three).
    pub(crate) fn arm(hook: impl FnOnce(&Path) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn fire(path: &Path) {
        // Taken out first: the hook may itself touch the directory.
        if let Some(hook) = HOOK.with(|h| h.borrow_mut().take()) {
            hook(path);
        }
    }
}
