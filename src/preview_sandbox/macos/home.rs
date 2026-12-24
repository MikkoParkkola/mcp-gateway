// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's home and the one root every home lies under.
//!
//! The invariant: teardown removes one regular file and two empty
//! directories, never a tree, and the image is unlinked only with evidence
//! that no device holds it. Everything a preview writes lives inside its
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

use super::home_info::{Attached, Binding};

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

    /// One WARN for the whole root when it holds preview folders: how many,
    /// that some may belong to a gateway that is still running, and when
    /// they can be deleted. It names no folder and no device: a ready-made
    /// command could be stale, or reach another gateway's live preview.
    /// Nothing is deleted.
    pub(crate) fn report_leftovers(&self) {
        let folders = |dir: &Path| {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| {
                    entry
                        .file_type()
                        .is_ok_and(|kind| kind.is_dir())
                        .then(|| entry.path())
                })
        };
        let found: usize = folders(&self.path)
            .map(|gateway| folders(&gateway).count())
            .sum();
        if found > 0 {
            tracing::warn!(
                root = %self.path.display(),
                folders = found,
                "preview folders are left under the preview root; some may belong to a gateway that is still running. They can be deleted once every gateway is stopped and the Mac has restarted"
            );
        }
    }
}

/// `dir` is a real directory (never a link), owned by this process's user,
/// with mode exactly 0700 (no other permission or special bit); otherwise
/// the preview refuses, naming `role`.
pub(crate) fn private_dir(dir: &Path, role: &str) -> Result<(), Refusal> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| Refusal::Step(format!("reading {role} ({e})")))?;
    let me = rustix::process::geteuid().as_raw();
    if !is_private(meta.file_type().is_dir(), meta.uid(), meta.mode(), me) {
        return Err(Refusal::Step(format!(
            "{role} is not a private directory of this user (a real directory, mode 0700)"
        )));
    }
    Ok(())
}

/// The private-folder rule alone: a real directory (a link is not one, as
/// the metadata is read without following it), owned by `me`, with mode
/// exactly 0700. A folder another user made first at the same path, as in a
/// shared temporary folder, fails it.
fn is_private(is_dir: bool, owner: u32, mode: u32, me: u32) -> bool {
    is_dir && owner == me && mode & 0o7777 == 0o700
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
    /// This handle's own teardown removed the leaf: a later teardown is done.
    removed: std::sync::atomic::AtomicBool,
    /// An attach has been tried in this directory: from then on only an
    /// observed-gone device is evidence that the image is free to unlink.
    attach_tried: std::sync::atomic::AtomicBool,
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

/// Whether a preview folder is made now or was left by an earlier run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf {
    Fresh,
    Left,
}

impl PreviewDir {
    /// Make `name` (one plain path component) in `gateway`, which must be a
    /// private directory directly in the root; the root is checked again
    /// first. The gateway directory is opened, the leaf is made in it
    /// relative to that descriptor (failing on an existing name, so never
    /// reused) and opened without following a link; a leaf that cannot be
    /// opened, or is not a private directory of this user, is refused and
    /// left in place (nothing proves the name still names what was made).
    pub(crate) fn make(root: &Root, gateway: &Path, name: &str) -> Result<Self, Refusal> {
        Self::hold(root, gateway, name, Leaf::Fresh)
    }

    /// Hold `name`, a preview folder an earlier gateway run left in
    /// `gateway`, with the same checks as [`PreviewDir::make`] but nothing
    /// made. An attach may have been tried in it, so the never-attached
    /// evidence never applies.
    pub(crate) fn reopen(root: &Root, gateway: &Path, name: &str) -> Result<Self, Refusal> {
        Self::hold(root, gateway, name, Leaf::Left)
    }

    fn hold(root: &Root, gateway: &Path, name: &str, leaf: Leaf) -> Result<Self, Refusal> {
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
        if leaf == Leaf::Fresh {
            rustix::fs::mkdirat(&parent, c_name.as_c_str(), Mode::from_raw_mode(0o700))
                .map_err(failed)?;
        }
        let opened = rustix::fs::openat(&parent, c_name.as_c_str(), dir_flags(), Mode::empty())
            .and_then(|dir| rustix::fs::fstat(&dir).map(|stat| (dir, stat)));
        // A directory that cannot be opened, or that is not what a fresh
        // make leaves (ours, mode 0700), is left in place: without proof the
        // name still names what was made, nothing is removed.
        let (dir, stat) = opened.map_err(failed)?;
        let mine = stat.st_uid == rustix::process::geteuid().as_raw();
        if !mine || stat.st_mode & 0o7777 != 0o700 {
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
            removed: std::sync::atomic::AtomicBool::new(false),
            attach_tried: std::sync::atomic::AtomicBool::new(leaf == Leaf::Left),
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
    /// The make alone gives mode 0000: the umask can only take permission
    /// bits away, and a mode of none has nothing left to take (no follow-up
    /// chmod, which Linux refuses without following a link). What mode 0000
    /// gives: no permission bit for anyone, so without an ACL entry nothing
    /// can be created in it. Its owner can still change the mode (the run
    /// profile's deny closes that), and an inherited ACL entry could grant
    /// writes whatever the mode (the root's ACL step closes that). The new
    /// entry is then read through the held directory and refused unless
    /// [`bare_mount_point`] accepts it.
    pub(crate) fn make_mount_point(&self) -> Result<PathBuf, Refusal> {
        let failed = |e: rustix::io::Errno| {
            Refusal::Step(format!(
                "making the preview home's mount point ({})",
                std::io::Error::from(e)
            ))
        };
        rustix::fs::mkdirat(&self.dir, MOUNT_NAME, Mode::empty()).map_err(failed)?;
        let made =
            rustix::fs::statat(&self.dir, MOUNT_NAME, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
        let uid = rustix::process::geteuid().as_raw();
        let kind = FileType::from_raw_mode(made.st_mode);
        if !bare_mount_point(kind, Mode::from_raw_mode(made.st_mode), made.st_uid, uid) {
            return Err(Refusal::Step(
                "the new mount point is not an empty folder of this user with mode 0000".to_owned(),
            ));
        }
        Ok(self.mount_path())
    }

    /// Make the image file owner-only (mode 0600): opened through the held
    /// directory without following a link and without blocking (a fifo at
    /// the name cannot hold the open), and refused unless it is a regular
    /// file.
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
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(failed)?;
        let stat = rustix::fs::fstat(&file).map_err(failed)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(failed(rustix::io::Errno::INVAL));
        }
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).map_err(failed)
    }

    /// Record that an attach is about to be tried: from now on
    /// [`Unheld::never_attached`] gives no evidence for this directory.
    pub(crate) fn attaching(&self) {
        self.attach_tried
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Tear the directory down, given evidence that no device holds the
    /// image: rmdir the mount point, unlink the image (only if it is a
    /// regular file), rmdir the directory (only while its name still
    /// resolves to the held one), all through the held descriptors. This is
    /// the only place anything is unlinked or removed. An entry already gone
    /// counts as done; the first step that cannot complete stops the rest
    /// and is named.
    pub(crate) fn teardown(&self, evidence: &Unheld) -> Result<(), Left> {
        // Evidence serves only the directory it was gathered for.
        if evidence.for_dir != self.identity {
            return Err(Left::Image);
        }
        if self.removed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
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
            // A held directory with no link left was removed (it had to be
            // empty for that): already gone, so done. Renamed or replaced,
            // it still has its link and is not known to be gone.
            if rustix::fs::fstat(&self.dir).is_ok_and(|held| held.st_nlink == 0) {
                self.removed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            return Err(Left::Directory);
        }
        // Only this unlink succeeding proves the leaf gone: a name missing
        // here was moved after the check, so it is not done.
        rustix::fs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR)
            .map_err(|_| Left::Directory)?;
        self.removed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// What is mounted at the mount point, read through the held directory
    /// (never through the stored path). The bare mount point is mode 0000
    /// and cannot be opened, so its device is read with a stat of the name;
    /// only a mounted volume's root (readable) is opened, for its source.
    pub(crate) fn mount(&self) -> Mount {
        let at = rustix::fs::statat(&self.dir, MOUNT_NAME, AtFlags::SYMLINK_NOFOLLOW);
        let at = match at {
            Err(rustix::io::Errno::NOENT) => return Mount::None,
            Err(_) => return Mount::Unreadable,
            Ok(at) => at,
        };
        match rustix::fs::fstat(&self.dir) {
            Ok(own) if own.st_dev == at.st_dev => return Mount::None,
            Ok(_) => {}
            Err(_) => return Mount::Unreadable,
        }
        // The opened root must be the entry just stat'ed: an unmount in
        // between would otherwise hand over the bare folder's file system.
        rustix::fs::openat(&self.dir, MOUNT_NAME, dir_flags(), Mode::empty())
            .ok()
            .filter(|point| {
                rustix::fs::fstat(point).is_ok_and(|now| identity_of(&now) == identity_of(&at))
            })
            .and_then(|point| volume(&point))
            .unwrap_or(Mount::Unreadable)
    }

    /// `disk` is the disk mounted at this preview's own mount point when
    /// read (through the held directory): the one case where a forced detach
    /// is allowed. This checks the disk and the mount path at that moment,
    /// not that the volume is backed by this preview's image file; that
    /// binding is a separate prerequisite (ADR-027).
    pub(crate) fn mounted_here(&self, disk: &Path) -> bool {
        match self.mount() {
            Mount::Volume { disk: d, on, .. } => d == disk && on == self.mount_path(),
            Mount::None | Mount::Unreadable => false,
        }
    }

    /// The leaf's name in the held parent, and the stored path as a whole,
    /// both resolve to the held directory: nothing was swapped in at the
    /// leaf or above it. Checked immediately before every step that acts on
    /// the path (the image tool's create, attach and detach, and the final
    /// rmdir); a check, not a lock: a swap racing it needs a process of this
    /// user outside the sandbox, since a preview cannot write above its home.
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

/// A new mount point is bare: a directory owned by `uid` with no permission
/// or special bit at all.
fn bare_mount_point(kind: FileType, mode: Mode, owner: u32, uid: u32) -> bool {
    kind == FileType::Directory && mode.is_empty() && owner == uid
}

/// What the mount point holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mount {
    /// Nothing: the mount point is missing or on its parent's device.
    None,
    /// A volume, by the device it is mounted from.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "only macOS mounts a volume")
    )]
    Volume {
        /// The whole disk the volume belongs to (`/dev/diskN`), what a
        /// detach names.
        disk: PathBuf,
        /// Where the system says the volume is mounted.
        on: PathBuf,
        /// The volume's capacity in bytes.
        bytes: u64,
        /// The volume is APFS, the image's file system.
        apfs: bool,
    },
    /// Something is there that could not be read; counted as mounted.
    Unreadable,
}

/// The volume mounted at `point`, from its file-system statistics.
#[cfg(target_os = "macos")]
fn volume(point: &OwnedFd) -> Option<Mount> {
    let stat = rustix::fs::fstatfs(point).ok()?;
    let text = |raw: &[std::ffi::c_char]| -> Option<String> {
        let bytes: Vec<u8> = raw
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c.cast_unsigned())
            .collect();
        String::from_utf8(bytes).ok()
    };
    let from = text(&stat.f_mntfromname)?;
    Some(Mount::Volume {
        disk: super::home_info::whole_disk(&from)?,
        on: PathBuf::from(text(&stat.f_mntonname)?),
        bytes: stat.f_blocks.saturating_mul(u64::from(stat.f_bsize)),
        apfs: text(&stat.f_fstypename)? == "apfs",
    })
}

/// Elsewhere nothing is ever mounted by this module; a different device
/// reads as unreadable.
#[cfg(not(target_os = "macos"))]
fn volume(_point: &OwnedFd) -> Option<Mount> {
    None
}

/// Evidence that no device holds a preview's image: the only thing
/// [`PreviewDir::teardown`] accepts. Its field is private, so only its two
/// constructors make one, and each checks the fact it names (no attach was
/// ever tried; the image's own disk node was observed gone) for one
/// directory and gives nothing without it. A path with no evidence has
/// nothing to pass and leaves the image and directory in place.
#[derive(Debug)]
pub(crate) struct Unheld {
    /// The directory the evidence was gathered for: teardown of any other
    /// directory refuses it.
    for_dir: (i128, u64),
}

impl Unheld {
    /// Evidence when no attach has been tried in `dir`.
    pub(crate) fn never_attached(dir: &PreviewDir) -> Option<Self> {
        let tried = dir.attach_tried.load(std::sync::atomic::Ordering::Relaxed);
        (!tried).then_some(Self {
            for_dir: dir.identity,
        })
    }

    /// Evidence for `dir` when the image's own disk node is observed missing
    /// (not merely unreadable) and a fresh, complete binding read lists the
    /// image nowhere: both must hold. The disk can only be one our attach
    /// printed or the binding listed, so no caller can name an arbitrary
    /// path.
    pub(crate) fn device_gone(
        dir: &PreviewDir,
        disk: &ImageDisk,
        listed: &Binding,
    ) -> Option<Self> {
        let gone = matches!(
            std::fs::symlink_metadata(&disk.0),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        (gone && listed.none()).then_some(Self {
            for_dir: dir.identity,
        })
    }

    /// Evidence for a left folder with no attach to undo: nothing is mounted
    /// at its mount point, and either its image file is gone (only ever
    /// unlinked with evidence in hand, so a crash mid-removal) or a fresh,
    /// complete read lists the image nowhere.
    pub(crate) fn nothing_held(dir: &PreviewDir, listed: &Binding) -> Option<Self> {
        let image_gone = matches!(
            rustix::fs::statat(&dir.dir, IMAGE_NAME, AtFlags::SYMLINK_NOFOLLOW),
            Err(rustix::io::Errno::NOENT)
        );
        (dir.mount() == Mount::None && (image_gone || listed.none())).then_some(Self {
            for_dir: dir.identity,
        })
    }
}

/// An image's own whole disk (`/dev/diskN`), as our `hdiutil attach` of our
/// image printed it: the only way to name a disk to [`Unheld::device_gone`].
/// Its constructor checks only the disk-name syntax of the bytes it is given;
/// callers pass what the successful attach for the same directory printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImageDisk(PathBuf);

impl ImageDisk {
    /// The first entry of the attach output's first line, when it is a
    /// whole disk.
    pub(crate) fn from_attach_output(printed: &[u8]) -> Option<Self> {
        let first = printed.split(|&b| b == b'\n').next()?;
        let entry = std::str::from_utf8(first).ok()?.split_whitespace().next()?;
        // A whole disk names itself; a slice does not.
        super::home_info::whole_disk(entry)
            .filter(|whole| whole.as_os_str() == entry)
            .map(Self)
    }

    /// The disk's device path, for the tool and for logs.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// The whole disk the system's binding lists for our one image entry.
    pub(crate) fn from_binding(entry: &Attached) -> Self {
        Self(entry.disk.clone())
    }
}

/// The teardown step that could not complete: what stays, logged.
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
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "a home is only ever mounted on macOS")
    )]
    path: PathBuf,
}

impl PreviewHome {
    /// The image's mount point inside `dir` as the home, judged on `mounted`,
    /// the one read of the mount point the caller also uses for its other
    /// checks: `dir` must still be the directory made, and `mounted` a
    /// volume mounted on the mount point (on another device than `dir`).
    pub(crate) fn from_snapshot(dir: &PreviewDir, mounted: &Mount) -> Result<Self, Refusal> {
        dir.root().check()?;
        let path = under_root(dir.root(), &dir.mount_path())?;
        let here = path.parent() == Some(dir.path())
            && matches!(mounted, Mount::Volume { on, .. } if *on == path);
        if !here || !dir.still_ours() {
            return Err(Refusal::Step(
                "the preview home image is not mounted where it was attached".to_owned(),
            ));
        }
        Ok(Self { path })
    }

    /// The home's canonical path.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "a home is only ever mounted on macOS")
    )]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
