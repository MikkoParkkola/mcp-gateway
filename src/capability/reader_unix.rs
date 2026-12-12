// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unix walk: every step is an `openat` relative to a directory held inside
//! the root, with `O_NOFOLLOW`; a link is read with `readlinkat`, resolved to a
//! root-relative path and walked again from the root, so no path the kernel
//! resolves can leave the root.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::{Bound, Bounds, ReadFile, Unread, Walk, Why, capability_name};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// A failed step whose error was not kept.
const LOST: Why = Why::Failed(std::io::ErrorKind::Other);

/// A failed step, by its error's kind.
fn failed(error: impl Into<std::io::Error>) -> Why {
    Why::Failed(error.into().kind())
}

pub(super) fn read_one(path: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    // No root to confine to: the final name may be a link, as a configured
    // file may be. The open still never blocks.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(failed)?;
    read_held(fd, bounds)
}

/// Read a held handle whole: a regular file within the size bound.
fn read_held(fd: OwnedFd, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    let stat = rustix::fs::fstat(&fd).map_err(failed)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Why::NotRegular);
    }
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size > bounds.file_bytes {
        return Err(Why::TooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    // One byte past the bound: a file that grew since the fstat is caught.
    File::from(fd)
        .take(bounds.file_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > bounds.file_bytes {
        return Err(Why::TooLarge);
    }
    Ok(bytes)
}

/// What a root-relative path resolved to.
enum Resolved {
    Dir { fd: OwnedFd, real: Vec<Vec<u8>> },
    File(OwnedFd),
    Other,
}

/// Why a walk stopped early: the bound, already recorded.
struct Stop;

struct Ctx<'a> {
    bounds: &'a Bounds,
    root: OwnedFd,
    /// The root as configured and as canonicalized: an absolute link target
    /// under either is inside the root.
    root_paths: Vec<PathBuf>,
    out: Walk,
    files: usize,
    entries: usize,
    dirs: usize,
    hops: usize,
    staged: u64,
}

/// (`st_dev`, `st_ino`): which directory a handle is.
#[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
fn id_of(fd: impl AsFd) -> Option<(u64, u64)> {
    let stat = rustix::fs::fstat(fd).ok()?;
    Some((stat.st_dev as u64, stat.st_ino as u64))
}

pub(super) fn walk(root: &Path, bounds: &Bounds) -> std::io::Result<Walk> {
    // The root is the operator's own path and may be a link (a macOS temp
    // dir sits behind /var -> /private/var): it alone is opened following.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let held = rustix::fs::open(root, flags, Mode::empty())?;
    let id = id_of(&held).ok_or_else(|| std::io::Error::other("cannot stat the root"))?;
    let first = rustix::io::dup(&held)?;
    let mut root_paths = vec![root.to_path_buf()];
    if let Ok(canonical) = std::fs::canonicalize(root)
        && canonical != root
    {
        root_paths.push(canonical);
    }
    let mut ctx = Ctx {
        bounds,
        root: held,
        root_paths,
        out: Walk::default(),
        files: 0,
        entries: 0,
        dirs: 0,
        hops: 0,
        staged: 0,
    };
    let mut ancestry = vec![id];
    // A stop is already recorded in the coverage.
    let _ = ctx.visit(&first, root, &[], 0, &mut ancestry);
    Ok(ctx.out)
}

impl Ctx<'_> {
    fn unread(&mut self, path: PathBuf, why: Why) {
        self.out.unread.push(Unread { path, why });
    }

    fn skipped(&mut self, bound: Bound, count: usize) {
        self.out.coverage.hit(bound);
        self.out.coverage.not_examined_at_least += count;
    }

    /// Walk one held directory. `real` is its root-relative path after links,
    /// which relative link targets under it resolve against.
    fn visit(
        &mut self,
        dir: &OwnedFd,
        lexical: &Path,
        real: &[Vec<u8>],
        depth: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        let Ok(listing) = rustix::fs::Dir::read_from(dir) else {
            self.unread(lexical.to_path_buf(), LOST);
            return Ok(());
        };
        let mut names = Vec::new();
        for entry in listing {
            let Ok(entry) = entry else {
                // A listing that fails part-way: what it held is not judged.
                self.unread(lexical.to_path_buf(), LOST);
                break;
            };
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
        names.sort();
        for (at, name) in names.iter().enumerate() {
            self.entries += 1;
            if self.entries > self.bounds.entries {
                self.skipped(Bound::Entries, names.len() - at);
                return Err(Stop);
            }
            if name.first() == Some(&b'.') {
                continue;
            }
            self.entry(dir, lexical, real, name, depth, ancestry)?;
        }
        Ok(())
    }

    /// One listed entry of a held directory.
    fn entry(
        &mut self,
        dir: &OwnedFd,
        lexical: &Path,
        real: &[Vec<u8>],
        name: &[u8],
        depth: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        let os = OsStr::from_bytes(name);
        let path = lexical.join(os);
        let wanted = capability_name(&os.to_string_lossy());
        let Ok(stat) = rustix::fs::statat(dir, os, AtFlags::SYMLINK_NOFOLLOW) else {
            if wanted {
                self.unread(path, LOST);
            }
            return Ok(());
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let Ok(fd) = rustix::fs::openat(dir, os, DIR, Mode::empty()) else {
                    self.unread(path, LOST);
                    return Ok(());
                };
                let mut below = real.to_vec();
                below.push(name.to_vec());
                self.enter(&fd, &path, &below, depth, ancestry)
            }
            FileType::Symlink => {
                let Ok(target) = rustix::fs::readlinkat(dir, os, Vec::new()) else {
                    if wanted {
                        self.unread(path, LOST);
                    }
                    return Ok(());
                };
                match self.follow(real, target.as_bytes()) {
                    Ok(Resolved::Dir { fd, real: below }) => {
                        self.enter(&fd, &path, &below, depth, ancestry)
                    }
                    Ok(Resolved::File(fd)) if wanted => self.read_file(fd, path),
                    Ok(Resolved::Other) if wanted => {
                        self.unread(path, Why::NotRegular);
                        Ok(())
                    }
                    Err(why) if wanted => {
                        self.unread(path, why);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            FileType::RegularFile if wanted => {
                // NOFOLLOW: a link swapped in since the stat is refused, never
                // followed out of the root.
                match rustix::fs::openat(dir, os, FILE, Mode::empty()).map_err(failed) {
                    Ok(fd) => self.read_file(fd, path),
                    Err(why) => {
                        self.unread(path, why);
                        Ok(())
                    }
                }
            }
            FileType::RegularFile => Ok(()),
            _ => {
                if wanted {
                    self.unread(path, Why::NotRegular);
                }
                Ok(())
            }
        }
    }

    /// Descend into a held directory one level below `depth`.
    fn enter(
        &mut self,
        fd: &OwnedFd,
        path: &Path,
        real: &[Vec<u8>],
        depth: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        if depth + 1 > self.bounds.depth {
            self.skipped(Bound::Depth, 1);
            return Ok(());
        }
        self.dirs += 1;
        if self.dirs > self.bounds.dirs {
            self.skipped(Bound::Dirs, 1);
            return Err(Stop);
        }
        let Some(id) = id_of(fd) else {
            self.unread(path.to_path_buf(), LOST);
            return Ok(());
        };
        // Ancestry, not every directory seen: two in-root paths to one subtree
        // are both walked (and both charged to the budgets); only a directory
        // reached again below itself is a cycle.
        if ancestry.contains(&id) {
            self.skipped(Bound::Cycle, 1);
            return Ok(());
        }
        ancestry.push(id);
        let walked = self.visit(fd, path, real, depth + 1, ancestry);
        ancestry.pop();
        walked
    }

    /// Read one capability file from its held handle, within the file count
    /// and the staging bound.
    fn read_file(&mut self, fd: OwnedFd, path: PathBuf) -> Result<(), Stop> {
        if self.files >= self.bounds.files {
            self.skipped(Bound::Files, 1);
            return Err(Stop);
        }
        self.files += 1;
        match read_held(fd, self.bounds) {
            Ok(bytes) => {
                let size = bytes.len() as u64;
                if self.staged + size > self.bounds.staging_bytes {
                    self.skipped(Bound::Staging, 1);
                    return Err(Stop);
                }
                self.staged += size;
                self.out.files.push(ReadFile { path, bytes });
                Ok(())
            }
            Err(why) => {
                self.unread(path, why);
                Ok(())
            }
        }
    }

    /// Follow a link found in the directory at root-relative `base`.
    fn follow(&mut self, base: &[Vec<u8>], target: &[u8]) -> Result<Resolved, Why> {
        // The link itself is the path's first hop.
        self.hops += 1;
        if self.hops > self.bounds.hops {
            self.out.coverage.hit(Bound::Hops);
            return Err(Why::OutsideRoot);
        }
        let parts = self.join(base, target)?;
        self.resolve(parts)
    }

    /// `target` read in the directory at root-relative `base`, as normalized
    /// root-relative parts; `OutsideRoot` when it climbs above the root or
    /// names an absolute path outside it.
    fn join(&self, base: &[Vec<u8>], target: &[u8]) -> Result<Vec<Vec<u8>>, Why> {
        let target = Path::new(OsStr::from_bytes(target));
        let (mut parts, rest) = if target.is_absolute() {
            let rest = self
                .root_paths
                .iter()
                .find_map(|root| target.strip_prefix(root).ok())
                .ok_or(Why::OutsideRoot)?;
            (Vec::new(), rest)
        } else {
            (base.to_vec(), target)
        };
        for part in rest.components() {
            match part {
                Component::Normal(name) => parts.push(name.as_bytes().to_vec()),
                Component::ParentDir => {
                    parts.pop().ok_or(Why::OutsideRoot)?;
                }
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => return Err(Why::OutsideRoot),
            }
        }
        Ok(parts)
    }

    /// Open root-relative `parts` one step at a time from the root, following
    /// each link met by resolving it again from the root.
    fn resolve(&mut self, mut parts: Vec<Vec<u8>>) -> Result<Resolved, Why> {
        let mut left = self.bounds.hops_per_path.saturating_sub(1);
        let mut cur = rustix::io::dup(&self.root).map_err(failed)?;
        let mut real: Vec<Vec<u8>> = Vec::new();
        let mut at = 0;
        while at < parts.len() {
            let os = OsStr::from_bytes(&parts[at]);
            let last = at + 1 == parts.len();
            let stat = rustix::fs::statat(&cur, os, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(failed)?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Symlink => {
                    self.hops += 1;
                    if left == 0 || self.hops > self.bounds.hops {
                        self.out.coverage.hit(Bound::Hops);
                        return Err(Why::OutsideRoot);
                    }
                    left -= 1;
                    let target =
                        rustix::fs::readlinkat(&cur, os, Vec::new()).map_err(failed)?;
                    let mut again = self.join(&real, target.as_bytes())?;
                    again.extend(parts.drain(at + 1..));
                    parts = again;
                    cur = rustix::io::dup(&self.root).map_err(failed)?;
                    real.clear();
                    at = 0;
                    continue;
                }
                FileType::Directory => {
                    cur = rustix::fs::openat(&cur, os, DIR, Mode::empty())
                        .map_err(failed)?;
                    real.push(parts[at].clone());
                }
                FileType::RegularFile if last => {
                    let fd = rustix::fs::openat(&cur, os, FILE, Mode::empty())
                        .map_err(failed)?;
                    return Ok(Resolved::File(fd));
                }
                _ if last => return Ok(Resolved::Other),
                _ => return Err(LOST),
            }
            at += 1;
        }
        Ok(Resolved::Dir { fd: cur, real })
    }
}
