// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unix walk: every step is an `openat` relative to a directory held inside
//! the root, with `O_NOFOLLOW`; a link is read with `readlinkat` and its target
//! resolved again from the root, one component at a time in filesystem order
//! (`..` applies to the directory actually reached, after any link), so no
//! path the kernel resolves can leave the root.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::{Bound, Bounds, Located, ReadFile, Unread, Walk, Why, capability_name};

#[path = "reader_unix_open.rs"]
mod open;
use open::{LOST, Last, failed, open_regular, read_held, size_of};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn read_one(path: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    let fd = open_regular(rustix::fs::CWD, path.as_os_str(), Last::Follow)?;
    read_held(fd, bounds.file_bytes)
}

impl Ctx<'_> {
    /// Note one place a resolution went: the directory `real` (root-relative,
    /// after links), plus `name` when it is a link or the file itself.
    fn mark(&mut self, real: &[Vec<u8>], name: &[u8]) {
        let mut path = PathBuf::new();
        for part in real {
            path.push(OsStr::from_bytes(part));
        }
        if !name.is_empty() {
            path.push(OsStr::from_bytes(name));
        }
        self.trail.push(path);
    }
}

/// [`read_in`], also reporting where the read went and which file it was.
pub(super) fn read_located(
    root: &Path,
    relative: &Path,
    bounds: &Bounds,
    #[cfg(test)] hook: Option<&dyn Fn(usize)>,
) -> Result<Located, Why> {
    let mut ctx = Ctx::open(root, bounds).map_err(|e| Why::Root(e.kind()))?;
    #[cfg(test)]
    {
        ctx.hook = hook;
    }
    let parts = ctx.join(&[], relative.as_os_str().as_bytes())?;
    let (Resolved::File(fd), _) = ctx.resolve(parts, 0)? else {
        return Err(Why::NotRegular);
    };
    let id = id_of(&fd).ok().map(|(dev, ino)| (dev, u128::from(ino)));
    let bytes = read_held(fd, bounds.file_bytes)?;
    Ok(Located {
        bytes,
        id,
        trail: ctx.trail,
    })
}

#[cfg(any(feature = "webui", test))]
pub(super) fn read_in(root: &Path, relative: &Path, bounds: &Bounds) -> Result<Vec<u8>, Why> {
    #[cfg(test)]
    let located = read_located(root, relative, bounds, None);
    #[cfg(not(test))]
    let located = read_located(root, relative, bounds);
    located.map(|located| located.bytes)
}

/// One step of a root-relative path, kept in order: `..` is applied to the
/// directory reached, never folded into the text before links are resolved.
#[derive(Clone)]
enum Part {
    Name(Vec<u8>),
    Up,
}

/// What a root-relative path resolved to.
enum Resolved {
    /// A directory, with its root-relative path after links.
    Dir {
        fd: OwnedFd,
        real: Vec<Vec<u8>>,
    },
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
    /// Every directory entered and link crossed by [`Self::resolve`], as
    /// root-relative paths after links: where a read really went.
    trail: Vec<PathBuf>,
    /// Set by [`Self::resolve`] when the last component of a link's target is
    /// a directory (its own `lstat` says so) that then failed to open: the one
    /// case of a failed link resolution known to hide a directory's contents.
    dir_open_failed: bool,
    /// The depth of the directory holding the link [`Self::entry`] is
    /// following, so [`Self::resolve`] can apply [`Self::admit`] to the link's
    /// terminal directory before it opens it. `None` for a single-file read.
    link_depth: Option<usize>,
    /// Called after each resolution step with its number, from 1.
    #[cfg(test)]
    hook: Option<&'a dyn Fn(usize)>,
    /// A failure a row injects where the filesystem would not fail it.
    #[cfg(test)]
    fault: Option<Fault>,
}

/// Test only: one named directory fails to open, fails its identity check, or
/// fails its metadata lookup, as a refused open, a failed `fstat` or a failed
/// `lstat` would. Permissions cannot stand in for it: a root-run CI job opens a
/// mode-000 directory.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) enum Fault {
    /// Opening a directory with this file name fails.
    OpenDir(std::ffi::OsString),
    /// The identity check of a directory entered under this file name fails.
    Identity(std::ffi::OsString),
    /// The metadata lookup of an entry with any of these file names fails.
    Stat(Vec<std::ffi::OsString>),
}

/// [`walk`] with `fault` injected.
#[cfg(test)]
pub(super) fn walk_with_fault(root: &Path, bounds: &Bounds, fault: Fault) -> std::io::Result<Walk> {
    let mut ctx = Ctx::open(root, bounds)?;
    ctx.fault = Some(fault);
    run(ctx, root)
}

/// (`st_dev`, `st_ino`): which directory a handle is.
#[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
fn id_of(fd: impl AsFd) -> Result<(u64, u64), rustix::io::Errno> {
    let stat = rustix::fs::fstat(fd)?;
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

/// The folder at `path`, links followed, named as a walk names the folder it
/// reads a file from.
#[cfg(feature = "webui")]
pub(super) fn folder_id(path: &Path) -> Option<(u64, u128)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let held = rustix::fs::open(path, flags, Mode::empty()).ok()?;
    id_of(&held).ok().map(|(dev, ino)| (dev, u128::from(ino)))
}

pub(super) fn walk(root: &Path, bounds: &Bounds) -> std::io::Result<Walk> {
    run(Ctx::open(root, bounds)?, root)
}

/// Walk the root `ctx` holds: the one entry point for `walk` and the test seam.
fn run(mut ctx: Ctx<'_>, root: &Path) -> std::io::Result<Walk> {
    let id = id_of(&ctx.root).map_err(std::io::Error::from)?;
    let first = rustix::io::dup(&ctx.root)?;
    let mut ancestry = vec![id];
    // A stop is already recorded in the coverage.
    let _ = ctx.visit(&first, root, &[], 0, 0, &mut ancestry);
    Ok(ctx.out)
}

impl<'a> Ctx<'a> {
    /// Hold `root`. The root is the operator's own path and may be a link (a
    /// macOS temp dir sits behind /var -> /private/var): it alone is opened
    /// following links.
    fn open(root: &Path, bounds: &'a Bounds) -> std::io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let held = rustix::fs::open(root, flags, Mode::empty())?;
        let mut root_paths = vec![root.to_path_buf()];
        if let Ok(canonical) = std::fs::canonicalize(root)
            && canonical != root
        {
            root_paths.push(canonical);
        }
        Ok(Self {
            bounds,
            root: held,
            root_paths,
            out: Walk::default(),
            files: 0,
            entries: 0,
            dirs: 0,
            hops: 0,
            staged: 0,
            trail: Vec::new(),
            dir_open_failed: false,
            link_depth: None,
            #[cfg(test)]
            hook: None,
            #[cfg(test)]
            fault: None,
        })
    }

    fn unread(&mut self, path: PathBuf, why: Why) {
        self.out.unread.push(Unread { path, why });
    }

    fn skipped(&mut self, bound: Bound, count: usize) {
        self.out.coverage.hit(bound);
        self.out.coverage.not_examined_at_least += count;
    }

    /// A directory that could not be opened or listed (an error, not a bound):
    /// what lies below it is unknown. Counted, with its path, the operation
    /// that failed and its reason, and reported unread.
    fn unlisted(&mut self, path: PathBuf, operation: &'static str, why: Why) {
        self.out.coverage.unlist(path.clone(), operation, why);
        self.unread(path, why);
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

    /// A metadata lookup failed. The listing's own type still says whether it
    /// was a directory the walk would have entered: if
    /// [`Self::enter_allowed`] admits it, it is unlisted. Any other entry is
    /// only reported when it names a capability.
    fn stat_failed(
        &mut self,
        path: PathBuf,
        listed: FileType,
        wanted: bool,
        depth: usize,
        e: rustix::io::Errno,
    ) {
        if listed == FileType::Directory {
            if self.enter_allowed(&path, depth) {
                self.unlisted(path, "metadata lookup", failed(e));
            }
        } else if wanted {
            self.unread(path, failed(e));
        }
    }
}

impl Ctx<'_> {
    /// Walk one held directory. `real` is its root-relative path after links,
    /// which relative link targets under it resolve against; `path_hops` is
    /// how many links the lexical path to it already crossed.
    fn visit(
        &mut self,
        dir: &OwnedFd,
        lexical: &Path,
        real: &[Vec<u8>],
        depth: usize,
        path_hops: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        let listing = match rustix::fs::Dir::read_from(dir) {
            Ok(listing) => listing,
            Err(e) => {
                self.unlisted(lexical.to_path_buf(), "list", failed(e));
                return Ok(());
            }
        };
        let mut names = Vec::new();
        let mut over = false;
        for entry in listing {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    // A listing that fails part-way: what it held is not judged.
                    self.unlisted(lexical.to_path_buf(), "list", failed(e));
                    break;
                }
            };
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            // Charged as listed: a wide directory is never buffered past the
            // entry budget.
            self.entries += 1;
            if self.entries > self.bounds.entries {
                over = true;
                break;
            }
            // The listing's own type is kept: a failed metadata lookup can
            // still tell a directory from a file.
            names.push((name.to_vec(), entry.file_type()));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, listed) in &names {
            if name.first() == Some(&b'.') {
                continue;
            }
            self.entry(
                dir, lexical, real, name, *listed, depth, path_hops, ancestry,
            )?;
        }
        if over {
            // At least the entry over the budget; the rest were never listed.
            self.skipped(Bound::Entries, 1);
            return Err(Stop);
        }
        Ok(())
    }

    /// One listed entry of a held directory.
    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        dir: &OwnedFd,
        lexical: &Path,
        real: &[Vec<u8>],
        name: &[u8],
        listed: FileType,
        depth: usize,
        path_hops: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        let os = OsStr::from_bytes(name);
        let path = lexical.join(os);
        let wanted = capability_name(&os.to_string_lossy());
        let stat = rustix::fs::statat(dir, os, AtFlags::SYMLINK_NOFOLLOW);
        #[cfg(test)]
        let stat = if matches!(&self.fault, Some(Fault::Stat(named)) if named.iter().any(|n| n == os))
        {
            Err(rustix::io::Errno::ACCESS)
        } else {
            stat
        };
        let stat = match stat {
            Ok(stat) => stat,
            Err(e) => {
                self.stat_failed(path, listed, wanted, depth, e);
                return Ok(());
            }
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                // One decision for every directory the walk might enter: a
                // directory refused here is never opened, so one that cannot
                // be opened is a bound hit, not an unlisted directory.
                if !self.enter_allowed(&path, depth) {
                    return Ok(());
                }
                let fd = match self.open_dir(dir, os) {
                    Ok(fd) => fd,
                    Err(why) => {
                        // A directory that cannot be opened (not a bound): what
                        // lies below it is unknown.
                        self.unlisted(path, "open", why);
                        return Ok(());
                    }
                };
                let mut below = real.to_vec();
                below.push(name.to_vec());
                self.enter(&fd, &path, &below, depth, path_hops, ancestry)
            }
            FileType::Symlink => {
                self.dir_open_failed = false;
                self.link_depth = Some(depth);
                let followed = rustix::fs::readlinkat(dir, os, Vec::new())
                    .map_err(failed)
                    .and_then(|target| self.follow(real, target.as_bytes(), path_hops));
                self.link_depth = None;
                match followed {
                    Ok((Resolved::Dir { fd, real: below }, hops)) => {
                        self.enter(&fd, &path, &below, depth, hops, ancestry)
                    }
                    Ok((Resolved::File(fd), _)) if wanted => self.read_file(dir, fd, path),
                    Ok((Resolved::Other, _)) if wanted => {
                        self.unread(path, Why::NotRegular);
                        Ok(())
                    }
                    // A link not followed is reported when it is a capability
                    // name, or when nothing was judged (it may be a directory
                    // alias whose subtree was not read).
                    Err(why) if wanted || why.unjudged() => {
                        // A link whose last component is a directory that
                        // would not open hides that directory's contents; any
                        // other unresolved link says nothing about one.
                        if std::mem::take(&mut self.dir_open_failed) {
                            self.unlisted(path, "open", why);
                        } else {
                            self.unread(path, why);
                        }
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            FileType::RegularFile if wanted => match open_regular(dir, os, Last::NoFollow) {
                Ok(fd) => self.read_file(dir, fd, path),
                Err(why) => {
                    self.unread(path, why);
                    Ok(())
                }
            },
            FileType::RegularFile => Ok(()),
            _ => {
                if wanted {
                    self.unread(path, Why::NotRegular);
                }
                Ok(())
            }
        }
    }

    /// Open a subdirectory of a held directory. The caller has already been
    /// admitted for it: this charges nothing.
    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "only the test fault seam reads self")
    )]
    fn open_dir(&mut self, dir: impl AsFd, name: &OsStr) -> Result<OwnedFd, Why> {
        #[cfg(test)]
        if matches!(&self.fault, Some(Fault::OpenDir(named)) if named == name) {
            return Err(Why::Failed(std::io::ErrorKind::PermissionDenied));
        }
        rustix::fs::openat(dir, name, DIR, Mode::empty()).map_err(failed)
    }

    /// Descend into a held directory one level below `depth`.
    fn enter(
        &mut self,
        fd: &OwnedFd,
        path: &Path,
        real: &[Vec<u8>],
        depth: usize,
        path_hops: usize,
        ancestry: &mut Vec<(u64, u64)>,
    ) -> Result<(), Stop> {
        if depth + 1 > self.bounds.depth {
            self.skipped(Bound::Depth, 1);
            return Ok(());
        }
        let id = id_of(fd);
        #[cfg(test)]
        let id = if matches!(&self.fault, Some(Fault::Identity(named)) if path.file_name() == Some(named.as_os_str()))
        {
            Err(rustix::io::Errno::ACCESS)
        } else {
            id
        };
        let id = match id {
            Ok(id) => id,
            Err(e) => {
                self.unlisted(path.to_path_buf(), "identity check", failed(e));
                return Ok(());
            }
        };
        // Ancestry, not every directory seen: two in-root paths to one subtree
        // are both walked (and both charged to the budgets); only a directory
        // reached again below itself is a cycle.
        if ancestry.contains(&id) {
            self.skipped(Bound::Cycle, 1);
            return Ok(());
        }
        ancestry.push(id);
        let walked = self.visit(fd, path, real, depth + 1, path_hops, ancestry);
        ancestry.pop();
        walked
    }

    /// Read one capability file from its held handle, within the file count,
    /// the size bound and what is left of the staging bound: no read ever
    /// allocates past the walk's staging cap.
    fn read_file(&mut self, dir: &OwnedFd, fd: OwnedFd, path: PathBuf) -> Result<(), Stop> {
        if self.files >= self.bounds.files {
            self.skipped(Bound::Files, 1);
            return Err(Stop);
        }
        self.files += 1;
        let size = match size_of(&fd) {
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
        let left = self.bounds.staging_bytes.saturating_sub(self.staged);
        if size > left {
            self.skipped(Bound::Staging, 1);
            return Err(Stop);
        }
        // The folder held open for this read, not the file: a save that
        // replaces the file by rename keeps it, a link pointed elsewhere not.
        let folder = id_of(dir).ok().map(|(dev, ino)| (dev, u128::from(ino)));
        match read_held(fd, self.bounds.file_bytes.min(left)) {
            Ok(bytes) => {
                self.staged += bytes.len() as u64;
                self.out.files.push(ReadFile {
                    path,
                    bytes,
                    folder,
                });
                Ok(())
            }
            Err(why) => {
                self.unread(path, why);
                Ok(())
            }
        }
    }
}

impl Ctx<'_> {
    /// Charge one link crossed on a path that already crossed `path_hops`:
    /// the new count, or `Bounded` when the root's or the path's hop budget
    /// is spent.
    fn hop(&mut self, path_hops: usize) -> Result<usize, Why> {
        self.hops += 1;
        let hops = path_hops + 1;
        if self.hops > self.bounds.hops || hops > self.bounds.hops_per_path {
            self.skipped(Bound::Hops, 1);
            return Err(Why::Bounded(Bound::Hops));
        }
        Ok(hops)
    }

    /// Follow a link found in the directory at root-relative `base`, on a
    /// lexical path that already crossed `path_hops` links.
    fn follow(
        &mut self,
        base: &[Vec<u8>],
        target: &[u8],
        path_hops: usize,
    ) -> Result<(Resolved, usize), Why> {
        let hops = self.hop(path_hops)?;
        let parts = self.join(base, target)?;
        self.resolve(parts, hops)
    }

    /// `target`, read in the directory at root-relative `base`, as root-relative
    /// parts in order, `..` kept. `OutsideRoot` for an absolute target outside
    /// the root.
    fn join(&self, base: &[Vec<u8>], target: &[u8]) -> Result<Vec<Part>, Why> {
        let target = Path::new(OsStr::from_bytes(target));
        let (mut parts, rest): (Vec<Part>, &Path) = if target.is_absolute() {
            let rest = self
                .root_paths
                .iter()
                .find_map(|root| target.strip_prefix(root).ok())
                .ok_or(Why::OutsideRoot)?;
            (Vec::new(), rest)
        } else {
            (base.iter().cloned().map(Part::Name).collect(), target)
        };
        for part in rest.components() {
            match part {
                Component::Normal(name) => parts.push(Part::Name(name.as_bytes().to_vec())),
                Component::ParentDir => parts.push(Part::Up),
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => return Err(Why::OutsideRoot),
            }
        }
        Ok(parts)
    }

    /// Open root-relative `parts` one step at a time from the root. A link met
    /// is resolved from the directory it sits in, its target spliced in front
    /// of the remaining parts, and the walk restarts at the root; `..` pops
    /// the directory actually reached, and popping the root is `OutsideRoot`.
    fn resolve(&mut self, parts: Vec<Part>, hops: usize) -> Result<(Resolved, usize), Why> {
        let mut hops = hops;
        let mut queue: VecDeque<Part> = parts.into();
        let mut stack = vec![rustix::io::dup(&self.root).map_err(failed)?];
        let mut real: Vec<Vec<u8>> = Vec::new();
        #[cfg(test)]
        let mut done = 0_usize;
        while let Some(part) = queue.pop_front() {
            // After `done` components, before the next one.
            #[cfg(test)]
            {
                if done > 0
                    && let Some(hook) = self.hook
                {
                    hook(done);
                }
                done += 1;
            }
            let name = match part {
                Part::Up => {
                    real.pop().ok_or(Why::OutsideRoot)?;
                    stack.pop();
                    continue;
                }
                Part::Name(name) => name,
            };
            let last = queue.is_empty();
            let os = OsStr::from_bytes(&name);
            let cur = stack.last().ok_or(LOST)?;
            let stat = rustix::fs::statat(cur, os, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Symlink => {
                    let target = rustix::fs::readlinkat(cur, os, Vec::new()).map_err(failed)?;
                    self.mark(&real, &name);
                    hops = self.hop(hops)?;
                    let again = self.join(&real, target.as_bytes())?;
                    let rest: Vec<Part> = queue.drain(..).collect();
                    queue = again.into_iter().chain(rest).collect();
                    stack.truncate(1);
                    real.clear();
                }
                FileType::Directory => {
                    // The link's terminal directory is entered only if the walk
                    // would enter it (`admit`: depth limit, then a slot); every
                    // other component of the path is only charged a slot.
                    let admitted = match self.link_depth {
                        Some(depth) if last => self.admit(depth),
                        _ => self.charge(),
                    };
                    if let Err(bound) = admitted {
                        return Err(Why::Bounded(bound));
                    }
                    let fd = match self.open_dir(cur, os) {
                        Ok(fd) => fd,
                        Err(why) => {
                            // Its own lstat said directory: independent
                            // evidence for the caller, only for the last part.
                            self.dir_open_failed = last && matches!(why, Why::Failed(_));
                            return Err(why);
                        }
                    };
                    stack.push(fd);
                    real.push(name);
                    self.mark(&real, &[]);
                }
                FileType::RegularFile if last => {
                    let fd = open_regular(cur, os, Last::NoFollow)?;
                    self.mark(&real, &name);
                    return Ok((Resolved::File(fd), hops));
                }
                _ if last => return Ok((Resolved::Other, hops)),
                _ => return Err(LOST),
            }
        }
        let fd = stack.pop().ok_or(LOST)?;
        Ok((Resolved::Dir { fd, real }, hops))
    }
}
