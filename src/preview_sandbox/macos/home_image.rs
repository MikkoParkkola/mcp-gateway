// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview home's disk image: a 1 GiB sparse APFS image the
//! gateway's user creates and attaches with `hdiutil` (no privileges), so the
//! image's size is the bound on what a preview can write. Every step is the
//! tool by its absolute path with fixed arguments, no shell, under its own
//! deadline, so a hung `hdiutil` cannot hold a preview open.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::home::{ImageDisk, Mount, PreviewDir, PreviewHome, Root, Unheld};
use super::home_info::{Binding, binding};
use crate::preview_sandbox::Refusal;

/// How often a running step is checked for its exit.
const POLL: Duration = Duration::from_millis(20);

/// The tool and its deadlines; rows point it at a fake and shorten them.
#[derive(Clone, Debug)]
pub(crate) struct Hdiutil {
    pub(crate) program: PathBuf,
    /// Arguments placed before every step's own: empty for the real tool; a
    /// row runs `/bin/sh` with its fake script here, so no file the test
    /// just wrote is ever executed directly.
    pub(crate) lead: Vec<std::ffi::OsString>,
    pub(crate) create: Duration,
    pub(crate) attach: Duration,
    pub(crate) detach: Duration,
    pub(crate) forced: Duration,
    /// The deadline of each listing step: `hdiutil info`, and the root's
    /// `chmod` and `ls`.
    pub(crate) info: Duration,
    /// The root's ACL steps, by absolute path (`/bin/chmod`, `/bin/ls`);
    /// `lead` comes before their arguments too.
    pub(crate) chmod: PathBuf,
    pub(crate) ls: PathBuf,
    /// Room that must stay free beside a new image ([`RESERVE_BYTES`]; a
    /// row raises it to make the free-space check refuse).
    pub(crate) reserve: u64,
}

impl Hdiutil {
    /// The system's tools with the design's deadlines: create and attach 30 s
    /// each (about 1.3 s together when measured), a plain detach 10 s, then a
    /// forced one 5 s, and 10 s for each listing.
    pub(crate) fn system() -> Self {
        Self {
            program: PathBuf::from("/usr/bin/hdiutil"),
            lead: Vec::new(),
            create: Duration::from_secs(30),
            attach: Duration::from_secs(30),
            detach: Duration::from_secs(10),
            forced: Duration::from_secs(5),
            info: Duration::from_secs(10),
            chmod: PathBuf::from("/bin/chmod"),
            ls: PathBuf::from("/bin/ls"),
            reserve: RESERVE_BYTES,
        }
    }

    /// Run the tool with `args` until it exits or `deadline` passes (counted
    /// from before the spawn); [`Ran::Ok`] only for a zero exit observed by
    /// the deadline. Past it the tool is killed and reaped on a thread of its
    /// own, so the caller never waits past the deadline. Errors go nowhere:
    /// what failed is named by the step, never by the tool's text.
    fn run(&self, args: &[&std::ffi::OsStr], deadline: Duration) -> Ran {
        self.run_output(args, deadline).0
    }

    /// [`Hdiutil::run`], keeping what the tool printed.
    fn run_output(&self, args: &[&std::ffi::OsStr], deadline: Duration) -> (Ran, Printed) {
        self.run_program(&self.program, args, deadline, Wait::Exit)
    }

    /// Run `program` (after `lead`) as [`Hdiutil::run`] does. Its output is
    /// drained without blocking at every poll while it runs and again when
    /// it exits, so a full pipe never stalls it; how long the last drain
    /// waits is `wait`'s. Up to [`OUTPUT_MAX`] bytes are kept; more marks
    /// the output incomplete.
    fn run_program(
        &self,
        program: &std::path::Path,
        args: &[&std::ffi::OsStr],
        deadline: Duration,
        wait: Wait,
    ) -> (Ran, Printed) {
        let end = Instant::now() + deadline;
        let Ok(mut child) = Command::new(program)
            .args(&self.lead)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return (Ran::Failed, Printed::default());
        };
        let mut out = child.stdout.take();
        let readable = out
            .as_ref()
            .is_some_and(|out| rustix::fs::fcntl_setfl(out, rustix::fs::OFlags::NONBLOCK).is_ok());
        let mut printed = Printed {
            bytes: Vec::new(),
            complete: readable,
            closed: false,
        };
        loop {
            if let Some(out) = out.as_mut().filter(|_| readable) {
                printed.drain(out, end);
            }
            let polled = child.try_wait();
            let left = end.saturating_duration_since(Instant::now());
            match polled {
                Ok(Some(status)) if !left.is_zero() => {
                    // The tool has exited: what it printed is in the pipe.
                    // Read it, within the deadline; output used as evidence
                    // waits for the pipe's end, since another process may
                    // still hold its write side.
                    if let Some(out) = out.as_mut().filter(|_| readable) {
                        let mut drained = false;
                        while Instant::now() < end {
                            drained = printed.drain(out, end);
                            if printed.closed || (drained && wait == Wait::Exit) {
                                break;
                            }
                            if drained {
                                std::thread::sleep(
                                    POLL.min(end.saturating_duration_since(Instant::now())),
                                );
                            }
                        }
                        printed.complete &= drained;
                    }
                    let ran = if status.success() {
                        Ran::Ok
                    } else {
                        Ran::Failed
                    };
                    return (ran, printed);
                }
                Ok(None) if !left.is_zero() => std::thread::sleep(POLL.min(left)),
                _ => {
                    let _ = child.kill();
                    std::thread::spawn(move || child.wait());
                    return (Ran::TimedOut, Printed::default());
                }
            }
        }
    }
}

/// How long a step's last drain waits once the tool has exited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Until the pipe runs empty: enough for output that names something
    /// (the attach's disk), and a helper that keeps the pipe open never
    /// holds the step.
    Exit,
    /// Until the pipe reaches its end, within the deadline: output used as
    /// evidence (a listing) must be all there is.
    End,
}

/// What a tool printed, and whether that is all of it.
#[derive(Debug, Default)]
struct Printed {
    bytes: Vec<u8>,
    /// The pipe could be read and nothing past [`OUTPUT_MAX`] was printed.
    complete: bool,
    /// The pipe reached its end within the deadline. An empty pipe is not
    /// an end: another process may still hold its write side and print
    /// more, so output used as evidence needs this.
    closed: bool,
}

impl Printed {
    /// Read what `out` holds now, without blocking: at most [`DRAIN_PASS`]
    /// chunks in one pass, and nothing once `until` has passed, so a tool
    /// that keeps printing cannot hold the caller past its deadline. True
    /// when the pipe had nothing more to give (empty or closed). Past
    /// [`OUTPUT_MAX`] the rest is read and dropped (so the tool is never
    /// stalled) and the output is marked incomplete; a read error also
    /// marks it incomplete.
    fn drain(&mut self, out: &mut std::process::ChildStdout, until: Instant) -> bool {
        use std::io::Read as _;
        let mut chunk = [0u8; 4096];
        for _ in 0..DRAIN_PASS {
            if Instant::now() >= until {
                return false;
            }
            match out.read(&mut chunk) {
                Ok(0) => {
                    self.closed = true;
                    return true;
                }
                Ok(n) => {
                    let room = usize::try_from(OUTPUT_MAX)
                        .map_or(0, |max| max.saturating_sub(self.bytes.len()));
                    if n > room {
                        self.complete = false;
                    }
                    self.bytes.extend_from_slice(&chunk[..n.min(room)]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.complete = false;
                    return true;
                }
            }
        }
        false
    }
}

/// The most 4 KiB chunks one drain pass reads before the caller checks the
/// tool and its deadline again.
const DRAIN_PASS: usize = 64;

/// What the system lists for `image` now; `Unknown` unless the listing ran,
/// ended in time and printed a complete, well-formed plist.
fn bound(tool: &Hdiutil, image: &std::path::Path) -> Binding {
    listing(tool).map_or(Binding::Unknown, |printed| binding(&printed, image))
}

/// The whole output of one `hdiutil info -plist`, or None. Evidence: the
/// pipe must reach its end within the deadline, not merely run empty.
fn listing(tool: &Hdiutil) -> Option<Vec<u8>> {
    let (ran, printed) = tool.run_program(
        &tool.program,
        &["info".as_ref(), "-plist".as_ref()],
        tool.info,
        Wait::End,
    );
    (ran == Ran::Ok && printed.complete && printed.closed).then_some(printed.bytes)
}

/// The roots this process has prepared, each with the device and inode its
/// ACL step saw: the step and the leftover report run once per root in a
/// gateway run, and again if the root's path later names another folder.
static PREPARED: std::sync::Mutex<std::collections::BTreeMap<PathBuf, (u64, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Before the first preview under `root` in this process: strip the root's
/// ACL and confirm it is gone (refusing otherwise), then report what earlier
/// gateway runs left under it. Later calls for the same root folder do
/// nothing.
pub(crate) fn prepare_root(tool: &Hdiutil, root: &Root) -> Result<(), Refusal> {
    use std::os::unix::fs::MetadataExt as _;
    let identity = || {
        std::fs::symlink_metadata(root.path())
            .map(|meta| (meta.dev(), meta.ino()))
            .map_err(|e| Refusal::Step(format!("reading the preview home root ({e})")))
    };
    let mut prepared = PREPARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let before = identity()?;
    if prepared.get(root.path()) == Some(&before) {
        return Ok(());
    }
    strip_acl(tool, root)?;
    // The folder checked must be the folder cleared.
    if identity()? != before {
        return Err(Refusal::Step(
            "the preview home root changed while its access control list was cleared".to_owned(),
        ));
    }
    report_leftovers(root);
    prepared.insert(root.path().to_path_buf(), before);
    Ok(())
}

/// Remove every ACL entry from the root and refuse unless a listing then
/// shows none. An entry is inherited only from its parent's inheritable
/// entries, so nothing made below a clean root gets one. `-h` acts on a link
/// itself, never its target, and the root is checked before and after. The
/// step goes by path, not by descriptor, on purpose: the root is a private
/// folder of the gateway's user, so only a process of that same user could
/// swap it, and such a process can already change that user's ACLs. An
/// entry added after this check is not seen (a stated limit).
fn strip_acl(tool: &Hdiutil, root: &Root) -> Result<(), Refusal> {
    let refused = || {
        Refusal::Step("the preview home root's access control list could not be cleared".to_owned())
    };
    root.check()?;
    let path = root.path().as_os_str();
    let (stripped, _) = tool.run_program(
        &tool.chmod,
        &["-h".as_ref(), "-N".as_ref(), path],
        tool.info,
        Wait::Exit,
    );
    if stripped != Ran::Ok || !listed_without_acl(tool, root.path()) {
        return Err(refused());
    }
    root.check()
}

/// `ls -lde` of `path` exited 0 within its deadline and shows no ACL.
fn listed_without_acl(tool: &Hdiutil, path: &std::path::Path) -> bool {
    let (listed, printed) = tool.run_program(
        &tool.ls,
        &["-lde".as_ref(), path.as_os_str()],
        tool.info,
        Wait::End,
    );
    listed == Ran::Ok && printed.complete && printed.closed && no_acl_listed(&printed.bytes)
}

/// `ls -lde` of one folder shows no ACL: exactly one line (each entry would
/// add a line) and no `+` after the mode.
fn no_acl_listed(printed: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(printed) else {
        return false;
    };
    let mut lines = text.lines();
    match (lines.next(), lines.next()) {
        (Some(first), None) => first
            .split_whitespace()
            .next()
            .is_some_and(|mode| !mode.contains('+')),
        _ => false,
    }
}

/// One WARN for the whole root when it holds preview folders: how many, that
/// some may belong to a gateway that is still running, and when they can be
/// deleted. It names no folder and no device: a ready-made command could be
/// stale, or reach another gateway's live preview. Nothing is deleted.
fn report_leftovers(root: &Root) {
    let folders = |dir: &std::path::Path| {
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
    let found: usize = folders(root.path())
        .map(|gateway| folders(&gateway).count())
        .sum();
    if found > 0 {
        tracing::warn!(
            root = %root.path().display(),
            folders = found,
            "preview folders are left under the preview root; some may belong to a gateway that is still running. They can be deleted once every gateway is stopped and the Mac has restarted"
        );
    }
}

/// The most of a tool's output kept. The attach prints a few lines; the
/// listing grows with every image attached on the machine (simulator
/// runtimes and disk images on a developer's Mac), so the cap is generous:
/// a listing past it is unknown, and previews would refuse.
const OUTPUT_MAX: u64 = 1 << 20;

/// How a tool step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ran {
    /// A zero exit, observed by the deadline.
    Ok,
    /// A nonzero exit, or the tool did not start.
    Failed,
    /// The deadline passed first: what the tool did is unknown.
    TimedOut,
}

/// How a detach ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Detached {
    /// The plain detach succeeded.
    Plain,
    /// The plain one failed or ran out of time; the forced one succeeded.
    Forced,
    /// Neither did; the image may still be attached.
    Failed,
    /// Nothing was mounted any more (the volume went away on its own), so
    /// there was nothing to detach.
    NotMounted,
}

/// An attached image in its preview directory. [`Image::detach`] ends it
/// (and can be called again after a failure); the shared teardown is what
/// calls it, never a drop.
#[derive(Debug)]
pub(crate) struct Image {
    dir: PreviewDir,
    home: PreviewHome,
    /// What our attach of our image file reported and mounted.
    attached: Attachment,
}

/// The two disks of one attach: the image's own whole disk, read from the
/// attach step's output (the one moment that binding is certain), which
/// detaches name and whose disappearance is teardown's evidence; and the
/// whole disk the volume at the home is mounted from, which only says
/// whether that volume is still mounted here.
#[derive(Clone, Debug)]
struct Attachment {
    image: ImageDisk,
    volume: PathBuf,
}

/// The image's size: the bound on what a preview can write, and the most a
/// mounted home may hold to be accepted as this image.
const IMAGE_BYTES: u64 = 1 << 30;

impl Image {
    /// Create and attach a fresh image in `dir`, after the free-space check.
    /// Any failure settles what was made (see [`settle`]): the directory is
    /// torn down only with evidence that nothing holds the image, and
    /// otherwise stays, named at WARN. Blocking: run it off the async
    /// workers.
    pub(crate) fn make(tool: &Hdiutil, dir: PreviewDir) -> Result<Self, Refusal> {
        match Self::attach_in(tool, &dir) {
            Ok((home, attached)) => Ok(Self {
                dir,
                home,
                attached,
            }),
            Err((refusal, what)) => {
                settle(tool, &dir, what);
                Err(refusal)
            }
        }
    }

    /// Create and attach; on failure, the refusal and what settling needs.
    fn attach_in(
        tool: &Hdiutil,
        dir: &PreviewDir,
    ) -> Result<(PreviewHome, Attachment), (Refusal, Settle)> {
        let plain = |refusal| (refusal, Settle::Unattached);
        // The tool acts on paths: each step runs only while the directory is
        // still the one made; a replaced one is never touched.
        let ours = || {
            if dir.still_ours() {
                Ok(())
            } else {
                Err(plain(Refusal::Step(
                    "the preview directory is no longer the one this gateway made".to_owned(),
                )))
            }
        };
        if !tool.program.is_file() {
            return Err(plain(Refusal::MissingTool("hdiutil")));
        }
        let image = dir.image_path();
        let mount = dir.mount_path();
        free_space(tool, dir).map_err(plain)?;
        ours()?;
        if create(tool, &image) != Ran::Ok {
            return Err(plain(Refusal::Step(
                "creating the preview home image".to_owned(),
            )));
        }
        dir.restrict_image().map_err(plain)?;
        dir.make_mount_point().map_err(plain)?;
        // Mode 0000 holds only without an ACL entry: refuse one that got
        // there, inherited or not, before anything is mounted on it.
        if !listed_without_acl(tool, &mount) {
            return Err(plain(Refusal::Step(
                "the preview home's mount point carries an access control list".to_owned(),
            )));
        }
        ours()?;
        dir.attaching();
        // From here on a failure may leave something mounted: settling reads
        // the binding again before it touches anything.
        let tried = |refusal| (refusal, Settle::Attached);
        let (attached, printed) = tool.run_output(
            &[
                "attach".as_ref(),
                "-nobrowse".as_ref(),
                "-noautoopen".as_ref(),
                "-owners".as_ref(),
                "on".as_ref(),
                "-mountpoint".as_ref(),
                mount.as_os_str(),
                image.as_os_str(),
            ],
            tool.attach,
        );
        if attached != Ran::Ok {
            return Err(tried(Refusal::Step(
                "attaching the preview home image".to_owned(),
            )));
        }
        // One read of what is mounted here serves every check below.
        let mounted = dir.mount();
        let home = PreviewHome::from_snapshot(dir, &mounted).map_err(tried)?;
        let Mount::Volume {
            disk: volume,
            bytes,
            apfs,
            ..
        } = mounted
        else {
            return Err(tried(Refusal::Step(
                "the preview home image is not mounted where it was attached".to_owned(),
            )));
        };
        let Some(disk) = ImageDisk::from_attach_output(&printed.bytes) else {
            return Err(tried(Refusal::Step(
                "the attach did not name the preview home image's disk".to_owned(),
            )));
        };
        // The system must list our image exactly once, mounted here, with the
        // disk our attach printed and the volume just sampled both on that
        // one entry.
        let listed = bound(tool, &image);
        let bound_here = listed
            .only_at(&mount)
            .is_some_and(|one| one.holds(disk.path(), Some(&volume)));
        if !bound_here {
            return Err(tried(Refusal::Step(
                "the system does not bind the mounted disk to the preview home image".to_owned(),
            )));
        }
        // Whatever is mounted there must be no larger than the image, so the
        // bound holds whoever mounted it.
        if apfs && bytes <= IMAGE_BYTES {
            Ok((
                home,
                Attachment {
                    image: disk,
                    volume,
                },
            ))
        } else {
            Err(tried(Refusal::Step(
                "the mounted preview home is not the 1 GiB image".to_owned(),
            )))
        }
    }

    /// The preview's home: the image's mount point.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(
            dead_code,
            reason = "only a real image reaches it: macOS rows, and the shared teardown later"
        )
    )]
    pub(crate) fn home(&self) -> &PreviewHome {
        &self.home
    }

    /// The image's own whole disk, as our attach reported it.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "only a real image reaches it: macOS rows")
    )]
    pub(crate) fn device(&self) -> &std::path::Path {
        self.attached.image.path()
    }

    /// Detach the image by its own disk (plain; forced only while our
    /// volume is still mounted at the home), also when the volume was
    /// unmounted from outside but the image's disk is still there. Once
    /// nothing is mounted at the home and the image's disk is gone, tear the
    /// directory down, so the image is unlinked only after its device is.
    /// [`Detached::Plain`], [`Detached::Forced`] or [`Detached::NotMounted`]
    /// only when the image is verified detached; [`Detached::Failed`]
    /// otherwise, and the call can be repeated. Blocking.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(
            dead_code,
            reason = "only a real image reaches it: macOS rows, and the shared teardown later"
        )
    )]
    pub(crate) fn detach(&self, tool: &Hdiutil) -> Detached {
        let Attachment { image, volume } = &self.attached;
        let detached = match self.dir.mount() {
            Mount::Volume { .. } => detach_disk(tool, &self.dir, image, Some(volume)),
            Mount::None if image.path().exists() => {
                detach_disk(tool, &self.dir, image, Some(volume))
            }
            Mount::None | Mount::Unreadable => Detached::NotMounted,
        };
        let Some(evidence) = gone(tool, &self.dir, image) else {
            tracing::warn!(dir = %self.dir.path().display(), disk = %image.path().display(), "a preview image may still be attached; left in place");
            return Detached::Failed;
        };
        finish(&self.dir, Some(evidence));
        if detached == Detached::Failed {
            Detached::NotMounted
        } else {
            detached
        }
    }
}

/// Create the 1 GiB sparse APFS image file at `image`.
fn create(tool: &Hdiutil, image: &std::path::Path) -> Ran {
    let size: [&std::ffi::OsStr; 4] = [
        "-size".as_ref(),
        "1g".as_ref(),
        "-type".as_ref(),
        "SPARSE".as_ref(),
    ];
    let fs: [&std::ffi::OsStr; 4] = [
        "-fs".as_ref(),
        "APFS".as_ref(),
        "-volname".as_ref(),
        "mcp-preview".as_ref(),
    ];
    let mut args: Vec<&std::ffi::OsStr> = vec!["create".as_ref(), "-quiet".as_ref()];
    args.extend(size);
    args.extend(fs);
    args.push(image.as_os_str());
    tool.run(&args, tool.create)
}

/// What a failed make leaves to settle.
#[derive(Clone, Copy, Debug)]
enum Settle {
    /// No attach was tried: the never-attached evidence decides.
    Unattached,
    /// An attach was tried and may have mounted something.
    Attached,
}

/// After a failed make. Before any attach, the never-attached evidence
/// decides. After one, a fresh binding is read: only when it lists our image
/// exactly once, mounted at our mount point, is that entry's disk detached,
/// plainly and never forced; teardown then follows only with evidence that
/// nothing holds the image. With no entry, several, or one mounted
/// elsewhere, nothing is touched and the directory is named at WARN.
fn settle(tool: &Hdiutil, dir: &PreviewDir, what: Settle) {
    let evidence = match what {
        Settle::Unattached => Unheld::never_attached(dir),
        Settle::Attached => {
            let listed = bound(tool, &dir.image_path());
            match listed.only_at(&dir.mount_path()) {
                Some(one) => {
                    let disk = ImageDisk::from_binding(one);
                    // The read that authorizes the detach is a fresh one,
                    // and it too must show our one entry at our mount point
                    // with this disk; the plain detach is the only one here.
                    let mount = dir.mount_path();
                    let authorized = dir.still_ours()
                        && bound(tool, &dir.image_path())
                            .only_at(&mount)
                            .is_some_and(|entry| entry.holds(disk.path(), None));
                    if authorized {
                        let _ = tool.run(
                            &[
                                "detach".as_ref(),
                                "-quiet".as_ref(),
                                disk.path().as_os_str(),
                            ],
                            tool.detach,
                        );
                    }
                    gone(tool, dir, &disk)
                }
                None => None,
            }
        }
    };
    finish(dir, evidence);
}

/// Evidence that nothing holds the image of `dir` whose disk is `disk`:
/// nothing mounted at the mount point, a fresh binding that lists the image
/// nowhere, and the disk's node gone.
fn gone(tool: &Hdiutil, dir: &PreviewDir, disk: &ImageDisk) -> Option<Unheld> {
    if dir.mount() != Mount::None {
        return None;
    }
    Unheld::device_gone(dir, disk, &bound(tool, &dir.image_path()))
}

/// Detach `disk`, plain under its deadline. Before each detach the
/// directory must still be the one made and a fresh binding must still tie
/// `disk` to our image path (the gap between that read and the detach is
/// the stated limit). The forced detach follows only with `volume`, while
/// that volume disk is mounted at this preview's own mount point; without
/// `volume` there is no forced detach.
fn detach_disk(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &ImageDisk,
    volume: Option<&std::path::Path>,
) -> Detached {
    let image = dir.image_path();
    // Plain: the listing names our image exactly once, with this disk.
    let tied = || {
        dir.still_ours()
            && bound(tool, &image)
                .sole()
                .is_some_and(|one| one.holds(disk.path(), None))
    };
    if !tied() {
        return Detached::Failed;
    }
    let plain = tool.run(
        &[
            "detach".as_ref(),
            "-quiet".as_ref(),
            disk.path().as_os_str(),
        ],
        tool.detach,
    );
    if plain == Ran::Ok {
        return Detached::Plain;
    }
    let Some(volume) = volume else {
        return Detached::Failed;
    };
    // Forced, as strict as the attach's check: that one entry is mounted at
    // our mount point and holds both this disk and our volume, which the
    // folder also still shows mounted there.
    let here = dir.mount_path();
    let still_here = dir.still_ours()
        && dir.mounted_here(volume)
        && bound(tool, &image)
            .only_at(&here)
            .is_some_and(|one| one.holds(disk.path(), Some(volume)));
    if !still_here {
        return Detached::Failed;
    }
    let forced = tool.run(
        &[
            "detach".as_ref(),
            "-quiet".as_ref(),
            "-force".as_ref(),
            disk.path().as_os_str(),
        ],
        tool.forced,
    );
    if forced == Ran::Ok {
        Detached::Forced
    } else {
        Detached::Failed
    }
}

/// Room kept free beside a new image, so one preview never fills the disk.
const RESERVE_BYTES: u64 = 2 << 30;

/// Refuse before anything is made when the volume holding the preview
/// folder has less room for this user than the image plus `tool.reserve`.
/// A best-effort check: nothing is reserved, so several previews started
/// at once can still fill the disk between them; each then ends in a
/// refusal or an image that fills early, never in damage.
fn free_space(tool: &Hdiutil, dir: &PreviewDir) -> Result<(), Refusal> {
    let stat = rustix::fs::statvfs(dir.path()).map_err(|e| {
        Refusal::Step(format!(
            "reading the free space for the preview home ({})",
            std::io::Error::from(e)
        ))
    })?;
    enough(stat.f_bavail.saturating_mul(stat.f_frsize), tool.reserve)
}

/// The free-space rule alone: `free` bytes must cover the image and
/// `reserve`.
fn enough(free: u64, reserve: u64) -> Result<(), Refusal> {
    let needed = IMAGE_BYTES.saturating_add(reserve);
    if free >= needed {
        Ok(())
    } else {
        Err(Refusal::Step(format!(
            "not enough free space for the preview home: {needed} bytes needed, {free} free"
        )))
    }
}

/// Tear `dir` down (one file, two empty directories) when there is evidence
/// that no device holds its image. Otherwise, or when a step cannot finish,
/// nothing more is removed and the folder is logged at WARN; the next
/// gateway run reports it again.
fn finish(dir: &PreviewDir, evidence: Option<Unheld>) {
    let shown = dir.path().display();
    match evidence.map(|proof| dir.teardown(&proof)) {
        None => {
            tracing::warn!(dir = %shown, "no proof the image is free; the preview folder stays");
        }
        Some(Err(left)) => {
            tracing::warn!(?left, dir = %shown, "teardown stopped; the preview folder stays");
        }
        Some(Ok(())) => {}
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_image_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_binding_tests.rs"]
mod binding_tests;
