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

use super::home::{ImageDisk, Mount, PreviewDir, PreviewHome, Unheld};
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
    /// The gateway's locked lock file: every tool step gets a copy as its
    /// stdin, so a step orphaned by a gateway crash keeps the lock held
    /// until it ends, and no cleaner touches what it may still attach.
    /// None until the gateway's folder exists.
    pub(crate) hold: Option<std::sync::Arc<std::fs::File>>,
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
            hold: None,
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
        self.run_program(&self.program, args, Instant::now() + deadline, Output::Exit)
    }

    /// Run `program` (after `lead`) as [`Hdiutil::run`] does, until the
    /// absolute instant `end`, so callers sharing one deadline never lose
    /// time between computing a duration and starting the tool. The stream
    /// `output` names is drained without blocking at every poll while it
    /// runs and again when it exits, so a full pipe never stalls it; how
    /// long the last drain waits is `output`'s too. Up to [`tool_output::OUTPUT_MAX`]
    /// bytes are kept; more marks the output incomplete.
    fn run_program(
        &self,
        program: &std::path::Path,
        args: &[&std::ffi::OsStr],
        end: Instant,
        output: Output,
    ) -> (Ran, Printed) {
        let errors = output == Output::Errors;
        let pipe = |wanted: bool| {
            if wanted {
                Stdio::piped()
            } else {
                Stdio::null()
            }
        };
        // A copy of the gateway's lock that cannot be made is a step not run:
        // an orphaned step must never run without the lock.
        let stdin = match &self.hold {
            None => Stdio::null(),
            Some(lock) => match lock.try_clone() {
                Ok(copy) => Stdio::from(copy),
                Err(_) => return (Ran::NotStarted, Printed::default()),
            },
        };
        // A step whose deadline has passed is never started.
        if Instant::now() >= end {
            return (Ran::NotStarted, Printed::default());
        }
        let Ok(mut child) = Command::new(program)
            .args(&self.lead)
            .args(args)
            .stdin(stdin)
            .stdout(pipe(!errors))
            .stderr(pipe(errors))
            .spawn()
        else {
            return (Ran::NotStarted, Printed::default());
        };
        let mut out: Option<std::fs::File> = if errors {
            child
                .stderr
                .take()
                .map(|e| std::os::fd::OwnedFd::from(e).into())
        } else {
            child
                .stdout
                .take()
                .map(|o| std::os::fd::OwnedFd::from(o).into())
        };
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
                            if printed.closed || (drained && output != Output::End) {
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
                    // What was read before the deadline is kept (a tool may
                    // have said why it hangs), but it is never complete.
                    printed.complete = false;
                    return (Ran::TimedOut, printed);
                }
            }
        }
    }
}

#[path = "home_tool_output.rs"]
mod tool_output;
use tool_output::{Output, Printed, without_disk_names};

/// What the system lists for `image` now; `Unknown` unless the listing ran,
/// ended in time and printed a complete, well-formed plist.
fn bound(tool: &Hdiutil, image: &std::path::Path) -> Binding {
    bound_within(tool, image, Instant::now() + tool.info)
}

/// [`bound`] just after our attach of `image` succeeded: the listing can lack
/// it for a moment (measured on macOS 26.7.3), so a read that shows no entry
/// of ours, or cannot be trusted, is taken again until the listing's own
/// deadline. The first read with an entry of ours is the answer, right or not.
fn bound_after_attach(tool: &Hdiutil, image: &std::path::Path) -> Binding {
    let end = Instant::now() + tool.info;
    loop {
        let listed = bound_within(tool, image, end);
        let ours = !listed.none() && listed != Binding::Unknown;
        let left = end.saturating_duration_since(Instant::now());
        if ours || left.is_zero() {
            return listed;
        }
        std::thread::sleep(POLL.min(left));
    }
}

/// [`bound`], with the listing ending by the absolute instant `until` as
/// well as by its own deadline, for a caller with less time left.
fn bound_within(tool: &Hdiutil, image: &std::path::Path, until: Instant) -> Binding {
    listing(tool, until).map_or(Binding::Unknown, |printed| binding(&printed, image))
}

/// The whole output of one `hdiutil info -plist` by `until` (and never past
/// the listing's own deadline), or None. Evidence: the pipe must reach its
/// end within that time, not merely run empty.
fn listing(tool: &Hdiutil, until: Instant) -> Option<Vec<u8>> {
    let (ran, printed) = tool.run_program(
        &tool.program,
        &["info".as_ref(), "-plist".as_ref()],
        until.min(Instant::now() + tool.info),
        Output::End,
    );
    (ran == Ran::Ok && printed.complete && printed.closed).then_some(printed.bytes)
}

/// One plain detach of `disk`, ending by the absolute instant `until`: how
/// it ran, and `hdiutil`'s own words on its error stream (kept on a timeout
/// too) with every disk name taken out, since a disk number can be reused
/// and the words reach the user. Each caller authorizes the detach first.
fn plain_detach(tool: &Hdiutil, disk: &ImageDisk, until: Instant) -> (Ran, String) {
    let args: [&std::ffi::OsStr; 3] = [
        "detach".as_ref(),
        "-quiet".as_ref(),
        disk.path().as_os_str(),
    ];
    let (ran, errors) = tool.run_program(&tool.program, &args, until, Output::Errors);
    (
        ran,
        without_disk_names(&String::from_utf8_lossy(&errors.bytes)),
    )
}

#[path = "home_root_acl.rs"]
pub(crate) mod root_acl;

/// Each gateway run's own folder, and clearing what dead runs left.
#[path = "home_leftovers.rs"]
pub(crate) mod leftovers;
use root_acl::listed_without_acl;
#[cfg(test)]
use root_acl::no_acl_listed;

/// How a tool step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ran {
    /// A zero exit, observed by the deadline.
    Ok,
    /// The tool never ran: it could not be started, its copy of the lock
    /// could not be made, or the deadline had already passed.
    NotStarted,
    /// A nonzero exit.
    Failed,
    /// The deadline passed while it ran: what the tool did is unknown.
    TimedOut,
}

/// How a detach ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Detached {
    /// The plain detach succeeded.
    Plain,
    /// The plain one failed or ran out of time; the forced one succeeded, or
    /// a plain one after it finished what it left.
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
            let refusal = Refusal::Step("creating the preview home image".to_owned());
            return Err((refusal, Settle::Created));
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
        let bound_here = bound_after_attach(tool, &image)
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
        let (detached, said) = match self.dir.mount() {
            Mount::Volume { .. } => detach_disk(tool, &self.dir, image, Some(volume)),
            Mount::None if image.path().exists() => {
                detach_disk(tool, &self.dir, image, Some(volume))
            }
            Mount::None | Mount::Unreadable => (Detached::NotMounted, None),
        };
        let evidence = match gone(tool, &self.dir, image, Instant::now() + tool.info) {
            Ok(evidence) => evidence,
            Err(held) => {
                // No disk number: one can be reused.
                tracing::warn!(dir = %self.dir.path().display(), image = %self.dir.image_path().display(), held, hdiutil = %said.as_deref().unwrap_or(""), "a preview image may still be attached; find its current disk with hdiutil info before removing its folder");
                return Detached::Failed;
            }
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

/// How often a failed make's cleanup tries its plain detach, and the pause
/// between tries: a volume mounted a moment ago can still be busy.
const PLAIN_TRIES: u32 = 3;
const PLAIN_PAUSE: Duration = Duration::from_secs(1);

/// What a failed make leaves to settle.
#[derive(Clone, Copy, Debug)]
enum Settle {
    /// No attach was tried: the never-attached evidence decides.
    Unattached,
    /// The create failed. `hdiutil` attaches the image itself to format it,
    /// and can remove the file and leave the disk attached ("Resource busy",
    /// macOS 26.7.3: 8 of 8 failed creates).
    Created,
    /// An attach was tried and may have mounted something.
    Attached,
}

/// After a failed make. Before any attach, the never-attached evidence
/// decides. After one, a fresh binding is read: only when it lists our image
/// exactly once, mounted at our mount point, is that entry's disk detached,
/// plainly and never forced; teardown then follows only with evidence that
/// nothing holds the image. A failed create is settled the same way, and a
/// complete read that lists the image nowhere is its evidence. Otherwise,
/// with no entry, several, or one mounted elsewhere, nothing is touched and
/// the directory is named at WARN.
fn settle(tool: &Hdiutil, dir: &PreviewDir, what: Settle) {
    let evidence = match what {
        Settle::Unattached => Unheld::never_attached(dir),
        Settle::Created | Settle::Attached => {
            let listed = bound(tool, &dir.image_path());
            match listed.ours_here_or_unmounted(&dir.mount_path()) {
                Some(one) => {
                    let disk = ImageDisk::from_binding(one);
                    let (_, refused) = plain_tries(tool, dir, &disk, Instant::now() + tool.detach);
                    let evidence = gone(tool, dir, &disk, Instant::now() + tool.info);
                    if let Err(held) = &evidence {
                        // No disk number: one can be reused, and a user who
                        // detached by it could detach something else.
                        tracing::warn!(
                            image = %dir.image_path().display(),
                            mount = %dir.mount_path().display(),
                            held,
                            hdiutil = %refused.as_deref().unwrap_or(""),
                            "a refused preview home image may still be attached; find its current disk with hdiutil info and detach that before removing its folder"
                        );
                    }
                    evidence.ok()
                }
                None if matches!(what, Settle::Created) => Unheld::nothing_held(dir, &listed),
                None => None,
            }
        }
    };
    finish(dir, evidence);
}

/// How the plain tries ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plain {
    /// No plain detach ran: no fresh read authorized one in time, or none
    /// could be started.
    NotTried,
    /// At least one ran, and none succeeded.
    Refused,
    /// One succeeded.
    Detached,
}

/// Up to [`PLAIN_TRIES`] plain detaches of `disk`, a volume mounted a moment
/// ago can still be busy. Each try is authorized by a fresh read that must
/// show our one entry at our mount point with this disk. A read that cannot
/// be trusted says nothing about ours, so it is taken again after the pause;
/// one that can, and does not show it, ends the tries. Every read and detach
/// ends by the one absolute deadline, so the waits stay within it.
/// `hdiutil`'s last non-empty words over the tries, kept even when a later
/// try succeeds: only the teardown's evidence confirms the image gone, and
/// until then they are what the user is told.
fn plain_tries(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &ImageDisk,
    until: Instant,
) -> (Plain, Option<String>) {
    let mount = dir.mount_path();
    // One absolute deadline for every read and detach of the tries, checked
    // before each command starts and handed to it as is; a caller with less
    // time left (the leftover cleaner) cuts it to `until`.
    let end = until.min(Instant::now() + tool.detach);
    let past = || Instant::now() >= end;
    let pause =
        || std::thread::sleep(PLAIN_PAUSE.min(end.saturating_duration_since(Instant::now())));
    let mut said: Option<String> = None;
    let mut ended = Plain::NotTried;
    let mut tries = 0;
    while !past() && dir.still_ours() {
        let listed = bound_within(tool, &dir.image_path(), end);
        if listed == Binding::Unknown {
            pause();
            continue;
        }
        let authorized = listed
            .ours_here_or_unmounted(&mount)
            .is_some_and(|entry| entry.holds(disk.path(), None));
        if !authorized || past() {
            break;
        }
        let (ran, words) = plain_detach(tool, disk, end);
        if !words.is_empty() || said.is_none() {
            said = Some(words);
        }
        if ran == Ran::Ok {
            ended = Plain::Detached;
            break;
        }
        if ran != Ran::NotStarted {
            ended = Plain::Refused;
        }
        tries += 1;
        if tries == PLAIN_TRIES {
            break;
        }
        pause();
    }
    (ended, said.filter(|words| !words.is_empty()))
}

/// The evidence a teardown needs after a detach.
#[path = "home_gone.rs"]
mod gone_evidence;
use gone_evidence::gone;

/// Detach `disk`: up to [`PLAIN_TRIES`] plain detaches inside the one plain
/// budget ([`plain_tries`]). Before each, the directory must still be the
/// one made and a fresh binding must still tie `disk` to our image path
/// (the gap between that read and the detach is the stated limit). The
/// forced detach follows only after at least one plain detach was tried and
/// refused, and only with `volume`, while that volume disk is
/// mounted at this preview's own mount point; without `volume` there is no
/// forced detach. Also `hdiutil`'s last words over all the plain tries.
fn detach_disk(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &ImageDisk,
    volume: Option<&std::path::Path>,
) -> (Detached, Option<String>) {
    let image = dir.image_path();
    // Plain: the same tries as every other detach, each after a fresh read
    // that must still show our image's one entry at our mount point (or
    // attached with no mount) holding this disk, all inside the one plain
    // budget, so the forced try below keeps its own time. It never comes
    // first: with no plain detach tried, the image is left for a later call.
    let (ended, mut said) = plain_tries(tool, dir, disk, Instant::now() + tool.detach);
    match ended {
        Plain::Detached => return (Detached::Plain, said),
        Plain::NotTried => return (Detached::Failed, said),
        Plain::Refused => {}
    }
    let Some(volume) = volume else {
        return (Detached::Failed, said);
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
        return (Detached::Failed, said);
    }
    let end = Instant::now() + tool.forced;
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
        return (Detached::Forced, said);
    }
    // A refused forced detach can have unmounted the volume and left its
    // disk busy for a few seconds (measured on macOS 26.7.3 under load). The
    // plain tries then finish it, each behind its own fresh read, for as long
    // as the forced detach's own time lasts, with the same pause between two
    // rounds of tries; force is never used again. A read that authorized none
    // ends nothing either: the next one may.
    loop {
        let (ended, words) = plain_tries(tool, dir, disk, end);
        said = words.or(said);
        let left = end.saturating_duration_since(Instant::now());
        if ended == Plain::Detached {
            return (Detached::Forced, said);
        }
        if left.is_zero() {
            return (Detached::Failed, said);
        }
        std::thread::sleep(PLAIN_PAUSE.min(left));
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

/// The real-`hdiutil` rows run one at a time, in every file that has them:
/// parallel attaches and detaches contend in the disk-image system, and a
/// busy plain detach would make a row's outcome depend on its neighbours.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn real_tool_rows() -> std::sync::MutexGuard<'static, ()> {
    static REAL_TOOL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    REAL_TOOL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_image_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_binding_tests.rs"]
mod binding_tests;
