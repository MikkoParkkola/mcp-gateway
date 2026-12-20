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

use super::home::{Left, Mount, PreviewDir, PreviewHome, Unheld};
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
}

impl Hdiutil {
    /// The system's tool with the design's deadlines: create and attach 30 s
    /// each (about 1.3 s together when measured), a plain detach 10 s, then a
    /// forced one 5 s.
    pub(crate) fn system() -> Self {
        Self {
            program: PathBuf::from("/usr/bin/hdiutil"),
            lead: Vec::new(),
            create: Duration::from_secs(30),
            attach: Duration::from_secs(30),
            detach: Duration::from_secs(10),
            forced: Duration::from_secs(5),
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

    /// [`Hdiutil::run`], keeping up to [`OUTPUT_MAX`] bytes of what the tool
    /// printed, read once it has exited (more than a pipe holds would stall
    /// the tool, which its deadline then ends).
    fn run_output(&self, args: &[&std::ffi::OsStr], deadline: Duration) -> (Ran, Vec<u8>) {
        use std::io::Read as _;
        let end = Instant::now() + deadline;
        let Ok(mut child) = Command::new(&self.program)
            .args(&self.lead)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return (Ran::Failed, Vec::new());
        };
        loop {
            let polled = child.try_wait();
            let left = end.saturating_duration_since(Instant::now());
            match polled {
                Ok(Some(status)) if !left.is_zero() => {
                    // The tool has exited, so what it printed is already in
                    // the pipe: read it without blocking, in case anything it
                    // started still holds the pipe open.
                    let mut printed = Vec::new();
                    if let Some(out) = child.stdout.take() {
                        let nonblocking =
                            rustix::fs::fcntl_setfl(&out, rustix::fs::OFlags::NONBLOCK);
                        if nonblocking.is_ok() {
                            let _ = out.take(OUTPUT_MAX).read_to_end(&mut printed);
                        }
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
                    return (Ran::TimedOut, Vec::new());
                }
            }
        }
    }
}

/// The most of a tool's output kept: the attach step prints a few lines.
const OUTPUT_MAX: u64 = 16 * 1024;

/// The image's own whole disk from what `hdiutil attach` printed for our
/// image: the first entry of the first line, when it is `/dev/diskN`.
pub(super) fn image_disk(printed: &[u8]) -> Option<PathBuf> {
    let first = printed.split(|&b| b == b'\n').next()?;
    let entry = std::str::from_utf8(first).ok()?.split_whitespace().next()?;
    let number = entry.strip_prefix("/dev/disk")?;
    (!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())).then(|| PathBuf::from(entry))
}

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
    image: PathBuf,
    volume: PathBuf,
}

/// The image's size: the bound on what a preview can write, and the most a
/// mounted home may hold to be accepted as this image.
const IMAGE_BYTES: u64 = 1 << 30;

impl Image {
    /// Create and attach a fresh image in `dir`. Any failure settles what was
    /// made: a volume mounted at the home is detached, and the directory is
    /// torn down only with evidence that no device holds the image (no
    /// attach was tried, or the volume's disk was seen gone). Without it,
    /// after an attach that failed, timed out or mounted nothing here, the
    /// image and directory stay, named at WARN, for the sweep. Blocking: run
    /// it off the async workers.
    pub(crate) fn make(tool: &Hdiutil, dir: PreviewDir) -> Result<Self, Refusal> {
        match Self::attach_in(tool, &dir) {
            Ok((home, attached)) => Ok(Self {
                dir,
                home,
                attached,
            }),
            Err((refusal, refused)) => {
                settle(tool, &dir, refused);
                Err(refusal)
            }
        }
    }

    /// Create and attach; on failure, the refusal and, only when this make
    /// itself saw a volume mounted here and refused it, what it saw.
    fn attach_in(
        tool: &Hdiutil,
        dir: &PreviewDir,
    ) -> Result<(PreviewHome, Attachment), (Refusal, Option<Refused>)> {
        let plain = |refusal| (refusal, None);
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
        ours()?;
        let created = tool.run(
            &[
                "create".as_ref(),
                "-quiet".as_ref(),
                "-size".as_ref(),
                "1g".as_ref(),
                "-type".as_ref(),
                "SPARSE".as_ref(),
                "-fs".as_ref(),
                "APFS".as_ref(),
                "-volname".as_ref(),
                "mcp-preview".as_ref(),
                image.as_os_str(),
            ],
            tool.create,
        );
        if created != Ran::Ok {
            return Err(plain(Refusal::Step(
                "creating the preview home image".to_owned(),
            )));
        }
        dir.restrict_image().map_err(plain)?;
        dir.make_mount_point().map_err(plain)?;
        ours()?;
        // From here on only the image's disk seen gone is evidence for
        // teardown; a failure without a volume confirmed here touches nothing.
        dir.attaching();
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
            return Err(plain(Refusal::Step(
                "attaching the preview home image".to_owned(),
            )));
        }
        let home = PreviewHome::mounted(dir).map_err(plain)?;
        let Mount::Volume {
            disk: volume,
            bytes,
            apfs,
            ..
        } = dir.mount()
        else {
            return Err(plain(Refusal::Step(
                "the preview home image is not mounted where it was attached".to_owned(),
            )));
        };
        let image_disk = image_disk(&printed);
        // Whatever is mounted there must be no larger than the image, so the
        // bound holds whoever mounted it; and the image's own disk must be
        // known, since detaches name it and its disappearance is the evidence.
        match image_disk {
            Some(image) if apfs && bytes <= IMAGE_BYTES => Ok((home, Attachment { image, volume })),
            image => Err((
                Refusal::Step(
                    "the mounted preview home is not the 1 GiB image, or its disk is unknown"
                        .to_owned(),
                ),
                Some(Refused { image, volume }),
            )),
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
        &self.attached.image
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
            Mount::Volume { .. } => detach_disk(tool, &self.dir, image, volume),
            Mount::None if image.exists() => detach_disk(tool, &self.dir, image, volume),
            Mount::None | Mount::Unreadable => Detached::NotMounted,
        };
        let evidence = if self.dir.mount() == Mount::None {
            Unheld::device_gone(&self.dir, image)
        } else {
            None
        };
        let Some(evidence) = evidence else {
            tracing::warn!(dir = %self.dir.path().display(), disk = %image.display(), "a preview image may still be attached; left for the sweep");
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

/// What a failed make itself saw mounted at the home and refused: the
/// image's disk when the attach output named it, and the volume's disk.
struct Refused {
    image: Option<PathBuf>,
    volume: PathBuf,
}

/// After a failed make. Only a volume this make confirmed mounted here and
/// refused is detached (by the image's disk when known); teardown follows
/// only with evidence that no device holds the image: no attach was ever
/// tried, or the image's disk was seen gone with nothing mounted. Any other
/// failure after the attach began (it failed, timed out or mounted nothing
/// here) touches nothing: everything stays, named at WARN, for the sweep.
fn settle(tool: &Hdiutil, dir: &PreviewDir, refused: Option<Refused>) {
    let evidence = match refused {
        None => Unheld::never_attached(dir),
        Some(Refused { image, volume }) => {
            detach_disk(tool, dir, image.as_deref().unwrap_or(&volume), &volume);
            match image {
                Some(image) if dir.mount() == Mount::None => Unheld::device_gone(dir, &image),
                _ => None,
            }
        }
    };
    finish(dir, evidence);
}

/// Detach `disk`, plain under its deadline, each run only while `dir` is
/// still the directory made. The forced detach follows only while `volume`
/// (this attach's volume disk) is mounted at this preview's own mount point:
/// a disk number reused by another image can at worst be cleanly detached
/// when idle, never torn down while busy.
fn detach_disk(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &std::path::Path,
    volume: &std::path::Path,
) -> Detached {
    if !dir.still_ours() {
        return Detached::Failed;
    }
    let plain = tool.run(
        &["detach".as_ref(), "-quiet".as_ref(), disk.as_os_str()],
        tool.detach,
    );
    if plain == Ran::Ok {
        return Detached::Plain;
    }
    if !dir.still_ours() || !dir.mounted_here(volume) {
        return Detached::Failed;
    }
    let forced = tool.run(
        &[
            "detach".as_ref(),
            "-quiet".as_ref(),
            "-force".as_ref(),
            disk.as_os_str(),
        ],
        tool.forced,
    );
    if forced == Ran::Ok {
        Detached::Forced
    } else {
        Detached::Failed
    }
}

/// Tear `dir` down (one file, two empty directories) when there is evidence
/// that no device holds its image; without evidence, or for what cannot go,
/// everything stays in place, named at WARN with its path, until the sweep.
fn finish(dir: &PreviewDir, evidence: Option<Unheld>) {
    let Some(evidence) = evidence else {
        tracing::warn!(left = ?Left::Image, dir = %dir.path().display(), "a preview image may still be attached; left in place for the sweep");
        return;
    };
    if let Err(left) = dir.teardown(&evidence) {
        tracing::warn!(?left, dir = %dir.path().display(), "a preview directory is left in place until the sweep");
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_image_tests.rs"]
mod tests;
