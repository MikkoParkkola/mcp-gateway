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

use super::home::{Left, Mount, PreviewDir, PreviewHome};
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
    /// own, so the caller never waits past the deadline. Its output goes
    /// nowhere: what failed is named by the step, never by the tool's text.
    fn run(&self, args: &[&std::ffi::OsStr], deadline: Duration) -> Ran {
        let end = Instant::now() + deadline;
        let Ok(mut child) = Command::new(&self.program)
            .args(&self.lead)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Ran::Failed;
        };
        loop {
            let polled = child.try_wait();
            let left = end.saturating_duration_since(Instant::now());
            match polled {
                Ok(Some(status)) if !left.is_zero() && status.success() => return Ran::Ok,
                Ok(Some(_)) if !left.is_zero() => return Ran::Failed,
                Ok(None) if !left.is_zero() => std::thread::sleep(POLL.min(left)),
                _ => {
                    let _ = child.kill();
                    std::thread::spawn(move || child.wait());
                    return Ran::TimedOut;
                }
            }
        }
    }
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

/// What a failed make leaves behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leave {
    /// Detach whatever is mounted, then remove the directory if nothing is
    /// (a failure before any attach, or a mounted volume refused).
    Settle,
    /// An attach was tried and not confirmed by a mount here (it failed,
    /// timed out, or exited 0 with nothing mounted), or the directory was
    /// replaced: touch nothing, since the image may still be attached; the
    /// sweep reconciles it later.
    Keep,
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
    /// The whole disk the volume was mounted from at attach.
    disk: PathBuf,
}

/// The image's size: the bound on what a preview can write, and the most a
/// mounted home may hold to be accepted as this image.
const IMAGE_BYTES: u64 = 1 << 30;

impl Image {
    /// Create and attach a fresh image in `dir`. A failure before the attach
    /// settles what was made (the directory is torn down); a mounted volume
    /// that is refused is detached first. After an attach not confirmed by a
    /// mount here, or with the directory replaced, nothing is touched: the
    /// image and directory stay, named at WARN, for the sweep. Blocking: run
    /// it off the async workers.
    pub(crate) fn make(tool: &Hdiutil, dir: PreviewDir) -> Result<Self, Refusal> {
        match Self::attach_in(tool, &dir) {
            Ok((home, disk)) => Ok(Self { dir, home, disk }),
            Err((refusal, Leave::Settle)) => {
                settle(tool, &dir);
                Err(refusal)
            }
            Err((refusal, Leave::Keep)) => {
                tracing::warn!(left = ?Left::Image, dir = %dir.path().display(), %refusal, "a preview image may still be attached; left in place for the sweep");
                Err(refusal)
            }
        }
    }

    fn attach_in(
        tool: &Hdiutil,
        dir: &PreviewDir,
    ) -> Result<(PreviewHome, PathBuf), (Refusal, Leave)> {
        let settle = |refusal| (refusal, Leave::Settle);
        // The tool acts on paths: each step runs only while the directory is
        // still the one made; a replaced one is never touched.
        let ours = || {
            if dir.still_ours() {
                Ok(())
            } else {
                Err((
                    Refusal::Step(
                        "the preview directory is no longer the one this gateway made".to_owned(),
                    ),
                    Leave::Keep,
                ))
            }
        };
        if !tool.program.is_file() {
            return Err(settle(Refusal::MissingTool("hdiutil")));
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
            return Err(settle(Refusal::Step(
                "creating the preview home image".to_owned(),
            )));
        }
        dir.restrict_image().map_err(settle)?;
        dir.make_mount_point().map_err(settle)?;
        ours()?;
        let attached = tool.run(
            &[
                "attach".as_ref(),
                "-quiet".as_ref(),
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
        // Any attach not confirmed by a mount here (failed, timed out, or an
        // exit 0 with nothing mounted) may have left the image attached
        // somewhere: nothing is unlinked or removed; the sweep reconciles.
        let refused = || Refusal::Step("attaching the preview home image".to_owned());
        match attached {
            Ran::Ok => {}
            Ran::Failed | Ran::TimedOut => return Err((refused(), Leave::Keep)),
        }
        let home = PreviewHome::mounted(dir).map_err(|refusal| (refusal, Leave::Keep))?;
        // Whatever is mounted there must be no larger than the image, so the
        // bound holds whoever mounted it; its disk is what a detach names.
        match dir.mount() {
            Mount::Volume {
                disk,
                bytes,
                apfs: true,
                ..
            } if bytes <= IMAGE_BYTES => Ok((home, disk)),
            _ => Err(settle(Refusal::Step(
                "the mounted preview home is not the 1 GiB image".to_owned(),
            ))),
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

    /// The whole disk the volume was mounted from at attach.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "only a real image reaches it: macOS rows")
    )]
    pub(crate) fn device(&self) -> &std::path::Path {
        &self.disk
    }

    /// Detach the image by its disk (plain, then forced past its deadline):
    /// the disk mounted at the home, or, when the volume was unmounted from
    /// outside but its recorded disk is still attached, that recorded disk.
    /// Once nothing is mounted there and the recorded disk is gone, tear the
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
        let detached = match self.dir.mount() {
            Mount::Volume { disk, .. } => detach_disk(tool, &self.dir, &disk),
            Mount::None if self.disk.exists() => detach_disk(tool, &self.dir, &self.disk),
            Mount::None | Mount::Unreadable => Detached::NotMounted,
        };
        let gone = self.dir.mount() == Mount::None && !self.disk.exists();
        if !gone {
            tracing::warn!(dir = %self.dir.path().display(), disk = %self.disk.display(), "a preview image may still be attached; left for the sweep");
            return Detached::Failed;
        }
        finish(&self.dir);
        if detached == Detached::Failed {
            Detached::NotMounted
        } else {
            detached
        }
    }
}

/// After a failed make: when the directory is still the one made, detach
/// whatever volume is mounted in it, then tear it down if nothing is
/// mounted there any more; otherwise touch nothing.
fn settle(tool: &Hdiutil, dir: &PreviewDir) {
    if let Mount::Volume { disk, .. } = dir.mount() {
        detach_disk(tool, dir, &disk);
    }
    if dir.mount() == Mount::None {
        finish(dir);
    } else {
        tracing::warn!(dir = %dir.path().display(), "a preview image stays attached; left for the sweep");
    }
}

/// Detach `disk`, plain under its deadline, each run only while `dir` is
/// still the directory made. The forced detach follows only while `disk` is
/// mounted at this preview's own mount point: a disk number reused by
/// another image can at worst be cleanly detached when idle, never torn
/// down while busy.
fn detach_disk(tool: &Hdiutil, dir: &PreviewDir, disk: &std::path::Path) -> Detached {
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
    if !dir.still_ours() || !dir.mounted_here(disk) {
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

/// Tear `dir` down (one file, two empty directories); what cannot go stays
/// in place, named at WARN with its path, until the sweep.
fn finish(dir: &PreviewDir) {
    if let Err(left) = dir.teardown() {
        tracing::warn!(?left, dir = %dir.path().display(), "a preview directory is left in place until the sweep");
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_image_tests.rs"]
mod tests;
