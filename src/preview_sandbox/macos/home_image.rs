// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview home's disk image: a 1 GiB sparse APFS image the
//! gateway's user creates and attaches with `hdiutil` (no privileges), so the
//! image's size is the bound on what a preview can write. Every step is the
//! tool by its absolute path with fixed arguments, no shell, under its own
//! deadline, so a hung `hdiutil` cannot hold a preview open.

use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::home::{PreviewDir, PreviewHome};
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
    /// Detach whatever is mounted, then remove the directory if nothing is.
    Settle,
    /// The attach's outcome is unresolved (it timed out): touch nothing, so
    /// a late attach never meets a removed directory; the sweep reconciles
    /// it later.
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

/// An attached image in its preview directory. [`Image::detach`] ends it;
/// the shared teardown is what calls that, never a drop.
#[derive(Debug)]
pub(crate) struct Image {
    dir: PreviewDir,
    home: PreviewHome,
}

impl Image {
    /// Create and attach a fresh image in `dir`. Any failure settles what was
    /// made before it returns: an image found attached is detached, and the
    /// directory is torn down only when nothing is mounted in it; after an
    /// attach that timed out, or with the directory replaced, nothing is
    /// touched. What stays is left for the sweep. Blocking: run it off the
    /// async workers.
    pub(crate) fn make(tool: &Hdiutil, dir: PreviewDir) -> Result<Self, Refusal> {
        match Self::attach_in(tool, &dir) {
            Ok(home) => Ok(Self { dir, home }),
            Err((refusal, Leave::Settle)) => {
                settle(tool, &dir);
                Err(refusal)
            }
            Err((refusal, Leave::Keep)) => {
                tracing::warn!(dir = %dir.path().display(), %refusal, "a preview image's state is unresolved; left for the sweep");
                Err(refusal)
            }
        }
    }

    fn attach_in(tool: &Hdiutil, dir: &PreviewDir) -> Result<PreviewHome, (Refusal, Leave)> {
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
        let refused = || Refusal::Step("attaching the preview home image".to_owned());
        match attached {
            Ran::Ok => PreviewHome::mounted(dir).map_err(settle),
            Ran::Failed => Err(settle(refused())),
            Ran::TimedOut => Err((refused(), Leave::Keep)),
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

    /// Detach the image when it is mounted (plain, then forced past its
    /// deadline) and, once nothing is mounted there, tear the directory
    /// down. [`Detached::Plain`], [`Detached::Forced`] or
    /// [`Detached::NotMounted`] only when the mount is verified gone;
    /// [`Detached::Failed`] (the image and mount point stay for the sweep)
    /// when it is not. Blocking.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(
            dead_code,
            reason = "only a real image reaches it: macOS rows, and the shared teardown later"
        )
    )]
    pub(crate) fn detach(self, tool: &Hdiutil) -> Detached {
        let detached = if mounted(&self.dir) {
            detach_mount(tool, &self.dir)
        } else {
            Detached::NotMounted
        };
        if detached == Detached::Failed || mounted(&self.dir) {
            tracing::warn!(dir = %self.dir.path().display(), "a preview image stays attached; left for the sweep");
            return Detached::Failed;
        }
        finish(&self.dir);
        detached
    }
}

/// After a failed make: when the directory is still the one made, detach
/// whatever is mounted in it, then tear it down if nothing is mounted there
/// any more; otherwise touch nothing.
fn settle(tool: &Hdiutil, dir: &PreviewDir) {
    if mounted(dir) {
        detach_mount(tool, dir);
    }
    if mounted(dir) {
        tracing::warn!(dir = %dir.path().display(), "a preview image stays attached; left for the sweep");
    } else {
        finish(dir);
    }
}

/// A volume is mounted at `dir`'s mount point: it is on another device than
/// `dir`. A failed read counts as mounted, so nothing is removed on a guess.
fn mounted(dir: &PreviewDir) -> bool {
    match (
        std::fs::metadata(dir.path()),
        std::fs::symlink_metadata(dir.mount_path()),
    ) {
        (Ok(p), Ok(m)) => p.dev() != m.dev(),
        (Ok(_), Err(e)) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => true,
    }
}

/// The plain detach under its deadline, then the forced one under its own,
/// each run only while `dir` is still the directory made (the tool acts on
/// a path).
fn detach_mount(tool: &Hdiutil, dir: &PreviewDir) -> Detached {
    let mount = dir.mount_path();
    if !dir.still_ours() {
        return Detached::Failed;
    }
    let plain = tool.run(
        &["detach".as_ref(), "-quiet".as_ref(), mount.as_os_str()],
        tool.detach,
    );
    if plain == Ran::Ok {
        return Detached::Plain;
    }
    if !dir.still_ours() {
        return Detached::Failed;
    }
    let forced = tool.run(
        &[
            "detach".as_ref(),
            "-quiet".as_ref(),
            "-force".as_ref(),
            mount.as_os_str(),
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
