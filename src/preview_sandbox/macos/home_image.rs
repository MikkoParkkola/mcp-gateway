// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview home's disk image: a 1 GiB sparse APFS image the
//! gateway's user creates and attaches with `hdiutil` (no privileges), so the
//! image's size is the bound on what a preview can write. Every step is the
//! tool by its absolute path with fixed arguments, no shell, under its own
//! deadline, so a hung `hdiutil` cannot hold a preview open.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::home::{PreviewDir, PreviewHome};
use crate::preview_sandbox::Refusal;

/// The image file's name inside its preview directory.
const IMAGE_NAME: &str = "home.sparseimage";

/// The mount point's name inside its preview directory: the preview's home.
pub(super) const MOUNT_NAME: &str = "home";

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

    /// Run the tool with `args` until it exits or `deadline` passes; true
    /// only for a zero exit observed by the deadline. Past it the tool is
    /// killed and reaped on a thread of its own, so the caller never waits
    /// past the deadline. Its output goes nowhere: what failed is named by
    /// the step, never by the tool's text.
    fn run(&self, args: &[&std::ffi::OsStr], deadline: Duration) -> bool {
        let Ok(mut child) = Command::new(&self.program)
            .args(&self.lead)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let end = Instant::now() + deadline;
        loop {
            let polled = child.try_wait();
            let in_time = Instant::now() <= end;
            match polled {
                Ok(Some(status)) => return in_time && status.success(),
                Ok(None) if in_time => std::thread::sleep(POLL),
                _ => {
                    let _ = child.kill();
                    std::thread::spawn(move || child.wait());
                    return false;
                }
            }
        }
    }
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
    /// directory is removed only when nothing is mounted in it (otherwise it
    /// stays for the sweep). Blocking: run it off the async workers.
    pub(crate) fn make(tool: &Hdiutil, dir: PreviewDir) -> Result<Self, Refusal> {
        match Self::attach_in(tool, &dir) {
            Ok(home) => Ok(Self { dir, home }),
            Err(refusal) => {
                settle(tool, &dir);
                Err(refusal)
            }
        }
    }

    fn attach_in(tool: &Hdiutil, dir: &PreviewDir) -> Result<PreviewHome, Refusal> {
        if !tool.program.is_file() {
            return Err(Refusal::MissingTool("hdiutil"));
        }
        let image = dir.path().join(IMAGE_NAME);
        let mount = dir.path().join(MOUNT_NAME);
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
        if !created {
            return Err(Refusal::Step("creating the preview home image".to_owned()));
        }
        std::fs::create_dir(&mount)
            .map_err(|e| Refusal::Step(format!("making the preview home's mount point ({e})")))?;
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
        if !attached {
            return Err(Refusal::Step("attaching the preview home image".to_owned()));
        }
        PreviewHome::mounted(dir, &mount)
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

    /// Detach the image (plain, then forced past its deadline) and, when it
    /// is detached, remove its directory; a failed detach leaves the
    /// directory for the sweep. Blocking.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(
            dead_code,
            reason = "only a real image reaches it: macOS rows, and the shared teardown later"
        )
    )]
    pub(crate) fn detach(self, tool: &Hdiutil) -> Detached {
        let detached = detach_mount(tool, self.home.path());
        if detached != Detached::Failed {
            remove(self.dir.path());
        }
        detached
    }
}

/// After a failed make: detach whatever is mounted in the directory (an
/// attach that completed late included), then remove the directory if
/// nothing is mounted in it any more.
fn settle(tool: &Hdiutil, dir: &PreviewDir) {
    if unmount(tool, dir.path()) {
        remove(dir.path());
    } else {
        tracing::warn!(dir = %dir.path().display(), "a preview image stays attached; left for the sweep");
    }
}

/// Make sure nothing is mounted at the home inside `preview_dir`, detaching
/// it when something is; true when nothing is mounted there afterwards.
pub(super) fn unmount(tool: &Hdiutil, preview_dir: &Path) -> bool {
    let mount = preview_dir.join(MOUNT_NAME);
    if mounted(preview_dir, &mount) {
        detach_mount(tool, &mount);
    }
    !mounted(preview_dir, &mount)
}

/// A volume is mounted at `mount`: it is on another device than `parent`.
/// A failed read counts as mounted, so nothing is removed on a guess.
pub(super) fn mounted(parent: &Path, mount: &Path) -> bool {
    match (std::fs::metadata(parent), std::fs::symlink_metadata(mount)) {
        (Ok(p), Ok(m)) => p.dev() != m.dev(),
        (Ok(_), Err(e)) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => true,
    }
}

/// The plain detach under its deadline, then the forced one under its own.
/// The sweep uses it for a dead gateway's mounts.
pub(super) fn detach_mount(tool: &Hdiutil, mount: &Path) -> Detached {
    if tool.run(
        &["detach".as_ref(), "-quiet".as_ref(), mount.as_os_str()],
        tool.detach,
    ) {
        return Detached::Plain;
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
    if forced {
        Detached::Forced
    } else {
        Detached::Failed
    }
}

/// Remove a preview directory and what is in it; a failure is logged, not
/// fatal, since the directory is the gateway's own and a later sweep retries.
fn remove(dir: &Path) {
    if let Err(error) = std::fs::remove_dir_all(dir) {
        tracing::warn!(%error, dir = %dir.display(), "could not remove a preview directory");
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_image_tests.rs"]
mod tests;
