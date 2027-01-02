// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Making a preview's home image, and settling what a failed make left.

use std::time::Instant;

use super::super::home::{ImageDisk, PreviewDir, Unheld};
use super::{
    Hdiutil, Image, Output, Ran, finish, gone, listed_by, plain_tries, without_disk_names,
};
use crate::preview_sandbox::Refusal;

/// The step a refused create is told as.
const CREATING: &str = "creating the preview home image";
/// What `hdiutil` prints when the disk-image system is busy.
const BUSY: &str = "Resource busy";

/// The home image for the preview `name`, in the folder `place` makes for a
/// name. A create that `hdiutil` refused as busy is tried once more, in a
/// folder of its own: only when the first folder is gone, which takes proof
/// that nothing holds its image, and while the home is still `wanted`.
/// Blocking.
pub(crate) fn make_home(
    tool: &Hdiutil,
    name: &str,
    place: impl Fn(&str) -> Result<PreviewDir, Refusal>,
    wanted: impl Fn() -> bool,
) -> Result<Image, Refusal> {
    let began = Instant::now();
    let dir = place(name)?;
    let first = dir.path().to_path_buf();
    let refusal = match Image::make(tool, dir) {
        Ok(image) => return Ok(image),
        Err(refusal) => refusal,
    };
    if !refused_busy(&refusal) || !matches!(first.try_exists(), Ok(false)) {
        return Err(refusal);
    }
    // Asked on both sides of the pause: no wait for a home nobody wants.
    if wanted() {
        std::thread::sleep(tool.pause);
    }
    if !wanted() {
        return Err(refusal);
    }
    let seconds = began.elapsed().as_secs_f32();
    tracing::warn!(attempt = 1, seconds, refusal = %refusal, "a preview's home image was refused as busy; making it once more");
    match Image::make(tool, place(&format!("{name}-2"))?) {
        Err(Refusal::Step(step)) if step.starts_with(CREATING) => {
            Err(Refusal::Step(format!("{step}, on try 2")))
        }
        made => made,
    }
}

/// Whether `refusal` is a create that `hdiutil` refused as busy.
fn refused_busy(refusal: &Refusal) -> bool {
    matches!(refusal, Refusal::Step(step) if step.starts_with(CREATING) && step.contains(BUSY))
}

/// Create the 1 GiB sparse APFS image file at `image`. When that fails: the
/// step and `hdiutil`'s own last line, or its exit and its seconds when it
/// called itself busy or printed nothing; both when our limit or a signal
/// ended it. Never with `-quiet`, which would keep the reason back.
pub(super) fn create(tool: &Hdiutil, image: &std::path::Path) -> Result<(), String> {
    let kind = "create -size 1g -type SPARSE -fs APFS -volname mcp-preview";
    let mut args: Vec<&std::ffi::OsStr> = kind.split(' ').map(std::ffi::OsStr::new).collect();
    args.push(image.as_os_str());
    let began = Instant::now();
    let end = began + tool.create;
    let (ran, errors) = tool.run_program(&tool.program, &args, end, Output::Errors);
    if ran == Ran::Ok {
        return Ok(());
    }
    let ended = ran.outcome_text(began);
    let words = String::from_utf8_lossy(&errors.bytes);
    // The log alone gets all of them.
    let logged = without_disk_names(&words);
    tracing::info!(%ended, hdiutil = %logged, "creating a preview's home image failed");
    if words.contains(BUSY) {
        return Err(format!("{CREATING} ({BUSY}, {ended})"));
    }
    let reason = errors.reason();
    // Ended by our limit or a signal: its last line can be a mere warning.
    let cut = ran == Ran::TimedOut || matches!(ran, Ran::Failed(s) if s.code().is_none());
    if reason.is_empty() {
        Err(format!("{CREATING} ({ended})"))
    } else if cut {
        Err(format!("{CREATING}{reason}, {ended}"))
    } else {
        Err(format!("{CREATING}{reason}"))
    }
}

/// What a failed make leaves to settle.
#[derive(Clone, Copy, Debug)]
pub(super) enum Settle {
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
/// exactly once, at our mount point or attached with no mount, is that entry's
/// disk detached, plainly and never forced; teardown then follows only with
/// evidence that nothing holds the image. After a failed create, reads that
/// keep listing the image nowhere ([`listed_by`]) are evidence too. Otherwise
/// nothing is touched and the directory is named at WARN.
pub(super) fn settle(tool: &Hdiutil, dir: &PreviewDir, what: Settle) {
    let evidence = match what {
        Settle::Unattached => Unheld::never_attached(dir),
        Settle::Created | Settle::Attached => {
            let settled = Instant::now() + tool.info * u32::from(matches!(what, Settle::Created));
            let listed = listed_by(tool, &dir.image_path(), settled, settled + tool.info);
            match listed.ours_here_or_unmounted(&dir.mount_path()) {
                Some(one) => {
                    let disk = ImageDisk::from_binding(one);
                    let until = Instant::now() + tool.detach;
                    let (ended, refused) = plain_tries(tool, dir, &disk, None, until);
                    let evidence = gone(tool, dir, &disk, ended, Instant::now() + tool.info);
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
