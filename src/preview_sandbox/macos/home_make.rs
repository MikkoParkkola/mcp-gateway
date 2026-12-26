// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Making a preview's home image, and settling what a failed make left.

use std::time::Instant;

use super::super::home::{ImageDisk, PreviewDir, Unheld};
use super::{Hdiutil, Image, Ran, finish, gone, listed_by, plain_tries};
use crate::preview_sandbox::Refusal;

/// The home image for the preview `name`, in the folder `place` makes for a
/// name. Blocking.
pub(crate) fn make_home(
    tool: &Hdiutil,
    name: &str,
    place: impl Fn(&str) -> Result<PreviewDir, Refusal>,
    _wanted: impl Fn() -> bool,
) -> Result<Image, Refusal> {
    Image::make(tool, place(name)?)
}

/// Create the 1 GiB sparse APFS image file at `image`.
pub(super) fn create(tool: &Hdiutil, image: &std::path::Path) -> Ran {
    let kind = "create -quiet -size 1g -type SPARSE -fs APFS -volname mcp-preview";
    let mut args: Vec<&std::ffi::OsStr> = kind.split(' ').map(std::ffi::OsStr::new).collect();
    args.push(image.as_os_str());
    tool.run(&args, tool.create)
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
