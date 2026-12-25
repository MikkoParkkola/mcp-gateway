// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A teardown detach through a fake tool: the same plain tries as every
//! other detach, inside the one plain budget. The fixtures are the parent
//! rows' own.

use std::path::PathBuf;
use std::time::Duration;

use super::super::super::home::{ImageDisk, PreviewDir};
use super::super::{Detached, Hdiutil, Plain, detach_disk, plain_tries};
use super::{calls, detaches, listing, logging, preview};

/// A preview whose image is still attached with no mount (unmounted from
/// outside), and a fake whose plain detach is refused `refused` times
/// before it succeeds.
fn unmounted_detach(refused: u32) -> (tempfile::TempDir, PreviewDir, Hdiutil, PathBuf) {
    let (temp, _root, dir) = preview();
    let attached = listing(&[(&dir.image_path(), "/dev/disk987654", None)]);
    let count = temp.path().join("count");
    let (mut tool, log) = logging(
        temp.path(),
        &attached,
        &format!(
            "if [ \"$1\" = detach ]; then echo x >> '{count}'\n\
               [ $(wc -l < '{count}') -gt {refused} ] && exit 0\n\
               echo 'hdiutil: detach failed - Resource busy' >&2; exit 16\n\
             fi\nexit 0",
            count = count.display()
        ),
    );
    // The teardown's own plain budget, shared by the tries.
    tool.detach = Duration::from_secs(10);
    dir.attaching();
    (temp, dir, tool, log)
}

#[test]
fn a_teardown_detach_refused_once_succeeds_on_a_later_plain_try() {
    let (_temp, dir, tool, log) = unmounted_detach(1);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let volume = PathBuf::from("/dev/disk9876540s1");
    let detached = detach_disk(&tool, &dir, &disk, Some(&volume));
    let tries = detaches(&log);
    assert_eq!(detached, Detached::Plain, "{:?}", calls(&log));
    assert_eq!(tries.len(), 2, "refused once, then free: {tries:?}");
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
}

#[test]
fn a_teardown_detach_refused_every_time_fails_after_three_plain_tries() {
    let (_temp, dir, tool, log) = unmounted_detach(99);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let volume = PathBuf::from("/dev/disk9876540s1");
    let started = std::time::Instant::now();
    let detached = detach_disk(&tool, &dir, &disk, Some(&volume));
    let elapsed = started.elapsed();
    let tries = detaches(&log);
    assert_eq!(detached, Detached::Failed, "{:?}", calls(&log));
    assert_eq!(tries.len(), 3, "three plain tries: {tries:?}");
    // Not mounted here: the forced detach is not ours to use.
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
    assert!(
        elapsed < Duration::from_secs(12),
        "the tries share the one plain budget: {elapsed:?}"
    );
    assert!(dir.image_path().is_file(), "the image stays");
}

/// Kills "a detach that never started counts as refused": only a refused
/// plain detach opens the way to the forced one, so a tool that is gone when
/// its plain detach is due must count as not tried. The listing that
/// authorizes the detach takes the tool away.
#[test]
fn a_plain_detach_that_cannot_start_is_not_a_refused_one() {
    let (temp, dir, mut tool, log) = unmounted_detach(99);
    let link = temp.path().join("tool");
    std::os::unix::fs::symlink("/bin/sh", &link).expect("the tool");
    let file = temp.path().join("vanishing.sh");
    std::fs::write(
        &file,
        format!(
            "[ \"$1\" = info ] && rm '{}'\nexec /bin/sh '{}' \"$@\"\n",
            link.display(),
            temp.path().join("fake.sh").display()
        ),
    )
    .expect("write the fake tool");
    tool.program = link;
    tool.lead = vec![file.into_os_string()];
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let until = std::time::Instant::now() + tool.detach;
    let (ended, _) = plain_tries(&tool, &dir, &disk, until);
    assert_eq!(calls(&log), ["info -plist"], "one listing, no detach");
    assert_eq!(ended, Plain::NotTried);
}
