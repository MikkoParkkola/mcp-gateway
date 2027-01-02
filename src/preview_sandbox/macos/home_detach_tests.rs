// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A teardown detach through a fake tool: the same plain tries as every
//! other detach, inside the one plain budget. The fixtures are the parent
//! rows' own.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::super::super::home::{ImageDisk, PreviewDir};
use super::super::{
    Binding, Detached, Hdiutil, Plain, bound, detach_disk, gone, listed_by, plain_tries,
    worth_another_read,
};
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
    let (detached, _) = detach_disk(&tool, &dir, &disk, Some(&volume));
    let tries = detaches(&log);
    assert_eq!(detached, Detached::Plain, "{:?}", calls(&log));
    assert_eq!(tries.len(), 2, "refused once, then free: {tries:?}");
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
}

#[test]
fn a_teardown_detach_refused_every_time_fails_once_its_budget_is_used_up() {
    let (_temp, dir, mut tool, log) = unmounted_detach(999);
    tool.detach = Duration::from_secs(4);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let volume = PathBuf::from("/dev/disk9876540s1");
    let started = std::time::Instant::now();
    let (detached, _) = detach_disk(&tool, &dir, &disk, Some(&volume));
    let elapsed = started.elapsed();
    let tries = detaches(&log);
    assert_eq!(detached, Detached::Failed, "{:?}", calls(&log));
    assert!(tries.len() > 3, "tries for as long as it lasts: {tries:?}");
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
    let (ended, _) = plain_tries(&tool, &dir, &disk, None, until);
    assert_eq!(calls(&log), ["info -plist"], "one listing, no detach");
    assert_eq!(ended, Plain::NotTried);
}

/// A preview and a fake whose `create` fails as `hdiutil` was measured to
/// (macOS 26.7.3, 8 of 8 failed creates): "Resource busy", no image file, and
/// the image it attached to format is still listed. `detach` is the detach
/// step's shell text; `$LISTING` is the file `info` prints.
fn failed_create(detach: &str) -> (tempfile::TempDir, PreviewDir, Hdiutil, PathBuf) {
    let (temp, _root, dir) = preview();
    std::fs::remove_file(dir.image_path()).expect("a failed create leaves no file");
    std::fs::write(temp.path().join("empty.plist"), listing(&[])).expect("write");
    let attached = listing(&[(&dir.image_path(), "/dev/disk987654", None)]);
    let (mut tool, log) = logging(
        temp.path(),
        &attached,
        &format!(
            "LISTING='{base}/listing.plist'; EMPTY='{base}/empty.plist'\n\
             if [ \"$1\" = create ]; then echo 'hdiutil: create failed - Resource busy' >&2; exit 1; fi\n\
             if [ \"$1\" = detach ]; then {detach}; fi\nexit 0",
            base = temp.path().display()
        ),
    );
    tool.detach = Duration::from_secs(10);
    (temp, dir, tool, log)
}

/// Kills "a create that failed attached nothing": what it left attached is
/// found by our exact path, though the file is gone, and detached plainly.
#[test]
fn an_image_a_failed_create_left_attached_is_detached() {
    let (_temp, dir, tool, log) = failed_create("cp \"$EMPTY\" \"$LISTING\"; exit 0");
    let path = dir.path().to_path_buf();
    let made = super::super::Image::make(&tool, dir);
    assert!(made.is_err(), "the create failed");
    assert_eq!(detaches(&log), ["detach /dev/disk987654"]);
    assert!(!path.exists(), "then the folder goes: {:?}", calls(&log));
}

/// Kills "one listing without the image settles a failed create": the image
/// it left attached can show up a moment later.
#[test]
fn an_image_a_failed_create_left_is_detached_when_listed_only_later() {
    let (temp, dir, mut tool, log) = failed_create("cp \"$EMPTY\" \"$LISTING\"; exit 0");
    let base = temp.path().display();
    std::fs::rename(
        temp.path().join("listing.plist"),
        temp.path().join("ours.plist"),
    )
    .expect("not listed yet");
    std::fs::write(temp.path().join("listing.plist"), listing(&[])).expect("write");
    let file = temp.path().join("late.sh");
    std::fs::write(
        &file,
        format!(
            "[ \"$1\" = info ] && [ $(grep -c info '{log}') -eq 1 ] && \
             cp '{base}/ours.plist' '{base}/listing.plist'\n\
             exec /bin/sh '{base}/fake.sh' \"$@\"\n",
            log = log.display(),
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    let path = dir.path().to_path_buf();
    let made = super::super::Image::make(&tool, dir);
    assert!(made.is_err(), "the create failed");
    assert_eq!(detaches(&log), ["detach /dev/disk987654"]);
    assert!(!path.exists(), "then the folder goes: {:?}", calls(&log));
}

/// Kills "the pause between two reads runs past the reads' own end": with a
/// pause of 30 s and 1 s left, the answer comes at the end, not after it.
#[test]
fn a_long_pause_between_reads_ends_with_their_time() {
    let (temp, _root, dir) = preview();
    let (mut tool, _log) = logging(temp.path(), &listing(&[]), "exit 0");
    tool.pause = Duration::from_secs(30);
    let began = Instant::now();
    let end = began + Duration::from_secs(1);
    let listed = listed_by(&tool, &dir.image_path(), end, end);
    let elapsed = began.elapsed();
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    assert_eq!(listed, Binding::Unknown, "no read after the end counts");
}

/// When that detach is refused, the folder stays, so that the next gateway
/// run finds it, and the warning says why.
#[test]
fn an_image_a_failed_create_left_attached_and_busy_is_kept_and_named() {
    let (_temp, dir, mut tool, log) =
        failed_create("echo 'hdiutil: detach failed - Resource busy' >&2; exit 16");
    tool.detach = Duration::from_secs(4);
    let path = dir.path().to_path_buf();
    let (made, warnings) =
        crate::test_log_capture::capture_warnings(|| super::super::Image::make(&tool, dir));
    assert!(made.is_err(), "the create failed");
    let tries = detaches(&log);
    assert!(tries.len() > 3, "tries for as long as it lasts: {tries:?}");
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
    assert!(path.is_dir(), "the folder stays for the next run");
    let line = warnings
        .lines()
        .find(|l| l.contains("may still be attached"))
        .unwrap_or_else(|| panic!("a warning: {warnings}"));
    let named = path.join("home.sparseimage").display().to_string();
    for part in [named.as_str(), "Resource busy", "still lists the image"] {
        assert!(line.contains(part), "{part} in {line}");
    }
}

/// A preview, a fake tool whose `info` runs `info` (shell text: `$READS`
/// holds one line per listing so far, `$NODE` is the disk's node, and
/// `empty` and `ours` print a listing), and that node, present.
fn scripted_info(info: &str) -> (tempfile::TempDir, PreviewDir, Hdiutil, PathBuf, ImageDisk) {
    let (temp, _root, dir) = preview();
    let (mut tool, log) = logging(temp.path(), &listing(&[]), "exit 0");
    let (node, ours) = (temp.path().join("node"), temp.path().join("ours.plist"));
    std::fs::write(&node, b"").expect("a node");
    std::fs::write(
        &ours,
        listing(&[(&dir.image_path(), "/dev/disk987654", None)]),
    )
    .expect("write");
    let file = temp.path().join("scripted.sh");
    std::fs::write(
        &file,
        format!(
            "READS='{reads}'; NODE='{node}'\n\
             empty() {{ exec cat '{empty}'; }}\n\
             ours() {{ exec cat '{ours}'; }}\n\
             echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = info ]; then echo x >> \"$READS\"; n=$(($(wc -l < \"$READS\")))\n\
               {info}\n\
             fi\n\
             exit 0\n",
            reads = temp.path().join("reads").display(),
            node = node.display(),
            empty = temp.path().join("listing.plist").display(),
            ours = ours.display(),
            log = log.display(),
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    tool.detach = Duration::from_secs(10);
    tool.info = Duration::from_secs(10);
    dir.attaching();
    (temp, dir, tool, log, ImageDisk::for_row(node))
}

/// Kills "one look decides": after a detach that succeeded the disk's node
/// can stay for a moment (macOS 26.7.3 under load: 16 of 298, 15 of them gone
/// within 2.3 s), and a listing can fail. Both are looked at again.
#[test]
fn a_disk_node_that_goes_a_moment_after_the_detach_is_gone() {
    let (_temp, dir, tool, log, disk) = scripted_info(
        "[ $n = 1 ] && exit 1\n\
         [ $n -ge 3 ] && rm -f \"$NODE\"\n\
         empty",
    );
    let until = Instant::now() + Duration::from_secs(60);
    let evidence = gone(&tool, &dir, &disk, Plain::Detached, until);
    assert!(evidence.is_ok(), "{evidence:?}, {:?}", calls(&log));
    let reads = calls(&log);
    assert_eq!(reads.len(), 3, "until the node went: {reads:?}");
}

/// Looking again never loosens the rule: a node that stays, or a listing
/// that still shows the image, gives no evidence.
#[test]
fn a_disk_node_that_stays_or_an_image_still_listed_is_never_gone() {
    let (_temp, dir, mut tool, log, disk) = scripted_info("empty");
    tool.info = Duration::from_secs(2);
    let started = Instant::now();
    let until = started + Duration::from_secs(60);
    let evidence = gone(&tool, &dir, &disk, Plain::Refused, until);
    let elapsed = started.elapsed();
    let held = evidence.expect_err("the node stays");
    assert_eq!(held, "its disk entry is still there", "{:?}", calls(&log));
    assert!(
        elapsed < Duration::from_secs(20),
        "inside the listing's own deadline: {elapsed:?}"
    );
    let (_temp, dir, tool, log, disk) = scripted_info("rm -f \"$NODE\"; ours");
    let until = Instant::now() + tool.info;
    let evidence = gone(&tool, &dir, &disk, Plain::Refused, until);
    assert!(evidence.is_err(), "still listed: {:?}", calls(&log));
    let reads = calls(&log);
    assert_eq!(reads.len(), 1, "that answer stands: {reads:?}");
}

/// After a detach that succeeded, our own old entry is read again and can
/// clear; one that never does is reported at the caller's deadline, well
/// before the listing's own.
#[test]
fn an_old_entry_after_a_detach_clears_or_is_reported_at_the_deadline() {
    // The disk the listing names; no such node exists.
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let (_temp, dir, tool, log, _node) = scripted_info("[ $n = 1 ] && ours\nempty");
    let until = Instant::now() + Duration::from_secs(60);
    let evidence = gone(&tool, &dir, &disk, Plain::Detached, until);
    assert!(evidence.is_ok(), "{evidence:?}, {:?}", calls(&log));
    assert_eq!(calls(&log).len(), 2, "one more read cleared it");

    let (_temp, dir, mut tool, log, _node) = scripted_info("ours");
    tool.info = Duration::from_secs(60);
    let started = Instant::now();
    let until = started + Duration::from_secs(2);
    let evidence = gone(&tool, &dir, &disk, Plain::Detached, until);
    let elapsed = started.elapsed();
    assert!(evidence.is_err(), "a true leftover is never gone");
    assert!(calls(&log).len() > 1, "read again: {:?}", calls(&log));
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
}

/// An entry with another disk, or two of ours, is an answer even after a
/// detach that succeeded: the image is attached anew or more than once.
#[test]
fn another_or_a_doubled_entry_after_a_detach_stops_at_once() {
    for (what, disks) in [
        ("another", vec!["/dev/disk5"]),
        ("doubled", vec!["/dev/disk5", "/dev/disk6"]),
    ] {
        let (temp, dir, tool, log, _node) = scripted_info("ours");
        let image = dir.image_path();
        let entries: Vec<_> = disks.iter().map(|d| (image.as_path(), *d, None)).collect();
        std::fs::write(temp.path().join("ours.plist"), listing(&entries)).expect("write");
        let disk = ImageDisk::from_attach_output(b"/dev/disk6\tGUID\n").expect("a disk");
        let until = Instant::now() + tool.info;
        let evidence = gone(&tool, &dir, &disk, Plain::Detached, until);
        assert!(evidence.is_err(), "{what}");
        assert_eq!(calls(&log).len(), 1, "{what}: {:?}", calls(&log));
    }
}

/// Only a listing that cannot be trusted, or one without our image while our
/// volume is mounted, is worth another read.
#[test]
fn only_an_unreadable_or_a_late_listing_is_read_again() {
    let (_temp, dir, tool, _log, _node) = scripted_info("ours");
    let ours = bound(&tool, &dir.image_path());
    let none = Binding::Entries(Vec::new());
    for (what, listed, mounted, again) in [
        ("unreadable", &Binding::Unknown, false, true),
        ("unreadable, mounted", &Binding::Unknown, true, true),
        ("absent, mounted", &none, true, true),
        ("absent, not mounted", &none, false, false),
        ("ours, not mounted", &ours, false, false),
        ("ours, mounted", &ours, true, false),
    ] {
        assert_eq!(worth_another_read(listed, || mounted), again, "{what}");
    }
}

/// The plain tries keep to a caller's deadline shorter than their own limit:
/// neither a listing nor a detach gets fresh time.
#[test]
fn the_plain_tries_end_at_a_callers_earlier_deadline() {
    let (_temp, dir, mut tool, log, disk) = scripted_info("exit 1");
    (tool.detach, tool.info) = (Duration::from_secs(60), Duration::from_secs(60));
    let started = Instant::now();
    let until = started + Duration::from_secs(2);
    let (ended, _) = plain_tries(&tool, &dir, &disk, None, until);
    let elapsed = started.elapsed();
    assert_eq!(ended, Plain::NotTried);
    assert!(detaches(&log).is_empty(), "{:?}", calls(&log));
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
}

/// Kills "one unreadable listing ends the plain tries": it says nothing
/// about our image, so the next read is asked, and only a read that ties the
/// disk to our image lets a detach run.
#[test]
fn an_unreadable_listing_is_asked_again_before_any_detach() {
    let (_temp, dir, tool, log, _node) = scripted_info("[ $n = 1 ] && exit 1\nours");
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let volume = PathBuf::from("/dev/disk9876540s1");
    let (detached, _) = detach_disk(&tool, &dir, &disk, Some(&volume));
    assert_eq!(detached, Detached::Plain, "{:?}", calls(&log));
    assert_eq!(
        calls(&log),
        ["info -plist", "info -plist", "detach /dev/disk987654"],
        "two reads, then one plain detach"
    );
}

/// The rows on a tool that says "Resource busy".
#[path = "home_busy_tests.rs"]
mod busy_tests;
