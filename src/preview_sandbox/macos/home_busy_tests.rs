// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a preview does when `hdiutil` says "Resource busy": one more create,
//! in a new folder, and plain detaches for as long as their budget lasts. All
//! through a fake tool; the fixtures are the parent rows' own.

use std::path::PathBuf;
use std::time::Duration;

use super::super::super::super::home::{ImageDisk, PreviewDir, Root};
use super::super::super::make::make_home;
use super::super::super::{Detached, Hdiutil, Image, detach_disk};
use super::super::{calls, detaches, listing, logging, preview};
use super::unmounted_detach;
use crate::preview_sandbox::Refusal;

const BUSY: &str = "echo 'hdiutil: create failed - Resource busy' >&2; exit 1";
/// The detach step of a fake that frees what a failed create left attached.
const FREES: &str = "cp \"$EMPTY\" \"$LISTING\"; exit 0";

/// A root and a fake whose create runs `create` (shell text; `$n` counts the
/// creates so far) and leaves its image attached unless it made the file, as
/// `hdiutil` was measured to. `detach` is the detach step's shell text.
fn creating(create: &str, detach: &str) -> (tempfile::TempDir, Root, Hdiutil, PathBuf) {
    let (temp, root, dir) = preview();
    let image = |name: &str| dir.path().with_file_name(name).join("home.sparseimage");
    let both = listing(&[
        (&image("n"), "/dev/disk987654", None),
        (&image("n-2"), "/dev/disk987655", None),
    ]);
    std::fs::write(temp.path().join("both.plist"), both).expect("write");
    std::fs::write(temp.path().join("empty.plist"), listing(&[])).expect("write");
    let (mut tool, log) = logging(
        temp.path(),
        &listing(&[]),
        &format!(
            "LISTING='{base}/listing.plist'; EMPTY='{base}/empty.plist'\n\
             if [ \"$1\" = detach ]; then {detach}; fi\n\
             if [ \"$1\" = attach ]; then echo 'hdiutil: attach failed - Resource busy' >&2; exit 1; fi\n\
             if [ \"$1\" = create ]; then\n\
               for last; do :; done\n\
               echo x >> '{base}/creates'; n=$(($(wc -l < '{base}/creates')))\n\
               cp '{base}/both.plist' \"$LISTING\"\n\
               {create}\n\
               cp \"$EMPTY\" \"$LISTING\"; : > \"$last\"\n\
             fi\nexit 0",
            base = temp.path().display()
        ),
    );
    tool.detach = Duration::from_secs(1);
    (temp, root, tool, log)
}

/// [`make_home`] of the preview `n` under `root`: its refusal's text.
fn refused(root: &Root, tool: &Hdiutil, wanted: bool) -> String {
    let gateway = root.path().join("g");
    let place = |name: &str| PreviewDir::make(root, &gateway, name);
    let made: Result<Image, Refusal> = make_home(tool, "n", place, || wanted);
    made.expect_err("no fake mounts a home").to_string()
}

/// The image each create named.
fn creates(log: &std::path::Path) -> Vec<String> {
    let made = calls(log).into_iter().filter(|c| c.starts_with("create"));
    made.map(|c| c.rsplit('/').nth(1).unwrap_or_default().to_owned())
        .collect()
}

/// Kills "a busy create ends the preview": the second one, in a folder of its
/// own, works, and the start goes on to its attach, whose own refusal is
/// told with its exit status and not tried again.
#[test]
fn a_create_refused_once_as_busy_is_made_in_a_new_folder() {
    let (_temp, root, tool, log) = creating(&format!("[ $n = 1 ] && {{ {BUSY}; }}"), FREES);
    let text = refused(&root, &tool, true);
    // The refused attach keeps the second folder, its mount point with mode
    // 0000: opened up, so the temporary tree can be removed after the row.
    std::fs::set_permissions(
        root.path().join("g/n-2/home"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("the kept mount point");
    assert_eq!(creates(&log), ["n", "n-2"], "{:?}", calls(&log));
    assert!(!root.path().join("g/n").exists(), "the first folder went");
    let told = "attaching the preview home image (exit status: 1 after ";
    assert!(text.contains(told), "{text}");
    let ran = calls(&log);
    let attaches = ran.iter().filter(|c| c.starts_with("attach"));
    assert_eq!(attaches.count(), 1, "{ran:?}");
}

/// Kills "try until it works": two refusals are one clear error.
#[test]
fn a_create_refused_twice_is_one_error_that_says_so() {
    let (_temp, root, tool, log) = creating(BUSY, FREES);
    let text = refused(&root, &tool, true);
    assert_eq!(creates(&log).len(), 2, "{:?}", calls(&log));
    let told = "creating the preview home image (Resource busy, exit status: 1 after ";
    assert_eq!(text.matches(told).count(), 1, "{text}");
    assert_eq!(text.matches("on try 2").count(), 1, "{text}");
    for name in ["g/n", "g/n-2"] {
        assert!(!root.path().join(name).exists(), "{name} went");
    }
}

/// Kills "retry whatever the cleanup found": while the refused image may
/// still be attached, no second one is made, and its folder stays.
#[test]
fn a_busy_create_whose_image_is_still_held_is_not_tried_again() {
    let held = "echo 'hdiutil: detach failed - Resource busy' >&2; exit 16";
    let (_temp, root, tool, log) = creating(BUSY, held);
    let text = refused(&root, &tool, true);
    assert_eq!(creates(&log), ["n"], "{:?}", calls(&log));
    let told = "image (Resource busy, exit status: 1 after ";
    assert!(text.contains(told), "{text}");
    assert!(!text.contains("on try 2"), "{text}");
    assert!(root.path().join("g/n").is_dir(), "kept for the next run");
}

/// Kills "retry on any error" and "retry past the deadline".
#[test]
fn another_error_or_a_passed_deadline_ends_at_the_first_create() {
    let full = "echo 'hdiutil: create failed - No space left on device' >&2; exit 1";
    let killed = "echo 'a warning' >&2; kill -9 $$";
    let hung = "echo 'a warning' >&2; exec sleep 30";
    let cases = [
        (
            killed,
            true,
            "image (a warning), signal: 9 (SIGKILL) after ",
        ),
        (hung, true, "image (a warning), not finished after "),
        (
            full,
            true,
            "image (hdiutil: create failed - No space left on device)",
        ),
        ("exit 1", true, "image (exit status: 1 after "),
        (BUSY, false, "image (Resource busy, exit status: 1 after "),
    ];
    for (create, wanted, words) in cases {
        let (_temp, root, tool, log) = creating(create, FREES);
        let text = refused(&root, &tool, wanted);
        assert_eq!(creates(&log), ["n"], "{words}: {:?}", calls(&log));
        assert!(text.contains(words), "{text}");
    }
}

/// Kills "three plain tries at most": two images on a busy Mac came free only
/// at the eighth try (macOS 26.7.3).
#[test]
fn a_detach_refused_eight_times_ends_clean_without_force() {
    let (_temp, dir, tool, log) = unmounted_detach(8);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let volume = PathBuf::from("/dev/disk9876540s1");
    let (detached, _) = detach_disk(&tool, &dir, &disk, Some(&volume));
    let tries = detaches(&log);
    assert_eq!(detached, Detached::Plain, "{:?}", calls(&log));
    assert_eq!(tries.len(), 9, "{tries:?}");
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
}

/// Kills "a limit is raised and the answer's wait forgotten": every step of a
/// preview's end at its own limit, one after the other, fits the wait: the
/// watchdog's last kill passes, the scan, the leader's reap, the plain tries,
/// the read before the forced detach, that detach, and the look for what is
/// left. Of the kill passes only the pauses between them have a limit.
#[test]
fn every_step_of_the_end_at_its_limit_fits_the_answers_wait() {
    use crate::preview_sandbox::macos::{scan, watchdog};
    use crate::preview_sandbox::{MACOS_END_CAP, TEARDOWN_CAP};
    let tool = Hdiutil::system();
    let kills = watchdog::EVERY * watchdog::DRAIN_PASSES;
    let processes = kills + scan::DEADLINE + TEARDOWN_CAP;
    let home = tool.detach + tool.info + tool.forced + tool.info;
    assert_eq!(processes + home, MACOS_END_CAP);
}
