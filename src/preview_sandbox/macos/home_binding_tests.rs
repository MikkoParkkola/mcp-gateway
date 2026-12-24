// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The binding, the root's ACL step, the free-space rule and the leftover
//! report, anywhere, through a fake tool run by `/bin/sh` that logs every
//! call's arguments and prints a written listing for `info`.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::super::home::{ImageDisk, PreviewDir, Root};
use super::root_acl::prepare_with;
use super::{Detached, Hdiutil, Ran, Settle, detach_disk, enough, no_acl_listed, settle};

/// A root, a gateway folder and a preview folder with an image file in it.
fn preview() -> (tempfile::TempDir, Root, PreviewDir) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    let gateway = root.path().join("g");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&gateway)
        .expect("a gateway folder");
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview folder");
    std::fs::write(dir.image_path(), b"image").expect("an image file");
    (temp, root, dir)
}

/// A fake tool logging `$*` per call to `calls`; `info` prints `listing`.
/// Every other step runs `rest` (shell text). Unless `rest` answers
/// `ls -lde` itself, that step prints one clean line.
fn logging(base: &Path, listing: &str, rest: &str) -> (Hdiutil, PathBuf) {
    let calls = base.join("calls");
    let printed = base.join("listing.plist");
    std::fs::write(&printed, listing).expect("write the listing");
    let clean = if rest.contains("-lde") {
        ""
    } else {
        "[ \"$1\" = -lde ] && echo 'd---------  2 me  staff  64 x /p/home' && exit 0\n"
    };
    let script = format!(
        "echo \"$*\" >> '{calls}'\n\
         [ \"$1\" = info ] && exec cat '{printed}'\n\
         {clean}{rest}\n",
        calls = calls.display(),
        printed = printed.display()
    );
    let file = base.join("fake.sh");
    std::fs::write(&file, script).expect("write the fake tool");
    let tool = Hdiutil {
        program: PathBuf::from("/bin/sh"),
        lead: vec![file.into_os_string()],
        create: Duration::from_secs(5),
        attach: Duration::from_secs(5),
        detach: Duration::from_secs(2),
        forced: Duration::from_secs(2),
        info: Duration::from_secs(2),
        chmod: PathBuf::from("/bin/sh"),
        ls: PathBuf::from("/bin/sh"),
        reserve: 0,
        hold: None,
    };
    (tool, calls)
}

/// The logged calls, one per line.
fn calls(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A listing with one entry per `(image path, disk, mount point)`, each in
/// the shape seen on macOS 27.2.1 for an attached APFS image: the whole disk
/// (partition scheme), its APFS partition, the synthesized container disk
/// (here the disk's name with a 0 added) and the container's volume, the
/// one entity that carries the mount point.
pub(super) fn listing(entries: &[(&Path, &str, Option<&Path>)]) -> String {
    let entry = |(path, disk, mount): &(&Path, &str, Option<&Path>)| {
        let mount = mount.map_or(String::new(), |m| {
            format!("<key>mount-point</key><string>{}</string>", m.display())
        });
        let hint = |h: &str| format!("<key>content-hint</key><string>{h}</string>");
        format!(
            "<dict><key>image-path</key><string>{}</string><key>owner-uid</key><integer>501</integer>\
             <key>system-entities</key><array>\
             <dict>{}<key>dev-entry</key><string>{disk}</string></dict>\
             <dict>{}<key>dev-entry</key><string>{disk}s1</string></dict>\
             <dict>{}<key>dev-entry</key><string>{disk}0</string></dict>\
             <dict>{}<key>dev-entry</key><string>{disk}0s1</string>{mount}</dict>\
             </array></dict>",
            path.display(),
            hint("GUID_partition_scheme"),
            hint("Apple_APFS"),
            hint("container"),
            hint("volume"),
        )
    };
    let entries: String = entries.iter().map(entry).collect();
    format!(
        "<plist version=\"1.0\"><dict><key>images</key><array>{entries}</array></dict></plist>\n"
    )
}

/// The detach calls in a log, plain or forced.
fn detaches(log: &Path) -> Vec<String> {
    calls(log)
        .into_iter()
        .filter(|c| c.starts_with("detach"))
        .collect()
}

#[test]
fn a_failed_attach_plainly_detaches_only_our_one_entry_at_our_mount() {
    let (temp, _root, dir) = preview();
    let (image, mount) = (dir.image_path(), dir.mount_path());
    let text = listing(&[
        (Path::new("/Users/x/other.dmg"), "/dev/disk4", None),
        (&image, "/dev/disk6", Some(&mount)),
    ]);
    let (tool, log) = logging(temp.path(), &text, "exit 0");
    dir.attaching();
    settle(&tool, &dir, Settle::Attached);
    assert_eq!(
        detaches(&log),
        ["detach -quiet /dev/disk6"],
        "one plain detach, never forced"
    );
    assert!(
        dir.path().is_dir(),
        "still listed afterwards: no evidence, the folder stays"
    );
}

#[test]
fn an_entry_without_the_sampled_volume_or_one_of_several_authorizes_nothing() {
    let (temp, _root, dir) = preview();
    let (image, mount) = (dir.image_path(), dir.mount_path());
    let disk = ImageDisk::from_attach_output(b"/dev/disk6\tGUID\n").expect("a disk");
    // The attach's and the forced detach's rule: the disk and the sampled
    // volume on the one entry at our mount point. The fixture's entry holds
    // disk6 and its container disk60, not disk7.
    let read = super::super::home_info::binding(
        listing(&[(&image, "/dev/disk6", Some(&mount))]).as_bytes(),
        &image,
    );
    let one = read.only_at(&mount).expect("our one entry");
    assert!(
        one.holds(disk.path(), Some(Path::new("/dev/disk60"))),
        "positive control"
    );
    assert!(
        !one.holds(disk.path(), Some(Path::new("/dev/disk7"))),
        "a volume of another disk"
    );
    assert!(!one.holds(Path::new("/dev/disk8"), None), "another disk");
    // The plain detach's rule: our image listed exactly once.
    let several = listing(&[
        (&image, "/dev/disk6", Some(&mount)),
        (&image, "/dev/disk6", None),
    ]);
    let (tool, log) = logging(temp.path(), &several, "exit 0");
    assert_eq!(detach_disk(&tool, &dir, &disk, None), Detached::Failed);
    assert!(detaches(&log).is_empty(), "{:?}", calls(&log));
}

/// A preview whose failed attach left our one entry at our mount point on
/// a disk no machine has, and a fake whose plain detach answers "busy"
/// `busy` times before it succeeds; after that the listing shows nothing.
fn busy_detach(busy: u32) -> (tempfile::TempDir, PreviewDir, Hdiutil, PathBuf) {
    settle_fixture(
        &format!(
            "[ \"$(wc -l < \"$COUNT\")\" -le {busy} ] && echo 'hdiutil: detach failed - Resource busy' >&2 && exit 16\n\
             : > \"$FREED\"; exit 0"
        ),
        0,
    )
}

/// The fixture of [`busy_detach`] with the detach step's own shell text
/// (`$COUNT` holds one line per detach so far, `$FREED` marks it detached)
/// and a listing that takes `info_sleep` seconds.
fn settle_fixture(
    detach: &str,
    info_sleep: u32,
) -> (tempfile::TempDir, PreviewDir, Hdiutil, PathBuf) {
    let (temp, _root, dir) = preview();
    let (image, mount) = (dir.image_path(), dir.mount_path());
    let attached = listing(&[(&image, "/dev/disk987654", Some(&mount))]);
    let (mut tool, log) = logging(temp.path(), &attached, "exit 0");
    let (count, freed) = (temp.path().join("count"), temp.path().join("freed"));
    let file = temp.path().join("busy.sh");
    std::fs::write(
        &file,
        format!(
            "COUNT='{count}'; FREED='{freed}'\n\
             echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = info ]; then\n\
               sleep {info_sleep}\n\
               [ -e \"$FREED\" ] && exec cat '{empty}'\n\
               exec cat '{attached}'\n\
             fi\n\
             if [ \"$1\" = detach ]; then\n\
               echo x >> \"$COUNT\"\n\
               {detach}\n\
             fi\n\
             exit 0\n",
            log = log.display(),
            freed = freed.display(),
            count = count.display(),
            empty = temp.path().join("empty.plist").display(),
            attached = temp.path().join("listing.plist").display(),
        ),
    )
    .expect("write the fake tool");
    std::fs::write(temp.path().join("empty.plist"), listing(&[])).expect("write");
    tool.lead = vec![file.into_os_string()];
    // Room for all three tries and their pauses inside the one deadline.
    tool.detach = Duration::from_secs(10);
    dir.attaching();
    (temp, dir, tool, log)
}

#[test]
fn the_tries_and_their_reads_stay_inside_the_one_detach_deadline() {
    // Each read hangs 15 s against a 4 s budget: the first read is cut at
    // the budget's end, so no detach ever runs and nothing is said. A read
    // the budget did not cut would alone pass the 12 s bound. Busy detaches
    // retried over the tries are a_volume_busy_every_time's row.
    let (_temp, dir, mut tool, log) = settle_fixture(
        "echo 'hdiutil: detach failed - Resource busy' >&2; exit 16",
        15,
    );
    tool.detach = Duration::from_secs(4);
    // The listing's own deadline is longer than one read, so only the
    // tries' shared budget can cut a read short.
    tool.info = Duration::from_secs(20);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let started = std::time::Instant::now();
    let (_, said) = super::plain_tries(&tool, &dir, &disk, started + tool.detach);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(12),
        "within the 4 s budget: {elapsed:?}, {:?}",
        calls(&log)
    );
    let reads = calls(&log).iter().filter(|c| c.starts_with("info")).count();
    assert_eq!(reads, 1, "one read, cut short: {:?}", calls(&log));
    assert!(detaches(&log).is_empty(), "no detach: {:?}", calls(&log));
    assert_eq!(said, None, "nothing was said");
}

#[test]
fn a_busy_detach_leaves_the_next_read_only_the_rest_of_the_budget() {
    // An 8 s budget: the first read is quick, the busy detach takes 6 s,
    // and every later read hangs 30 s. The second read gets only what is
    // left. A renewed 8 s budget for it would end near 15 s, its own 40 s
    // later still: both pass the 12 s bound.
    let (temp, dir, mut tool, log) = settle_fixture("exit 16", 0);
    let count = temp.path().join("count");
    std::fs::write(
        temp.path().join("busy.sh"),
        format!(
            "echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = info ]; then [ -e '{count}' ] && sleep 30; exec cat '{listing}'; fi\n\
             if [ \"$1\" = detach ]; then echo x >> '{count}'; sleep 6\n\
               echo 'hdiutil: detach failed - Resource busy' >&2; exit 16; fi\n\
             exit 0\n",
            log = log.display(),
            count = count.display(),
            listing = temp.path().join("listing.plist").display(),
        ),
    )
    .expect("write the fake tool");
    tool.detach = Duration::from_secs(8);
    tool.info = Duration::from_secs(40);
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let started = std::time::Instant::now();
    let (_, said) = super::plain_tries(&tool, &dir, &disk, started + tool.detach);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(12),
        "within the 8 s budget: {elapsed:?}, {:?}",
        calls(&log)
    );
    let reads = calls(&log).iter().filter(|c| c.starts_with("info")).count();
    assert_eq!(reads, 2, "a read, then one cut short: {:?}", calls(&log));
    assert_eq!(
        detaches(&log).len(),
        1,
        "one busy detach: {:?}",
        calls(&log)
    );
    assert!(said.is_some_and(|s| s.contains("Resource busy")));
}

#[test]
fn the_last_words_of_hdiutil_are_kept_over_the_tries_and_through_a_timeout() {
    // The first try explains itself; the later ones fail silently.
    let (_temp, dir, tool, _log) = settle_fixture(
        "[ \"$(wc -l < \"$COUNT\")\" -le 1 ] && echo 'hdiutil: could not unmount: Resource busy' >&2\n\
         exit 16",
        0,
    );
    let disk = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let (_, said) = super::plain_tries(&tool, &dir, &disk, std::time::Instant::now() + tool.detach);
    assert!(
        said.as_deref().is_some_and(|s| s.contains("Resource busy")),
        "{said:?}"
    );
    // A detach that explains itself and then outlives the deadline.
    let (_temp, dir, mut tool, _log) = settle_fixture(
        "echo 'hdiutil: still waiting for the volume' >&2; exec sleep 30",
        0,
    );
    tool.detach = Duration::from_secs(2);
    let (_, said) = super::plain_tries(&tool, &dir, &disk, std::time::Instant::now() + tool.detach);
    assert!(
        said.as_deref().is_some_and(|s| s.contains("still waiting")),
        "{said:?}"
    );
}

#[test]
fn a_busy_volume_is_detached_on_a_later_plain_try() {
    let (_temp, dir, tool, log) = busy_detach(2);
    let path = dir.path().to_path_buf();
    settle(&tool, &dir, Settle::Attached);
    let tries = detaches(&log);
    assert_eq!(tries.len(), 3, "busy twice, then free: {tries:?}");
    assert!(tries.iter().all(|t| !t.contains("-force")), "never forced");
    assert!(!path.exists(), "detached, and the folder removed");
}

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

#[test]
fn disk_names_are_taken_out_of_hdiutils_words() {
    assert_eq!(
        super::without_disk_names("hdiutil: couldn't unmount \"disk4\" - Resource busy"),
        "hdiutil: couldn't unmount a disk - Resource busy"
    );
    assert_eq!(
        super::without_disk_names(" /dev/disk4s1: busy\n/dev/rdisk12 too \n"),
        "a disk busy a disk too"
    );
    assert_eq!(
        super::without_disk_names("diskutil said no"),
        "diskutil said no"
    );
    assert_eq!(
        super::without_disk_names("failed device=/dev/disk4, (disk5s2)"),
        "failed a disk a disk"
    );
    assert_eq!(
        super::without_disk_names("rdisk4 busy; rdiskutil fine"),
        "a disk busy; rdiskutil fine"
    );
}

#[test]
fn the_last_words_stay_when_a_later_detach_leaves_no_evidence() {
    // Busy once, with words; then a detach that reports success while the
    // listing still shows the image: no evidence, so the WARN keeps them.
    let (_temp, dir, tool, _log) = settle_fixture(
        "[ \"$(wc -l < \"$COUNT\")\" -le 1 ] && echo 'hdiutil: detach failed - Resource busy' >&2 && exit 16\n\
         exit 0",
        0,
    );
    let ((), warnings) =
        crate::test_log_capture::capture_warnings(|| settle(&tool, &dir, Settle::Attached));
    let line = warnings
        .lines()
        .find(|l| l.contains("may still be attached"))
        .unwrap_or_else(|| panic!("a warning: {warnings}"));
    assert!(line.contains("Resource busy"), "{line}");
}

#[test]
fn a_volume_busy_every_time_is_left_with_hdiutils_message() {
    let (_temp, dir, tool, log) = busy_detach(3);
    let path = dir.path().to_path_buf();
    let ((), warnings) =
        crate::test_log_capture::capture_warnings(|| settle(&tool, &dir, Settle::Attached));
    assert_eq!(detaches(&log).len(), 3, "three plain tries");
    assert!(path.join("home.sparseimage").is_file(), "the image stays");
    let line = warnings
        .lines()
        .find(|l| l.contains("may still be attached"))
        .unwrap_or_else(|| panic!("a warning: {warnings}"));
    for part in [
        path.join("home.sparseimage").display().to_string(),
        path.join("home").display().to_string(),
        "Resource busy".to_owned(),
        "hdiutil info".to_owned(),
    ] {
        assert!(line.contains(&part), "{part} in {line}");
    }
    // A disk number can be reused, so the warning names none.
    assert!(!line.contains("/dev/disk"), "no disk named: {line}");
}

#[test]
fn a_failed_attach_detaches_only_when_the_fresh_read_still_shows_our_mount() {
    let (temp, _root, dir) = preview();
    let (image, mount) = (dir.image_path(), dir.mount_path());
    // The first read shows our entry at our mount point; every later one
    // shows it mounted somewhere else (an entry with no mount at all would
    // be ours to detach, an attach cut short).
    let first = listing(&[(&image, "/dev/disk6", Some(&mount))]);
    let later = temp.path().join("later.plist");
    let elsewhere = PathBuf::from("/Volumes/elsewhere");
    std::fs::write(&later, listing(&[(&image, "/dev/disk6", Some(&elsewhere))])).expect("write");
    let seen = temp.path().join("seen");
    let (mut tool, log) = logging(temp.path(), &first, "exit 0");
    let file = temp.path().join("switching.sh");
    std::fs::write(
        &file,
        format!(
            "echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = info ]; then\n\
               [ -e '{seen}' ] && exec cat '{later}'\n\
               : > '{seen}'; exec cat '{first}'\n\
             fi\n\
             exit 0\n",
            log = log.display(),
            seen = seen.display(),
            later = later.display(),
            first = temp.path().join("listing.plist").display(),
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    dir.attaching();
    settle(&tool, &dir, Settle::Attached);
    assert!(detaches(&log).is_empty(), "{:?}", calls(&log));
    assert!(dir.image_path().is_file(), "the image stays");
}

#[test]
fn a_failed_attach_with_no_entry_several_or_one_elsewhere_touches_nothing() {
    let elsewhere = PathBuf::from("/Volumes/elsewhere");
    for case in ["none", "several", "elsewhere"] {
        let (temp, _root, dir) = preview();
        let (image, mount) = (dir.image_path(), dir.mount_path());
        let text = match case {
            "none" => listing(&[]),
            "several" => listing(&[
                (&image, "/dev/disk6", Some(&mount)),
                (&image, "/dev/disk8", None),
            ]),
            _ => listing(&[(&image, "/dev/disk6", Some(&elsewhere))]),
        };
        let (tool, log) = logging(temp.path(), &text, "exit 0");
        dir.attaching();
        settle(&tool, &dir, Settle::Attached);
        assert!(detaches(&log).is_empty(), "{case}: {:?}", calls(&log));
        assert!(dir.image_path().is_file(), "{case}: the image stays");
    }
}

#[test]
fn no_detach_runs_unless_a_fresh_read_ties_the_disk_to_our_image() {
    let (temp, _root, dir) = preview();
    let disk = ImageDisk::from_attach_output(b"/dev/disk6\tGUID\n").expect("a disk");
    // The disk now belongs to another image: neither detach may run.
    let text = listing(&[(
        Path::new("/Users/x/other.dmg"),
        "/dev/disk6",
        Some(&dir.mount_path()),
    )]);
    let (tool, log) = logging(temp.path(), &text, "exit 1");
    let volume = PathBuf::from("/dev/disk7");
    assert_eq!(
        detach_disk(&tool, &dir, &disk, Some(&volume)),
        Detached::Failed
    );
    assert!(detaches(&log).is_empty(), "{:?}", calls(&log));
    // Tied to ours, a plain detach runs after a fresh read.
    let text = listing(&[(&dir.image_path(), "/dev/disk6", None)]);
    let (tool, log) = logging(temp.path(), &text, "exit 0");
    assert_eq!(detach_disk(&tool, &dir, &disk, None), Detached::Plain);
    let all = calls(&log);
    assert_eq!(
        all.first().map(String::as_str),
        Some("info -plist"),
        "read before the detach: {all:?}"
    );
    assert_eq!(detaches(&log), ["detach -quiet /dev/disk6"]);
}

#[test]
fn an_untrusted_listing_permits_no_detach() {
    let (temp, _root, dir) = preview();
    let disk = ImageDisk::from_attach_output(b"/dev/disk6\tGUID\n").expect("a disk");
    let ours = listing(&[(&dir.image_path(), "/dev/disk6", Some(&dir.mount_path()))]);
    let cut = ours[..ours.len() / 2].to_owned();
    let big = format!("{}{}", " ".repeat((1 << 20) + 1), ours);
    let held = temp.path().join("listing.plist");
    let infos = [
        ("fails", "[ \"$1\" = info ] && exit 1\nexit 0".to_owned()),
        (
            "hangs",
            "[ \"$1\" = info ] && exec sleep 30\nexit 0".to_owned(),
        ),
        // The tool exits after printing a good listing, but a process it
        // left behind still holds the pipe past the listing's deadline.
        (
            "leaves the pipe held",
            format!(
                "[ \"$1\" = info ] && {{ sleep 4 & cat '{}'; exit 0; }}\nexit 0",
                held.display()
            ),
        ),
    ];
    for (what, rest) in infos {
        // A fake of its own, whose `info` fails, hangs or leaves its pipe held.
        let (mut tool, log) = logging(temp.path(), &ours, "exit 0");
        let file = temp.path().join(format!("{what}.sh"));
        std::fs::write(
            &file,
            format!("echo \"$*\" >> '{}'\n{rest}\n", log.display()),
        )
        .expect("write");
        tool.lead = vec![file.into_os_string()];
        assert_eq!(
            detach_disk(&tool, &dir, &disk, None),
            Detached::Failed,
            "{what}"
        );
        assert!(detaches(&log).is_empty(), "{what}: {:?}", calls(&log));
    }
    for (what, text) in [("cut off", cut), ("past the cap", big)] {
        let (tool, log) = logging(temp.path(), &text, "exit 0");
        assert_eq!(
            detach_disk(&tool, &dir, &disk, None),
            Detached::Failed,
            "{what}"
        );
        assert!(detaches(&log).is_empty(), "{what}: {:?}", calls(&log));
    }
}

#[test]
fn a_mount_point_that_lists_an_acl_entry_refuses_before_the_attach() {
    let (temp, _root, dir) = preview();
    std::fs::remove_file(dir.image_path()).expect("the make creates its own image");
    let path = dir.path().to_path_buf();
    let (tool, log) = logging(
        temp.path(),
        &listing(&[]),
        "for a; do last=$a; done\n\
         [ \"$1\" = -lde ] && echo 'd---------+ 2 me staff 64 x /p/home' && echo ' 0: group:everyone allow add_file' && exit 0\n\
         [ \"$1\" = create ] && : > \"$last\" && exit 0\nexit 0",
    );
    let made = super::Image::make(&tool, dir);
    assert!(
        matches!(&made, Err(crate::preview_sandbox::Refusal::Step(t)) if t.contains("access control list")),
        "{made:?}"
    );
    let attaches = calls(&log)
        .into_iter()
        .filter(|c| c.starts_with("attach"))
        .count();
    assert_eq!(attaches, 0, "nothing was attached: {:?}", calls(&log));
    assert!(
        !path.exists(),
        "no attach was tried, so the folder is removed"
    );
}

#[test]
fn a_tool_that_rejects_the_mount_point_option_is_asked_once_and_refused() {
    let (temp, _root, dir) = preview();
    let path = dir.path().to_path_buf();
    let (tool, log) = logging(
        temp.path(),
        &listing(&[]),
        "for a; do last=$a; done\n[ \"$1\" = create ] && : > \"$last\" && exit 0\n[ \"$1\" = attach ] && exit 1\nexit 0",
    );
    std::fs::remove_file(dir.image_path()).expect("the make creates its own image");
    let made = super::Image::make(&tool, dir);
    assert!(
        matches!(&made, Err(crate::preview_sandbox::Refusal::Step(t)) if t.contains("attaching")),
        "{made:?}"
    );
    let attaches: Vec<String> = calls(&log)
        .into_iter()
        .filter(|c| c.starts_with("attach"))
        .collect();
    assert_eq!(
        attaches.len(),
        1,
        "exactly one attach, no fallback: {attaches:?}"
    );
    assert!(attaches[0].contains("-mountpoint"), "{attaches:?}");
    assert!(path.join("home.sparseimage").is_file(), "the folder stays");
    let _ = std::fs::set_permissions(
        path.join("home"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    );
}

#[test]
fn a_timed_out_tool_started_and_is_killed_and_reaped() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let mark = temp.path().join("started");
    let file = temp.path().join("hang.sh");
    std::fs::write(
        &file,
        format!("echo $$ > '{}'\nexec sleep 30\n", mark.display()),
    )
    .expect("write");
    let (mut tool, _log) = logging(temp.path(), &listing(&[]), "exit 0");
    tool.lead = vec![file.into_os_string()];
    let (ran, _) = tool.run_program(
        Path::new("/bin/sh"),
        &["attach".as_ref()],
        std::time::Instant::now() + Duration::from_secs(1),
        super::Output::Exit,
    );
    assert_eq!(ran, Ran::TimedOut);
    let pid: i32 = std::fs::read_to_string(&mark)
        .expect("the tool started before its deadline")
        .trim()
        .parse()
        .expect("its pid");
    let pid = rustix::process::Pid::from_raw(pid).expect("a pid");
    // Killed and reaped: a zombie would still answer the null signal.
    let end = std::time::Instant::now() + Duration::from_secs(5);
    let mut gone = false;
    while !gone && std::time::Instant::now() < end {
        gone = rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH);
        if !gone {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert!(gone, "the timed-out tool is gone and reaped");
}

#[test]
fn the_free_space_rule_holds_at_its_limit() {
    let limit = super::IMAGE_BYTES + super::RESERVE_BYTES;
    assert_eq!(limit, 3 << 30, "the image plus a 2 GiB reserve");
    assert!(enough(limit, super::RESERVE_BYTES).is_ok());
    let refused = enough(limit - 1, super::RESERVE_BYTES).expect_err("one byte short");
    let crate::preview_sandbox::Refusal::Step(text) = refused else {
        panic!("a step refusal");
    };
    assert!(
        text.contains(&limit.to_string()) && text.contains(&(limit - 1).to_string()),
        "{text}"
    );
}

#[test]
fn too_little_space_refuses_before_the_image_is_created() {
    let (temp, _root, dir) = preview();
    std::fs::remove_file(dir.image_path()).expect("the make creates its own image");
    let path = dir.path().to_path_buf();
    let (mut tool, log) = logging(temp.path(), &listing(&[]), "exit 0");
    // No volume has this much room.
    tool.reserve = u64::MAX;
    let made = super::Image::make(&tool, dir);
    assert!(
        matches!(&made, Err(crate::preview_sandbox::Refusal::Step(t)) if t.contains("not enough free space")),
        "{made:?}"
    );
    assert!(
        calls(&log).is_empty(),
        "the tool never ran: {:?}",
        calls(&log)
    );
    assert!(
        !path.exists(),
        "nothing was attached, so the folder is removed"
    );
}

/// A root of its own (the ACL step runs once per root folder) and a fake
/// whose `chmod` exits `chmod_exit` and whose `ls` prints `ls_prints` and
/// exits `ls_exit`.
fn acl_fake(
    chmod_exit: u8,
    ls_exit: u8,
    ls_prints: &str,
) -> (tempfile::TempDir, Root, Hdiutil, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    let shown = temp.path().join("ls-output");
    std::fs::write(&shown, ls_prints).expect("write the listing");
    let (tool, log) = logging(
        temp.path(),
        &listing(&[]),
        &format!(
            "[ \"$1\" = -h ] && exit {chmod_exit}\n[ \"$1\" = -lde ] && cat '{}' && exit {ls_exit}\nexit 0",
            shown.display()
        ),
    );
    (temp, root, tool, log)
}

const CLEAN: &str = "drwx------  2 me  staff  64 Dec 23 10:00 /x/mcp-gateway-previews\n";

/// The chmod and ls calls in a log.
fn acl_steps(log: &Path) -> Vec<String> {
    calls(log)
        .into_iter()
        .filter(|c| c.starts_with('-'))
        .collect()
}

#[test]
fn the_root_acl_is_cleared_once_per_root_folder() {
    let (temp, root, tool, log) = acl_fake(0, 0, CLEAN);
    assert!(prepare_with(&tool, temp.path()).is_ok());
    assert!(prepare_with(&tool, temp.path()).is_ok(), "a second use");
    let steps = acl_steps(&log);
    assert_eq!(steps.len(), 2, "chmod and ls once per root: {steps:?}");
    assert!(steps[0].starts_with("-h -N "), "{steps:?}");
    assert!(steps[1].starts_with("-lde "), "{steps:?}");
    // Another folder at the same path is checked again.
    let moved = root.path().with_file_name("moved-root");
    std::fs::rename(root.path(), &moved).expect("move the root away");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root.path())
        .expect("another root folder at the path");
    assert!(prepare_with(&tool, temp.path()).is_ok());
    assert_eq!(acl_steps(&log).len(), 4, "the new folder is cleared too");
}

#[test]
fn a_root_acl_that_may_remain_refuses() {
    let entry =
        format!("{CLEAN} 0: group:everyone allow add_file,file_inherit,directory_inherit\n");
    for (what, chmod_exit, ls_exit, shown) in [
        ("chmod fails", 1, 0, CLEAN.to_owned()),
        ("an entry is still listed", 0, 0, entry),
        (
            "a plus after the mode",
            0,
            0,
            CLEAN.replace("drwx------ ", "drwx------+"),
        ),
        ("nothing listed", 0, 0, String::new()),
        ("a clean line but a failing exit", 0, 1, CLEAN.to_owned()),
    ] {
        let (temp, _root, tool, _log) = acl_fake(chmod_exit, ls_exit, &shown);
        assert!(prepare_with(&tool, temp.path()).is_err(), "{what}");
    }
}

#[test]
fn the_acl_listing_rule() {
    assert!(no_acl_listed(CLEAN.as_bytes()));
    assert!(!no_acl_listed(
        b"drwx------+ 2 me staff 64 Dec 23 10:00 /x\n"
    ));
    assert!(!no_acl_listed(
        b"drwx------@ 2 me staff 64 Dec 23 10:00 /x\n 0: user:me deny delete\n"
    ));
    assert!(!no_acl_listed(b""));
    assert!(!no_acl_listed(&[0xff, 0xfe]));
}
