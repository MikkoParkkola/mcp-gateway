// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview home's disk image. Anywhere, through a fake tool run by
//! `/bin/sh`: a missing tool, a failed create and a hung create each refuse
//! with the step named and leave no preview directory; an attach that fails,
//! times out, or reports success with nothing mounted leaves the image and
//! its directory for the sweep. On macOS, with the real
//! `hdiutil`: writing past 1 GiB inside the home fails with a full volume, a
//! plain detach ends it and removes its directory, a detach that fails keeps
//! the image and the mount point, and once the volume is gone the bare mount
//! point refuses writes while teardown still completes.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::super::home::{PreviewDir, Root};
use super::{Hdiutil, Image};
use crate::preview_sandbox::Refusal;

/// A root under a fresh temporary base and a fresh preview directory in it,
/// with that directory's path for checks after it is consumed.
fn preview_dir() -> (tempfile::TempDir, PreviewDir, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    let gateway = root.path().join("g");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&gateway)
        .expect("a gateway directory");
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview directory");
    let path = dir.path().to_path_buf();
    (temp, dir, path)
}

/// A fake tool: `/bin/sh` running `script` with the step's arguments; the
/// root's `chmod` and `ls` steps run the same script (their first argument
/// is `-h` and `-lde`). The mount point's `ls -lde` is answered before
/// `script` runs: by the real `ls` on macOS, and with a clean line
/// elsewhere (`ls` cannot show ACLs there).
fn fake(base: &Path, script: &str) -> Hdiutil {
    let file = base.join("fake-hdiutil.sh");
    std::fs::write(&file, format!("{}{script}", acl_listing())).expect("write the fake tool");
    Hdiutil {
        program: PathBuf::from("/bin/sh"),
        lead: vec![file.into_os_string()],
        create: Duration::from_secs(5),
        attach: Duration::from_secs(5),
        detach: Duration::from_secs(1),
        forced: Duration::from_secs(1),
        info: Duration::from_secs(5),
        pause: Duration::from_secs(1),
        chmod: PathBuf::from("/bin/sh"),
        ls: PathBuf::from("/bin/sh"),
        reserve: 0,
        hold: None,
    }
}

/// The shell line a fake tool answers `ls -lde <path>` with.
fn acl_listing() -> &'static str {
    if cfg!(target_os = "macos") {
        "[ \"$1\" = -lde ] && exec /bin/ls -lde \"$2\"\n"
    } else {
        "[ \"$1\" = -lde ] && echo 'd---------  2 me  staff  64 x /p/home' && exit 0\n"
    }
}

/// Makes the image file (the last argument) and exits 0 at every step but
/// `failing`; mounts nothing.
fn script(failing: &str) -> String {
    format!(
        "for a; do last=$a; done\n\
         [ \"$1\" = {failing} ] && exit 1\n\
         [ \"$1\" = create ] && : > \"$last\"\n\
         exit 0\n"
    )
}

/// The shell line with which a fake tool lists no attached image.
const NOTHING_LISTED: &str = "[ \"$1\" = info ] && echo '<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>' && exit 0\n";

fn step(made: Result<Image, Refusal>) -> String {
    match made {
        Err(Refusal::Step(text)) => text,
        Err(other) => panic!("expected a step refusal, got {other:?}"),
        Ok(_) => panic!("expected a refusal, the image was made"),
    }
}

#[test]
fn the_system_tool_is_hdiutil_by_absolute_path_with_fixed_deadlines() {
    let tool = Hdiutil::system();
    assert_eq!(tool.program, Path::new("/usr/bin/hdiutil"));
    assert!(
        tool.lead.is_empty(),
        "no leading arguments for the real tool"
    );
    assert_eq!(
        [
            tool.create,
            tool.attach,
            tool.detach,
            tool.forced,
            tool.info
        ],
        [30, 30, 10, 5, 10].map(Duration::from_secs)
    );
    assert_eq!(tool.chmod, Path::new("/bin/chmod"));
    assert_eq!(tool.ls, Path::new("/bin/ls"));
}

#[test]
fn a_missing_tool_refuses_by_name_and_cleans_up() {
    let (temp, dir, path) = preview_dir();
    let mut tool = fake(temp.path(), &script("none"));
    tool.program = temp.path().join("no-such-tool");
    let made = Image::make(&tool, dir);
    assert!(
        matches!(made, Err(Refusal::MissingTool("hdiutil"))),
        "{made:?}"
    );
    assert!(!path.exists(), "the preview directory is removed");
}

#[test]
fn the_image_disk_is_the_first_entry_of_the_attach_output() {
    // As printed by hdiutil attach on macOS 27.2 (padding, then a tab).
    let printed = b"/dev/disk4          \tGUID_partition_scheme          \t\n\
                    /dev/disk4s1        \tApple_APFS                     \t\n\
                    /dev/disk5          \tEF57347C-0000-11AA-AA11-0030654\t\n\
                    /dev/disk5s1        \t41504653-0000-11AA-AA11-0030654\t/tmp/p/home\n";
    let disk = |printed: &[u8]| {
        super::super::home::ImageDisk::from_attach_output(printed).map(|d| d.path().to_path_buf())
    };
    assert_eq!(disk(printed), Some(PathBuf::from("/dev/disk4")));
    for other in [
        &b""[..],
        b"\n/dev/disk4\tGUID\n",
        b"/dev/disk4s1\tApple_APFS\n",
        b"hdiutil: attach failed\n",
        b"/dev/disk\tGUID\n",
    ] {
        assert_eq!(disk(other), None, "{:?}", String::from_utf8_lossy(other));
    }
}

#[test]
fn a_failed_create_refuses_naming_it_and_cleans_up() {
    let (temp, dir, path) = preview_dir();
    let failing = format!("{NOTHING_LISTED}{}", script("create"));
    let text = step(Image::make(&fake(temp.path(), &failing), dir));
    assert!(text.contains("creating the preview home image"), "{text}");
    assert!(!path.exists(), "nothing is left behind");
    // With no listing to read, the image may be attached: the folder stays.
    let (temp, dir, path) = preview_dir();
    let text = step(Image::make(&fake(temp.path(), &script("create")), dir));
    assert!(text.contains("creating the preview home image"), "{text}");
    assert!(path.is_dir(), "left for the next gateway run");
}

#[test]
fn an_attach_without_a_confirmed_mount_leaves_everything_for_the_sweep() {
    let cases = [
        ("attach", "attaching the preview home image"),
        // Every step exits 0, yet nothing is mounted: the home is refused.
        ("none", "not mounted"),
    ];
    for (failing, named) in cases {
        let (temp, dir, path) = preview_dir();
        let text = step(Image::make(&fake(temp.path(), &script(failing)), dir));
        assert!(text.contains(named), "{failing}: {text}");
        // The image may still be attached somewhere: nothing is removed.
        let image_kept = path.join("home.sparseimage").is_file();
        let mount_kept = path.join("home").is_dir();
        reopen_mount_point(&path);
        assert!(image_kept, "{failing}: the image file stays");
        assert!(mount_kept, "{failing}: the mount point stays");
    }
}

#[test]
fn a_replaced_directory_never_reaches_the_tool() {
    let (temp, dir, path) = preview_dir();
    let marker = temp.path().join("ran");
    let tool = fake(
        temp.path(),
        &format!(": > '{}'\nexit 0\n", marker.display()),
    );
    std::fs::rename(&path, temp.path().join("moved")).expect("move the made directory away");
    std::fs::create_dir(&path).expect("a stranger at the name");
    std::fs::write(path.join("theirs"), b"x").expect("the stranger's file");
    let text = step(Image::make(&tool, dir));
    assert!(text.contains("no longer the one"), "{text}");
    assert!(
        !marker.exists(),
        "the tool never ran on the stranger's path"
    );
    assert!(path.join("theirs").exists(), "the stranger is untouched");
}

#[test]
fn a_hung_step_is_ended_at_its_deadline() {
    let (temp, dir, path) = preview_dir();
    let mut tool = fake(temp.path(), &format!("{NOTHING_LISTED}exec sleep 30\n"));
    tool.create = Duration::from_secs(1);
    let started = Instant::now();
    let text = step(Image::make(&tool, dir));
    let elapsed = started.elapsed();
    assert!(text.contains("creating the preview home image"), "{text}");
    // The fake sleeps 30 s: ending well before that shows the deadline cut it.
    assert!(
        elapsed < Duration::from_secs(20),
        "the hung create was not waited out: {elapsed:?}"
    );
    assert!(!path.exists());
}

#[test]
fn an_attach_that_times_out_leaves_the_directory_for_the_sweep() {
    let (temp, dir, path) = preview_dir();
    let log = temp.path().join("calls");
    let mut tool = fake(
        temp.path(),
        &format!(
            "echo \"$1\" >> '{}'\n\
             for a; do last=$a; done\n\
             [ \"$1\" = create ] && : > \"$last\" && exit 0\n\
             [ \"$1\" = attach ] && exec sleep 30\n\
             exit 0\n",
            log.display()
        ),
    );
    tool.attach = Duration::from_secs(1);
    let text = step(Image::make(&tool, dir));
    assert!(text.contains("attaching the preview home image"), "{text}");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !calls.contains("detach"),
        "a timeout touches nothing: {calls:?}"
    );
    // A late attach could still mount there: nothing is removed on a guess.
    let image_kept = path.join("home.sparseimage").is_file();
    let mount_kept = path.join("home").is_dir();
    reopen_mount_point(&path);
    assert!(image_kept, "the image file stays for the sweep");
    assert!(mount_kept, "the mount point stays for the sweep");
}

/// Give a kept mode-0000 mount point its owner's access back, so the
/// temporary tree can be cleaned up after the row.
fn reopen_mount_point(preview: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(preview.join("home"), std::fs::Permissions::from_mode(0o700));
}

/// Give a mode-0000 folder its owner's access back.
#[cfg(target_os = "macos")]
fn reopen_folder(folder: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700));
}

#[cfg(target_os = "macos")]
#[test]
fn a_timed_out_attach_that_did_mount_is_not_detached_or_removed() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    // The real tool, except that its attach only marks that it began and
    // then outlives its deadline; every call is logged. The row itself does
    // the real attach meanwhile, as a child it holds, kills and reaps at a
    // bound, so the volume really mounts while the make waits.
    let log = temp.path().join("calls");
    let began = temp.path().join("attach-began");
    let mut tool = fake(
        temp.path(),
        &format!(
            "echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = attach ]; then\n\
               : > '{began}'\n\
               exec sleep 30\n\
             fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            log = log.display(),
            began = began.display()
        ),
    );
    tool.create = Duration::from_secs(30);
    tool.attach = Duration::from_secs(10);
    // The system's detach deadline: the plain tries share it.
    tool.detach = Duration::from_secs(10);
    let home = path.join("home");
    let image = path.join("home.sparseimage");
    let late = {
        let (home, image, began) = (home.clone(), image.clone(), began.clone());
        let wait_for_begin = tool.create + Duration::from_secs(5);
        std::thread::spawn(move || {
            let end = Instant::now() + wait_for_begin;
            while !began.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !began.exists() {
                return (Ended::Failed, None);
            }
            // The make's attach began now; its deadline runs from here.
            let attach_began = Instant::now();
            let mut attach = std::process::Command::new("/usr/bin/hdiutil");
            attach
                .args(["attach", "-quiet", "-nobrowse", "-noautoopen"])
                .args(["-owners", "on", "-mountpoint"])
                .arg(&home)
                .arg(&image);
            let ended = bounded(&mut attach, Duration::from_secs(25));
            (ended, Some(attach_began.elapsed()))
        })
    };
    let made = Image::make(&tool, dir);
    let (late_attach, mounted_after) = late.join().unwrap_or((Ended::Unreaped, None));
    let calls = std::fs::read_to_string(&log);
    let left = path.exists();
    // Clean up only what the make left, and only once the late attach is
    // known to have ended.
    let cleaned =
        (left && late_attach != Ended::Unreaped).then(|| cleanup_detach(&home, temp.path()));
    match &cleaned {
        Some(Ok(())) => reopen_mount_point(&path),
        None if !left => {}
        _ => keep(temp),
    }
    let text = step(made);
    assert!(text.contains("attaching the preview home image"), "{text}");
    assert_eq!(late_attach, Ended::Ok, "the late attach really mounted");
    let mounted_after = mounted_after.expect("the attach began");
    assert!(
        mounted_after < tool.attach,
        "the volume was mounted before the make's attach deadline: {mounted_after:?}"
    );
    let calls = calls.expect("the call log is readable");
    let steps: Vec<&str> = calls
        .lines()
        .map(|line| line.split_whitespace().next().unwrap_or(""))
        .collect();
    // After the timeout: a read that finds our one entry here, then up to
    // three plain tries, each right after a fresh read.
    assert_eq!(steps[..2], ["create", "attach"], "{calls:?}");
    let detaches = steps.iter().filter(|s| **s == "detach").count();
    assert!((1..=3).contains(&detaches), "plain tries: {calls:?}");
    assert!(
        steps
            .windows(2)
            .all(|pair| pair[1] != "detach" || pair[0] == "info"),
        "every detach follows a fresh read: {calls:?}"
    );
    assert!(!calls.contains("-force"), "never forced: {calls:?}");
    // Two outcomes are right. The plain tries freed the late mount and the
    // folder went; or the volume stayed busy past the tries' budget, and
    // then the image and its folder stayed (nothing removed under a mount),
    // which the row's own cleanup confirms by finding it still mounted.
    let freed_by_the_make = !left;
    assert!(
        freed_by_the_make || (image_kept_after(&path) && matches!(cleaned, Some(Ok(())))),
        "left in place but not found mounted; the row's own cleanup: {cleaned:?}, calls: {calls:?}"
    );
}

/// The image file is still in the preview folder at `path`.
#[cfg(target_os = "macos")]
fn image_kept_after(path: &Path) -> bool {
    path.join("home.sparseimage").is_file()
}

/// Run `command` (output discarded) as a child this test holds: true for a
/// zero exit within `limit`; past it the child is killed and reaped, so no
/// test leaves a tool running on the machine.
#[cfg(target_os = "macos")]
fn bounded(command: &mut std::process::Command, limit: Duration) -> Ended {
    let end = Instant::now() + limit;
    let Ok(mut child) = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return Ended::Failed;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ended::Ok,
            Ok(Some(_)) => return Ended::Failed,
            Ok(None) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                // Killed, then reaped on a thread of its own: the row waits
                // only a short grace for the exit, never without bound.
                let _ = child.kill();
                let (reaped, exited) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _ = child.wait();
                    let _ = reaped.send(());
                });
                return match exited.recv_timeout(Duration::from_secs(5)) {
                    Ok(()) => Ended::Failed,
                    Err(_) => Ended::Unreaped,
                };
            }
        }
    }
}

/// How a bounded tool call ended.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// A zero exit within the limit.
    Ok,
    /// A nonzero exit, a failed start, or killed past the limit and reaped.
    Failed,
    /// Killed past the limit and not seen to exit within the grace: the
    /// fixture it acted on must not be touched.
    Unreaped,
}

/// [`bounded`], true only for a zero exit within the limit.
#[cfg(target_os = "macos")]
fn ran(command: &mut std::process::Command, limit: Duration) -> bool {
    bounded(command, limit) == Ended::Ok
}

/// Keep a row's temporary tree on disk (an image may still be attached or
/// mounted in it), naming it so a leftover can be found and cleaned by hand.
#[cfg(target_os = "macos")]
fn keep(temp: tempfile::TempDir) {
    eprintln!(
        "kept for manual cleanup (an image may still be attached): {}",
        temp.path().display()
    );
    std::mem::forget(temp);
}

/// Detach whatever is mounted at our own mount point `mount` when a row
/// cleans up: plain, then forced, and the pair again every 2 s, inside one
/// 30 s deadline that is checked before each command and bounds it, since a
/// volume mounted a moment ago can still be busy. A command killed at that
/// bound is then given up to 5 s to be reaped, so the whole cleanup can
/// take up to 35 s. On failure, the tool's last message (kept in `scratch`).
#[cfg(target_os = "macos")]
fn cleanup_detach(mount: &Path, scratch: &Path) -> Result<(), String> {
    let said = scratch.join("cleanup-detach.err");
    let end = Instant::now() + Duration::from_secs(30);
    let left = || end.saturating_duration_since(Instant::now());
    while !left().is_zero() {
        for script in [
            "exec /usr/bin/hdiutil detach -quiet \"$1\" 2> \"$2\"",
            "exec /usr/bin/hdiutil detach -quiet -force \"$1\" 2> \"$2\"",
        ] {
            if left().is_zero() {
                break;
            }
            let mut detach = std::process::Command::new("/bin/sh");
            detach.arg("-c").arg(script).arg("sh").arg(mount).arg(&said);
            if ran(&mut detach, Duration::from_secs(10).min(left())) {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(2).min(left()));
    }
    let message = std::fs::read_to_string(&said).unwrap_or_default();
    Err(format!(
        "hdiutil detach of {}: {}",
        mount.display(),
        message.trim()
    ))
}

/// How filling the home ended.
#[cfg(target_os = "macos")]
#[derive(Debug)]
enum Filled {
    /// The 1 GiB-plus-margin total was written: the image did not stop it.
    Total,
    /// A write or sync failed with this error.
    Failed(std::io::Error),
}

/// Write files of at most 256 MiB each into `home`, every write limited to
/// what the file and a 1 GiB-plus-margin total still allow, until a write
/// fails, the total is reached or `until` passes (a timed-out error); the
/// bytes written and how it ended. Never panics, so the caller always
/// reaches its detach.
#[cfg(target_os = "macos")]
fn fill(home: &Path, until: Instant) -> (u64, Filled) {
    use std::io::Write as _;
    const PER_FILE: u64 = 256 << 20;
    const TOTAL: u64 = (1 << 30) + (64 << 20);
    let chunk = vec![0xA5u8; 8 << 20];
    let mut total = 0u64;
    let mut n = 0u32;
    while total < TOTAL {
        let mut file = match std::fs::File::create(home.join(format!("fill-{n}"))) {
            Ok(file) => file,
            Err(e) => return (total, Filled::Failed(e)),
        };
        n += 1;
        let mut in_file = 0u64;
        while in_file < PER_FILE && total < TOTAL {
            if Instant::now() >= until {
                return (total, Filled::Failed(std::io::ErrorKind::TimedOut.into()));
            }
            let room = (PER_FILE - in_file).min(TOTAL - total);
            let len = usize::try_from(room).map_or(chunk.len(), |r| r.min(chunk.len()));
            match file.write(&chunk[..len]) {
                Ok(0) => return (total, Filled::Failed(std::io::ErrorKind::WriteZero.into())),
                Err(e) => return (total, Filled::Failed(e)),
                Ok(written) => {
                    let written = written as u64;
                    in_file += written;
                    total += written;
                }
            }
        }
        if let Err(e) = file.sync_all() {
            return (total, Filled::Failed(e));
        }
    }
    (total, Filled::Total)
}

/// Bytes free to this user on the filesystem holding `path`.
#[cfg(target_os = "macos")]
fn free_bytes(path: &Path) -> u64 {
    let stat = rustix::fs::statvfs(path).expect("statvfs");
    stat.f_bavail * stat.f_frsize
}

/// The real-`hdiutil` rows run one at a time: parallel attaches and
/// detaches contend in the disk-image system, and a busy plain detach would
/// make a row's outcome depend on its neighbours.
#[cfg(target_os = "macos")]
fn serial() -> std::sync::MutexGuard<'static, ()> {
    super::real_tool_rows()
}

/// The real image in `dir`. A refused make may leave an attach unresolved,
/// so the temporary tree is forgotten before the panic: its cleanup must
/// never walk into a volume that may still be mounted.
#[cfg(target_os = "macos")]
fn real_image(
    tool: &Hdiutil,
    dir: PreviewDir,
    temp: tempfile::TempDir,
) -> (Image, tempfile::TempDir) {
    match Image::make(tool, dir) {
        Ok(image) => (image, temp),
        Err(refusal) => {
            keep(temp);
            panic!("hdiutil makes the home: {refusal:?}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_real_image_bounds_the_home_at_one_gib_and_detaches_plainly() {
    use super::Detached;
    const MIB: u64 = 1 << 20;
    const ENOSPC: i32 = 28;
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    // The host has room for the whole bounded write, so a full host disk
    // cannot pose as the image's limit.
    let host_free = free_bytes(temp.path());
    assert!(
        host_free > 2048 * MIB,
        "the host needs 2 GiB free for this row: {} MiB",
        host_free / MIB
    );
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let home = image.home().path().to_path_buf();
    // A second image, attached without a mount, so the live listing holds
    // another entry beside ours. Its disk is read from its own attach
    // output, not through the listing reader, so a reader bug cannot leave
    // it attached.
    let other = temp.path().join("other.sparseimage");
    let printed = temp.path().join("other-attach.txt");
    let other_created = ran(
        std::process::Command::new("/usr/bin/hdiutil")
            .args([
                "create", "-quiet", "-size", "16m", "-type", "SPARSE", "-fs", "APFS",
            ])
            .arg(&other),
        Duration::from_secs(30),
    );
    // An attach was tried once the image exists, whether or not it reported
    // success in time: from then on only a confirmed detach frees the tree.
    let other_attached = other_created
        && ran(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exec /usr/bin/hdiutil attach -nobrowse -nomount \"$1\" > \"$2\"")
                .arg("sh")
                .arg(&other)
                .arg(&printed),
            Duration::from_secs(30),
        );
    let other_disk = std::fs::read(&printed).ok().and_then(|bytes| {
        super::super::home::ImageDisk::from_attach_output(&bytes).map(|d| d.path().to_path_buf())
    });
    // The live listing binds our image once, at our mount point, on the disk
    // our attach printed, and the other image's disk is not ours.
    let live = super::bound(&tool, &path.join("home.sparseimage"));
    let bound_here = live
        .only_at(&home)
        .is_some_and(|one| one.holds(image.device(), None));
    let other_separate = other_disk.as_ref().is_some_and(|disk| !live.ties(disk));
    // And the listing ties the second image to the disk its own attach
    // reported.
    let other_bound = other_disk.as_ref().is_some_and(|disk| {
        super::bound(&tool, &other)
            .sole()
            .is_some_and(|entry| entry.holds(disk, None))
    });
    let other_freed = other_disk.as_ref().is_some_and(|disk| {
        ran(
            std::process::Command::new("/usr/bin/hdiutil")
                .args(["detach", "-quiet"])
                .arg(disk),
            Duration::from_secs(10),
        )
    });
    // The volume's own size, read independently of the writes.
    let capacity = rustix::fs::statvfs(&home).map(|s| s.f_blocks * s.f_frsize);
    let (written, ended) = fill(&home, Instant::now() + Duration::from_secs(180));
    // Detached before any assertion, so a failing one leaves nothing mounted.
    let detached = image.detach(&tool);
    if detached != Detached::Plain || (other_created && !other_freed) {
        // Never let the temporary tree's cleanup walk into a volume, ours or
        // the second image's, whose detach was not confirmed.
        keep(temp);
    }
    assert_eq!(detached, Detached::Plain, "the plain detach ends it");
    assert!(bound_here, "the live listing binds our disk here: {live:?}");
    assert!(other_attached, "a second image is attached (control)");
    assert!(
        other_separate,
        "the other image is its own entry: {other_disk:?}"
    );
    assert!(
        other_bound,
        "the listing ties the second image to its own disk: {other_disk:?}"
    );
    assert!(other_freed, "the second image detaches");
    assert!(
        !home.exists() && !path.exists(),
        "home and directory are gone"
    );
    let capacity = capacity.expect("statvfs on the mounted home");
    assert!(
        capacity <= 1024 * MIB,
        "the volume is at most 1 GiB: {} MiB",
        capacity / MIB
    );
    assert!(
        matches!(&ended, Filled::Failed(e) if e.raw_os_error() == Some(ENOSPC)),
        "writing stopped on a full volume, not another error: {ended:?}"
    );
    assert!(
        written >= 900 * MIB,
        "the first 900 MiB fit (positive control): wrote {} MiB",
        written / MIB
    );
    assert!(
        written < 1024 * MIB,
        "writing stopped below 1 GiB: wrote {} MiB",
        written / MIB
    );
}

/// Detach `mount` with the real tool directly, as a detach from outside the
/// gateway would; true on a zero exit within 10 s.
#[cfg(target_os = "macos")]
fn raw_detach(mount: &Path) -> bool {
    ran(
        std::process::Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet"])
            .arg(mount),
        Duration::from_secs(10),
    )
}

/// Unmount the volume at `mount` with diskutil, leaving its disks attached,
/// as an unmount from outside would; true on a zero exit within 10 s.
#[cfg(target_os = "macos")]
fn outside_unmount(mount: &Path) -> bool {
    ran(
        std::process::Command::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg(mount),
        Duration::from_secs(10),
    )
}

/// Free our `image`'s `disk` for real, never by force: at most three tries in
/// 30 s, each only while a fresh listing still ties the two (a number can be
/// reused). Returns each try's exit, "killed" when the bound ended it.
#[cfg(target_os = "macos")]
fn free_disk(disk: &Path, image: &Path, scratch: &Path) -> Vec<String> {
    let exit_file = scratch.join("cleanup-exit");
    let end = Instant::now() + Duration::from_secs(30);
    let left = || end.saturating_duration_since(Instant::now());
    let mut exits: Vec<String> = Vec::new();
    while exits.len() < 3 && exits.last().is_none_or(|exit| exit != "0") {
        if !exits.is_empty() {
            std::thread::sleep(Duration::from_secs(2).min(left()));
        }
        let ours = super::bound_after_attach(&Hdiutil::system(), image).ties(disk);
        if !ours || left().is_zero() {
            break;
        }
        let _ = std::fs::remove_file(&exit_file);
        let mut detach = std::process::Command::new("/bin/sh");
        detach
            .arg("-c")
            .arg("/usr/bin/hdiutil detach -quiet \"$1\" > /dev/null 2>&1; echo $? > \"$2\"")
            .arg("sh")
            .arg(disk)
            .arg(&exit_file);
        let _ = ran(&mut detach, Duration::from_secs(10).min(left()));
        exits.push(
            std::fs::read_to_string(&exit_file)
                .map_or_else(|_| "killed".to_owned(), |text| text.trim().to_owned()),
        );
    }
    exits
}

/// macOS can keep a disk busy past every try, so two endings are right: freed
/// with no warning, or kept, named, and freed by a later detach. That one
/// refusal leads to another try is `home_detach_tests.rs`'s row to prove.
#[cfg(target_os = "macos")]
#[test]
fn an_unmounted_volume_refused_once_is_freed_or_kept_and_named() {
    use super::Detached;
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let device = image.device().to_path_buf();
    let mut unmount = std::process::Command::new("/usr/sbin/diskutil");
    let unmounted = ran(
        unmount.arg("unmount").arg(path.join("home")),
        Duration::from_secs(60),
    );
    // The first detach is refused; every later step is the real tool.
    let log = temp.path().join("detaches");
    let mut once = fake(
        temp.path(),
        &format!(
            "if [ \"$1\" = detach ]; then echo \"$*\" >> '{log}'\n\
               [ $(wc -l < '{log}') -eq 1 ] && echo 'hdiutil: detach failed - Resource busy' >&2 && exit 16\n\
             fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            log = log.display()
        ),
    );
    once.detach = Duration::from_secs(10);
    let (detached, warnings) = crate::test_log_capture::capture_warnings(|| image.detach(&once));
    let kept = path.join("home.sparseimage").is_file();
    let later =
        detached == Detached::Failed && (0..5).any(|_| image.detach(&tool) != Detached::Failed);
    let free = !device.exists() && !path.exists();
    if !free {
        keep(temp);
    }
    let tries = std::fs::read_to_string(&log).unwrap_or_default();
    let said = format!("{detached:?}, tries {tries}, said {warnings}");
    assert!(unmounted, "diskutil unmounts the volume");
    assert!(tries.lines().count() > 1, "tried again: {said}");
    assert!(!tries.contains("-force"), "never forced: {said}");
    let warned = warnings
        .lines()
        .find(|l| l.contains("may still be attached"));
    match detached {
        Detached::Plain | Detached::NotMounted => assert!(warned.is_none(), "{said}"),
        Detached::Failed => {
            let image_file = path.join("home.sparseimage").display().to_string();
            assert!(kept, "the folder stays: {said}");
            assert!(warned.is_some_and(|l| l.contains(&image_file)), "{said}");
            assert!(later, "a later detach frees it: {said}");
        }
        Detached::Forced => panic!("not ours to force: {said}"),
    }
    assert!(free, "the disk and the folder are gone in the end: {said}");
}

/// More real-tool rows, with this file's fixtures and bounded helpers.
#[cfg(target_os = "macos")]
#[path = "home_image_live_tests.rs"]
mod live;
