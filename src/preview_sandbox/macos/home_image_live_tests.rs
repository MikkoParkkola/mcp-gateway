// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview home's disk image with the real `hdiutil`, on macOS only:
//! detaches that fail or meet an outside unmount, oversized volumes, a bare
//! mount point after the volume goes away, and the root's ACL step. The
//! fixtures and bounded helpers are the parent rows' own.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::time::Duration;

use super::super::super::home::{PreviewDir, Root};
use super::super::leftovers::{GatewayFolder, clear_leftovers};
use super::super::{Detached, Hdiutil, Image};
use super::{
    fake, keep, outside_unmount, preview_dir, ran, raw_detach, real_image, reopen_folder,
    reopen_mount_point, serial, step,
};

#[test]
fn the_reader_accepts_this_machines_whole_listing() {
    // Before any image of ours is attached: whatever the machine has
    // attached (on a CI runner, Xcode's simulator runtimes) must not make
    // the listing unknown, or every preview there would refuse.
    let _serial = serial();
    let temp = tempfile::tempdir().expect("a temporary base");
    let probe = temp.path().join("not-attached.sparseimage");
    std::fs::write(&probe, b"x").expect("a file that is attached nowhere");
    let system = Hdiutil::system();
    let printed =
        super::super::listing(&system, std::time::Instant::now() + Duration::from_secs(10))
            .expect("a complete listing");
    let entries = printed
        .windows(b"<key>image-path</key>".len())
        .filter(|w| *w == b"<key>image-path</key>")
        .count();
    // Written to the stderr handle directly: the harness keeps a passing
    // row's eprintln! output out of the log, but not this.
    let _ = writeln!(
        std::io::stderr(),
        "hdiutil listing: attached images = {entries}"
    );
    assert_eq!(
        super::super::binding(&printed, &probe),
        super::super::Binding::Entries(Vec::new()),
        "the reader accepts every entry here, and none is ours"
    );
}

#[test]
fn a_detach_that_fails_keeps_the_directory() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let home = image.home().path().to_path_buf();
    let broken = fake(temp.path(), "exit 1\n");
    let failed = image.detach(&broken);
    let kept = path.join("home.sparseimage").is_file() && home.is_dir();
    // The image is still held: the same handle retries with the real tool.
    let retried = image.detach(&tool);
    if retried == Detached::Failed {
        keep(temp);
    }
    assert_eq!(failed, Detached::Failed);
    assert!(kept, "the image and the mount point stay in place");
    // Plain or forced: either is a detach verified gone.
    assert!(
        matches!(retried, Detached::Plain | Detached::Forced),
        "a retry detaches it: {retried:?}"
    );
    assert!(!path.exists(), "and tears the directory down");
}

#[test]
fn a_recorded_device_not_mounted_here_gets_a_plain_detach_and_never_a_forced_one() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let home = image.home().path().to_path_buf();
    // A tool whose detach always fails, logging every detach; its listing
    // is the real one, so the binding is read for real.
    let log = temp.path().join("calls");
    let mut refusing = fake(
        temp.path(),
        &format!(
            "[ \"$1\" = info ] && exec /usr/bin/hdiutil \"$@\"\necho \"$*\" >> '{}'\nexit 1\n",
            log.display()
        ),
    );
    // The teardown's own budgets: the plain tries share 10 s.
    refusing.detach = Duration::from_secs(10);
    refusing.forced = Duration::from_secs(5);
    let unmounted = outside_unmount(&home);
    let (refused, warnings) = crate::test_log_capture::capture_warnings(|| image.detach(&refusing));
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    // Clean up with the real tool through the same handle.
    let cleaned = image.detach(&tool);
    if cleaned == Detached::Failed {
        keep(temp);
    }
    assert!(unmounted, "diskutil unmounts the volume");
    assert_eq!(refused, Detached::Failed);
    assert_eq!(calls.lines().count(), 3, "three plain tries: {calls:?}");
    assert!(!calls.contains("-force"), "never forced: {calls:?}");
    let warned = warnings
        .lines()
        .filter(|l| l.contains("may still be attached"))
        .count();
    assert_eq!(warned, 1, "one warning: {warnings}");
    assert_eq!(
        cleaned,
        Detached::Plain,
        "the real tool detaches it plainly"
    );
    assert!(!path.exists());
}

#[test]
fn a_volume_unmounted_from_outside_is_detached_by_device_before_the_image_goes() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let home = image.home().path().to_path_buf();
    let device = image.device().to_path_buf();
    // The real tool, noting whether the image file still existed when the
    // detach ran.
    let marker = temp.path().join("image-present-at-detach");
    let image_file = path.join("home.sparseimage");
    let mut watching = fake(
        temp.path(),
        &format!(
            "[ \"$1\" = detach ] && [ -f '{}' ] && : > '{}'\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            image_file.display(),
            marker.display()
        ),
    );
    watching.detach = Duration::from_secs(10);
    watching.forced = Duration::from_secs(5);
    // Unmounts the volume but leaves the image's devices attached.
    let unmounted = outside_unmount(&home);
    let attached_after_unmount = device.exists();
    let detached = image.detach(&watching);
    if detached == Detached::Failed {
        keep(temp);
    }
    assert!(unmounted, "diskutil unmounts the volume");
    assert!(attached_after_unmount, "the device outlives the unmount");
    assert_eq!(detached, Detached::Plain, "the recorded device is detached");
    assert!(
        marker.exists(),
        "the image was still there when the device was detached"
    );
    assert!(!device.exists(), "the device is gone");
    assert!(
        !path.exists(),
        "then the image and the directory are removed"
    );
}

/// Detach `disk` for real, plain and bounded: it is no longer mounted here,
/// so the forced detach is not ours to use. A disk unmounted a moment ago can
/// still be busy: up to three tries, 2 s apart, inside one 30 s bound. Each
/// try's exit is returned ("killed" when the bound ended it), the first one
/// printed.
fn free_disk(disk: &str, base: &std::path::Path) -> Vec<String> {
    let exit_file = base.join("cleanup-exit");
    let end = std::time::Instant::now() + Duration::from_secs(30);
    let mut exits: Vec<String> = Vec::new();
    while exits.len() < 3 && exits.last().is_none_or(|exit| exit != "0") {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        if !exits.is_empty() {
            std::thread::sleep(Duration::from_secs(2).min(left));
        }
        let _ = std::fs::remove_file(&exit_file);
        let mut detach = std::process::Command::new("/bin/sh");
        detach
            .arg("-c")
            .arg("/usr/bin/hdiutil detach -quiet \"$1\" > /dev/null 2>&1; echo $? > \"$2\"")
            .arg("sh")
            .arg(disk)
            .arg(&exit_file);
        let _ = ran(&mut detach, Duration::from_secs(10).min(left));
        exits.push(
            std::fs::read_to_string(&exit_file)
                .map_or_else(|_| "killed".to_owned(), |text| text.trim().to_owned()),
        );
    }
    let _ = writeln!(
        std::io::stderr(),
        "CLEANUP-DETACH first-try-exit={} tries={}",
        exits.first().map_or("none", String::as_str),
        exits.len()
    );
    exits
}

#[test]
fn a_refused_volume_unmounted_but_still_attached_keeps_its_image() {
    use std::os::unix::fs::MetadataExt as _;
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    // The real tool, except that create makes a 2 GiB image (refused at
    // attach) and detach only unmounts the volume, leaving its disk
    // attached, and fails; the disk it was asked for and the first detach's
    // unmount (up to three tries, a busy volume just after the attach) are
    // logged with the last status and output. A later plain try, for the
    // entry now attached with no mount, finds nothing left to unmount.
    let disk_log = temp.path().join("disk");
    let status_log = temp.path().join("unmount-status");
    let mut tool = fake(
        temp.path(),
        &format!(
            "for a; do last=$a; done\n\
             if [ \"$1\" = create ]; then\n\
               exec /usr/bin/hdiutil create -quiet -size 2g -type SPARSE -fs APFS \"$last\"\n\
             fi\n\
             if [ \"$1\" = detach ]; then\n\
               echo \"$last\" > '{disk}'\n\
               if [ ! -e '{status}' ]; then\n\
                 for try in 1 2 3; do\n\
                   /usr/sbin/diskutil unmount '{home}' > '{said}' 2>&1\n\
                   unmounted=$?\n\
                   [ $unmounted = 0 ] && break\n\
                   sleep 1\n\
                 done\n\
                 echo $unmounted > '{status}'\n\
               fi\n\
               exit 1\n\
             fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            disk = disk_log.display(),
            home = path.join("home").display(),
            status = status_log.display(),
            said = temp.path().join("unmount-output").display()
        ),
    );
    tool.create = Duration::from_secs(30);
    tool.attach = Duration::from_secs(30);
    // Room for the set-up's three unmount tries inside the first detach.
    tool.detach = Duration::from_secs(20);
    tool.forced = Duration::from_secs(5);
    let made = Image::make(&tool, dir);
    let image_kept = path.join("home.sparseimage").is_file();
    let unmount_status = std::fs::read_to_string(&status_log).unwrap_or_default();
    let unmount_said =
        std::fs::read_to_string(temp.path().join("unmount-output")).unwrap_or_default();
    let bare = match (
        std::fs::metadata(&path),
        std::fs::symlink_metadata(path.join("home")),
    ) {
        (Ok(p), Ok(m)) => p.dev() == m.dev(),
        _ => false,
    };
    let disk = std::fs::read_to_string(&disk_log).unwrap_or_default();
    let exits = free_disk(disk.trim(), temp.path());
    let freed = exits.last().is_some_and(|exit| exit == "0");
    if freed {
        reopen_mount_point(&path);
    } else {
        keep(temp);
    }
    let text = step(made);
    assert!(text.contains("1 GiB"), "{text}");
    assert_eq!(
        unmount_status.trim(),
        "0",
        "the volume was unmounted: {unmount_said}"
    );
    assert!(bare, "the mount point was bare before the cleanup");
    assert!(
        image_kept,
        "the image stays while its disk may still be attached"
    );
    assert!(
        freed,
        "the disk was still attached, and detaches for real: exits {exits:?}"
    );
}

#[test]
fn a_volume_larger_than_the_bound_is_refused_and_detached() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    // The real tool, except that create makes a 2 GiB image.
    let mut tool = fake(
        temp.path(),
        "for a; do last=$a; done\n\
         if [ \"$1\" = create ]; then\n\
           exec /usr/bin/hdiutil create -quiet -size 2g -type SPARSE -fs APFS \"$last\"\n\
         fi\n\
         exec /usr/bin/hdiutil \"$@\"\n",
    );
    tool.create = Duration::from_secs(30);
    tool.attach = Duration::from_secs(30);
    tool.detach = Duration::from_secs(10);
    tool.forced = Duration::from_secs(5);
    let made = Image::make(&tool, dir);
    let left = path.exists();
    if left {
        keep(temp);
    }
    let text = step(made);
    assert!(text.contains("1 GiB"), "{text}");
    assert!(!left, "the oversized volume is detached and torn down");
}

#[test]
fn an_unmounted_home_refuses_writes_and_teardown_still_completes() {
    use std::os::unix::fs::MetadataExt as _;
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let home = image.home().path().to_path_buf();
    let image_file = path.join("home.sparseimage");
    let image_mode = std::fs::metadata(&image_file).map(|m| m.mode() & 0o7777);
    let wrote_mounted = std::fs::write(home.join("f"), b"x").is_ok();
    // The volume goes away under the preview, as a detach from outside would.
    let unmounted = raw_detach(&home);
    if !unmounted {
        // Too slow or refused: tear down through the held image instead,
        // and keep the tree only if even that leaves something attached.
        if image.detach(&tool) == Detached::Failed {
            keep(temp);
        }
        panic!("the real tool detaches the volume from outside");
    }
    let wrote_bare = std::fs::write(home.join("g"), b"x").is_ok();
    let detached = image.detach(&tool);
    assert!(wrote_mounted, "the mounted volume is writable");
    assert_eq!(image_mode.ok(), Some(0o600), "the image file is owner-only");
    assert!(!wrote_bare, "the bare mount point refuses writes");
    assert_eq!(detached, Detached::NotMounted, "nothing left to detach");
    assert!(!path.exists(), "teardown still removes the directory");
}

#[test]
fn an_inheriting_acl_planted_on_the_root_is_cleared_before_any_preview() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    let planted = ran(
        std::process::Command::new("/bin/chmod")
            .arg("+a")
            .arg("everyone allow search,add_file,add_subdirectory,file_inherit,directory_inherit")
            .arg(root.path()),
        Duration::from_secs(10),
    );
    assert!(
        planted,
        "the inheriting entry is planted (positive control)"
    );
    // Control: before the root is cleared, the planted entry really lets a
    // write into a mode-0000 folder made below it.
    let control = root.path().join("control");
    std::fs::DirBuilder::new()
        .mode(0o000)
        .create(&control)
        .expect("a mode-0000 control folder");
    let control_wrote = std::fs::write(control.join("x"), b"x").is_ok();
    reopen_folder(&control);
    let _ = std::fs::remove_file(control.join("x"));
    let _ = std::fs::remove_dir(&control);
    assert!(
        control_wrote,
        "the planted entry grants the write it would leak"
    );
    super::super::root_acl::prepare_root(temp.path()).expect("the root's ACL is cleared");
    let gateway = root.path().join("g");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&gateway)
        .expect("a gateway directory");
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview directory");
    let mount = dir.make_mount_point().expect("the mount point");
    let listed = std::process::Command::new("/bin/ls")
        .arg("-lde")
        .arg(&mount)
        .output()
        .expect("list the mount point");
    let wrote = std::fs::write(mount.join("x"), b"x").is_ok();
    reopen_mount_point(dir.path());
    let text = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(
        text.lines().count(),
        1,
        "no ACL entry was inherited: {text}"
    );
    assert!(!wrote, "the bare mount point refuses writes");
}

#[test]
fn a_volume_still_mounted_is_left_though_the_listing_names_it_nowhere() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    // A dead gateway's folder, its free lock, and a real volume mounted in it.
    let folder = root.path().join("other");
    std::fs::write(folder.with_extension("lock"), b"").expect("a lock file");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .expect("a gateway folder");
    let dir = PreviewDir::make(&root, &folder, "p").expect("a preview folder");
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let own = GatewayFolder::make(&root).expect("our own folder");
    // A listing that names our image nowhere is not enough: the mount is.
    let blind = fake(
        temp.path(),
        "[ \"$1\" = info ] && echo '<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>'\nexit 0\n",
    );
    let (report, warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&blind, &root, &own, Duration::from_secs(20))
    });
    let kept = folder.join("p/home.sparseimage").is_file();
    let undone = image.detach(&tool);
    if !matches!(undone, Detached::Plain | Detached::Forced) {
        keep(temp);
    }
    assert_eq!((report.cleared, report.left), (0, 1), "{report:?}");
    assert!(kept, "the image stays");
    assert!(
        warnings.contains("no proof"),
        "left for want of evidence: {warnings}"
    );
}

/// Set in the child this row starts: where its root lives.
const CHILD_BASE: &str = "PREVIEW_LEFTOVER_CHILD_BASE";

#[test]
fn a_killed_gateways_attached_image_is_cleared_by_the_next_run() {
    if let Some(base) = std::env::var_os(CHILD_BASE) {
        // The child: a gateway run whose every tool step holds its lock as
        // stdin, killed with its preview home attached.
        let base = std::path::PathBuf::from(base);
        let root = Root::open(&base).expect("the root");
        let own = GatewayFolder::make(&root).expect("a gateway folder");
        let mut tool = Hdiutil::system();
        tool.hold = Some(own.lock());
        let dir = PreviewDir::make(&root, own.path(), "p").expect("a preview folder");
        let image = Image::make(&tool, dir).expect("the image attaches");
        std::fs::File::create(base.join("ready")).expect("ready");
        std::mem::forget(image);
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let _serial = serial();
    let temp = tempfile::tempdir().expect("a temporary base");
    let row = format!(
        "{}::a_killed_gateways_attached_image_is_cleared_by_the_next_run",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    let mut child = std::process::Command::new(std::env::current_exe().expect("this binary"))
        .args([row.as_str(), "--exact", "--test-threads", "1"])
        .env(CHILD_BASE, temp.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the child gateway");
    let ready = temp.path().join("ready");
    let end = std::time::Instant::now() + Duration::from_secs(90);
    while !ready.exists() && std::time::Instant::now() < end {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        ready.exists(),
        "the child attached its image before it was killed"
    );
    let root = Root::open(temp.path()).expect("the root");
    let lock = std::fs::read_dir(root.path())
        .expect("the root")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "lock"))
        .expect("the dead gateway's lock file");
    let folder = lock.with_extension("");
    let image = folder.join("p/home.sparseimage");
    let tool = Hdiutil::system();
    // A complete listing must show our image once, at our mount point: an
    // unreadable one proves nothing.
    let attached = super::super::bound(&tool, &image)
        .only_at(&folder.join("p/home"))
        .is_some();
    // The next run: its own folder, then the clearing step.
    let own = GatewayFolder::make(&root).expect("our own folder");
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let cleared = !image.exists() && !folder.exists() && !lock.exists();
    if !cleared {
        // A helper still holding the lock, or a refused detach.
        let _ = super::cleanup_detach(&folder.join("p/home"), temp.path());
        keep(temp);
    }
    assert!(
        attached,
        "the listing showed our image at our mount point after the kill"
    );
    assert_eq!(
        report.cleared, 1,
        "the lock was free (no disk-image helper kept it through stdin) and the image was cleared: {report:?}"
    );
    assert!(cleared, "image, folder and lock file are gone");
}

#[test]
fn a_mounted_volume_whose_plain_tries_are_refused_is_forced_inside_the_bound() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    // Every plain detach before the forced one is refused; the forced one and
    // everything after it is the real tool, whose forced detach can itself
    // leave the disk for a plain one to finish.
    let log = temp.path().join("detaches");
    let mut refusing = fake(
        temp.path(),
        &format!(
            "if [ \"$1\" = detach ]; then echo \"$*\" >> '{log}'\n\
               if ! grep -q -e ' -force ' '{log}'; then\n\
                 echo 'hdiutil: detach failed - Resource busy' >&2; exit 16\n\
               fi\n\
             fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            log = log.display()
        ),
    );
    // The teardown's own budgets: 10 s for the plain tries, 5 s forced.
    refusing.detach = Duration::from_secs(10);
    refusing.forced = Duration::from_secs(5);
    let started = std::time::Instant::now();
    let detached = image.detach(&refusing);
    let elapsed = started.elapsed();
    if detached != Detached::Forced && image.detach(&tool) == Detached::Failed {
        keep(temp);
    }
    let tries = std::fs::read_to_string(&log).unwrap_or_default();
    let (before, forced) = forced_in(&tries);
    assert_eq!(detached, Detached::Forced, "{tries}");
    assert_eq!(
        (before, forced),
        (3, 1),
        "three plain tries, then one forced: {tries}"
    );
    assert!(
        elapsed < Duration::from_secs(22),
        "inside the teardown's bound: {elapsed:?}"
    );
    assert!(!path.exists(), "then the folder is removed");
}

/// Kills "one early read refuses a good attach": right after an attach the
/// system's listing can still lack the image (measured on macOS 26.7.3: 7 of
/// 297 reads with other images attaching, none 0.3 s later), and a read can
/// fail. The attach is accepted once a later read shows our one entry.
#[test]
fn an_attach_the_listing_shows_late_is_still_accepted() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let reads = temp.path().join("reads");
    let mut late = fake(
        temp.path(),
        &format!(
            "if [ \"$1\" = info ]; then echo x >> '{reads}'\n\
               case $(wc -l < '{reads}' | tr -d ' ') in\n\
                 1) echo '<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>'; exit 0;;\n\
                 2) exit 1;;\n\
               esac\n\
             fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            reads = reads.display()
        ),
    );
    late.create = Duration::from_secs(30);
    late.attach = Duration::from_secs(30);
    late.detach = Duration::from_secs(10);
    late.info = Duration::from_secs(10);
    let made = Image::make(&late, dir);
    let accepted = made.is_ok();
    let said = format!("{:?}", made.as_ref().err());
    let ended = made.map(|image| image.detach(&Hdiutil::system()));
    if path.exists() {
        keep(temp);
    }
    assert!(accepted, "the third read shows it: {said}");
    assert!(
        !matches!(ended, Ok(Detached::Failed)),
        "cleanup: it detaches"
    );
}

/// How many plain detaches a log shows before the first forced one, and how
/// many forced ones in all.
fn forced_in(log: &str) -> (usize, usize) {
    let is_forced = |line: &&str| line.contains(" -force ");
    (
        log.lines().take_while(|line| !is_forced(line)).count(),
        log.lines().filter(is_forced).count(),
    )
}

/// A tool as `hdiutil` was measured on macOS 26.7.3 under load: a forced
/// detach can unmount the volume and still end 16 with "Resource busy", the
/// disk left attached for up to about 3 s. Here every plain detach before
/// it is refused, and so are the first `refused` after it, and the first
/// `unreadable` listings after it fail; then the real tool. The detaches go
/// to `log`, and what the forced one did to `<log>.left`: [`HALF_DONE`].
fn half_forced(
    base: &std::path::Path,
    home: &std::path::Path,
    log: &std::path::Path,
    (refused, unreadable): (u32, u32),
) -> Hdiutil {
    let mut tool = fake(
        base,
        &format!(
            "for a; do last=$a; done\n\
             after='{log}.after'; reads='{log}.reads'\n\
             if [ \"$1\" = detach ]; then echo \"$*\" >> '{log}'\n\
               case \" $* \" in *' -force '*)\n\
                 : > \"$after\"; /usr/sbin/diskutil unmount force '{home}' > /dev/null 2>&1\n\
                 echo \"unmounted $?, disk $([ -e \"$last\" ] && echo left)\" > '{log}.left';;\n\
               *) if [ -e \"$after\" ]; then echo x >> \"$after\"\n\
                 [ $(wc -l < \"$after\") -gt {refused} ] && exec /usr/bin/hdiutil \"$@\"; fi;;\n\
               esac\n\
               echo 'hdiutil: detach failed - Resource busy' >&2; exit 16\n\
             fi\n\
             if [ -e \"$after\" ]; then echo x >> \"$reads\"\n\
               [ $(wc -l < \"$reads\") -le {unreadable} ] && exit 1; fi\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            log = log.display(),
            home = home.display()
        ),
    );
    tool.detach = Duration::from_secs(10);
    tool.forced = Duration::from_secs(5);
    tool.info = Duration::from_secs(10);
    tool
}

/// What [`half_forced`] must have left for a row to show its case.
const HALF_DONE: &str = "unmounted 0, disk left\n";

/// Kills "a refused forced detach is the end", "only three more tries" and
/// "one unreadable listing ends them": the forced detach unmounts the volume
/// but leaves its disk, and a plain one finishes the job, the fourth after
/// it or the first once a listing can be read again.
#[test]
fn a_forced_detach_that_leaves_the_disk_is_finished_by_a_plain_one() {
    let _serial = serial();
    for later in [(3, 0), (0, 1)] {
        let (temp, dir, path) = preview_dir();
        let tool = Hdiutil::system();
        let (image, temp) = real_image(&tool, dir, temp);
        let log = temp.path().join("detaches");
        let half = half_forced(temp.path(), &path.join("home"), &log, later);
        let (detached, warnings) =
            crate::test_log_capture::capture_warnings(|| image.detach(&half));
        let left = std::fs::read_to_string(log.with_extension("left")).unwrap_or_default();
        let tries = std::fs::read_to_string(&log).unwrap_or_default();
        if detached == Detached::Failed && image.detach(&tool) == Detached::Failed {
            keep(temp);
        }
        assert_eq!(left, HALF_DONE, "{later:?}: the case");
        assert_eq!(detached, Detached::Forced, "{later:?}: {tries}");
        assert_eq!(forced_in(&tries), (3, 1), "forced once only: {tries}");
        assert!(
            !warnings.contains("may still be attached"),
            "no warning: {warnings}"
        );
        assert!(!path.exists(), "then the folder is removed");
    }
}

/// When nothing helps after the forced detach, the end is not a clean one,
/// the image stays and is named, and it all stays inside the bound.
#[test]
fn a_disk_no_detach_frees_is_kept_inside_the_bound() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let log = temp.path().join("detaches");
    let stuck = half_forced(temp.path(), &path.join("home"), &log, (u32::MAX, 0));
    let started = std::time::Instant::now();
    let (detached, warnings) = crate::test_log_capture::capture_warnings(|| image.detach(&stuck));
    let elapsed = started.elapsed();
    let kept = path.join("home.sparseimage").is_file();
    let left = std::fs::read_to_string(log.with_extension("left")).unwrap_or_default();
    let tries = std::fs::read_to_string(&log).unwrap_or_default();
    // The same handle retries with the real tool.
    let retried = image.detach(&tool);
    if retried == Detached::Failed {
        keep(temp);
    }
    assert_eq!(left, HALF_DONE, "the case");
    assert_eq!(detached, Detached::Failed, "{tries}");
    assert_eq!(forced_in(&tries), (3, 1), "never forced again: {tries}");
    assert!(kept, "the image stays");
    assert!(
        warnings.contains("may still be attached"),
        "named: {warnings}"
    );
    assert!(
        elapsed < Duration::from_secs(22),
        "inside the teardown's bound: {elapsed:?}"
    );
    assert_ne!(retried, Detached::Failed, "a later call detaches it");
}

/// Kills "forced though no plain detach was tried": no listing can be read
/// for as long as the plain tries last.
#[test]
fn unreadable_listings_never_lead_to_a_forced_detach() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    let (seen, log) = (temp.path().join("listed"), temp.path().join("detaches"));
    let mut blind = fake(
        temp.path(),
        &format!(
            "[ \"$1\" = info ] && : > '{seen}' && exit 1\n\
             [ \"$1\" = detach ] && echo \"$*\" >> '{log}'\n\
             exec /usr/bin/hdiutil \"$@\"\n",
            seen = seen.display(),
            log = log.display()
        ),
    );
    blind.detach = Duration::from_secs(3);
    blind.forced = Duration::from_secs(5);
    blind.info = Duration::from_secs(3);
    let detached = image.detach(&blind);
    let tries = std::fs::read_to_string(&log).unwrap_or_default();
    let kept = path.join("home.sparseimage").is_file();
    // The same handle retries with the real tool.
    let retried = if detached == Detached::Failed {
        image.detach(&tool)
    } else {
        detached
    };
    if retried == Detached::Failed {
        keep(temp);
    }
    assert!(seen.exists(), "a listing was asked for");
    assert_eq!(detached, Detached::Failed, "{tries}");
    assert!(tries.is_empty(), "no detach of either kind ran: {tries}");
    assert!(kept, "the image stays");
    assert!(
        matches!(retried, Detached::Plain | Detached::Forced),
        "a retry detaches it: {retried:?}"
    );
}

#[test]
fn an_unmounted_volume_refused_once_is_detached_plainly_with_no_warning() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let (image, temp) = real_image(&tool, dir, temp);
    // The first detach unmounts the volume and is refused (as a busy volume
    // can be); every later step is the real tool.
    let first = temp.path().join("first-detach");
    let mut once = fake(
        temp.path(),
        &format!(
            "if [ \"$1\" = detach ] && [ ! -e '{first}' ]; then : > '{first}'\n\
               said=$(/usr/sbin/diskutil unmount '{home}' 2>&1); rc=$?\n\
               echo \"$(now) diskutil unmount rc=$rc $said\" >> '{trace}'\n\
               echo 'hdiutil: detach failed - Resource busy' >&2; exit 16\n\
             fi\n\
             begun=$(now); /usr/bin/hdiutil \"$@\" > '{trace}.out' 2> '{trace}.err'; rc=$?\n\
             listed=$(grep -c '{image_file}' '{trace}.out')\n\
             echo \"$begun to $(now) $* rc=$rc image-lines=$listed $(cat '{trace}.err')\" >> '{trace}'\n\
             cat '{trace}.err' >&2; cat '{trace}.out'; exit $rc\n",
            first = first.display(),
            home = path.join("home").display(),
            image_file = path.join("home.sparseimage").display(),
            trace = temp.path().join("trace").display()
        )
        .replacen(
            "if [",
            "now() { /usr/bin/perl -MTime::HiRes=time -e 'printf \"%.2f\", time'; }\nif [",
            1,
        ),
    );
    once.detach = Duration::from_secs(10);
    once.forced = Duration::from_secs(5);
    let (detached, warnings) = crate::test_log_capture::capture_warnings(|| image.detach(&once));
    let trace = std::fs::read_to_string(temp.path().join("trace")).unwrap_or_default();
    let tries = trace.lines().filter(|l| l.contains(" detach ")).count();
    let _ = writeln!(std::io::stderr(), "ROW {detached:?} real-tries={tries}");
    if detached != Detached::Plain {
        let _ = writeln!(std::io::stderr(), "TRACE\n{trace}WARNINGS\n{warnings}");
    }
    if detached != Detached::Plain && image.detach(&tool) == Detached::Failed {
        keep(temp);
    }
    assert_eq!(detached, Detached::Plain, "a later plain try detaches it");
    assert!(
        !warnings.contains("may still be attached"),
        "no warning: {warnings}"
    );
    assert!(!path.exists(), "then the folder is removed");
}
