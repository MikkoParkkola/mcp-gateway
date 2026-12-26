// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Clearing what an earlier gateway run left, anywhere, through a fake tool
//! run by `/bin/sh` that logs every call and prints a written listing.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::super::super::home::Root;
use super::super::Hdiutil;
use super::super::binding_tests::listing;
use super::{GatewayFolder, clear_leftovers, clear_with};

/// A root under a fresh base.
fn root() -> (tempfile::TempDir, Root) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    (temp, root)
}

/// A dead gateway's lock file and folder with one preview folder holding an
/// image file (no mount point): what a crash after the detach leaves.
fn dead_gateway(root: &Root, name: &str) -> (PathBuf, PathBuf) {
    let lock = root.path().join(format!("{name}.lock"));
    std::fs::write(&lock, b"").expect("a lock file");
    let folder = root.path().join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .expect("a gateway folder");
    let preview = folder.join("p");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&preview)
        .expect("a preview folder");
    std::fs::write(preview.join("home.sparseimage"), b"image").expect("an image file");
    (lock, folder)
}

/// A fake tool logging `$*` per call; `info` prints an empty listing.
fn fake(base: &Path) -> (Hdiutil, PathBuf) {
    let log = base.join("calls");
    let empty = base.join("empty.plist");
    std::fs::write(
        &empty,
        "<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>\n",
    )
    .expect("write");
    let file = base.join("fake.sh");
    std::fs::write(
        &file,
        format!(
            "echo \"$*\" >> '{}'\n[ \"$1\" = info ] && exec cat '{}'\nexit 0\n",
            log.display(),
            empty.display()
        ),
    )
    .expect("write");
    let mut tool = Hdiutil::system();
    tool.program = PathBuf::from("/bin/sh");
    tool.lead = vec![file.into_os_string()];
    tool.chmod = PathBuf::from("/bin/sh");
    tool.ls = PathBuf::from("/bin/sh");
    (tool, log)
}

fn calls(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Lock `path` on a descriptor of its own, as another gateway would.
fn held(path: &Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open");
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).expect("lock");
    file
}

#[test]
fn a_live_gateways_folder_is_left_and_a_dead_ones_is_cleared() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let (tool, _log) = fake(temp.path());
    let holder = held(&lock);
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    assert!(
        folder.join("p/home.sparseimage").is_file(),
        "a live gateway's image stays"
    );
    assert_eq!(report.cleared, 0);
    drop(holder);
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    assert!(
        !folder.exists() && !lock.exists(),
        "a dead gateway's folder and lock go"
    );
    assert_eq!(report.cleared, 1);
    assert!(own.path().is_dir(), "our own folder is never in the walk");
}

#[test]
fn a_gateways_own_lock_holds_against_a_second_descriptor_of_the_same_process() {
    let (_temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let lock = own.path().with_extension("lock");
    assert!(lock.is_file(), "the lock file sits beside the folder");
    let second = std::fs::OpenOptions::new()
        .read(true)
        .open(&lock)
        .expect("open");
    assert!(
        rustix::fs::flock(
            &second,
            rustix::fs::FlockOperation::NonBlockingLockExclusive
        )
        .is_err(),
        "the gateway's lock is held"
    );
}

#[test]
fn a_folder_with_no_lock_beside_it_is_never_touched() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "stray");
    std::fs::remove_file(&lock).expect("no lock file");
    let (tool, log) = fake(temp.path());
    let ((), warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    });
    assert!(folder.join("p/home.sparseimage").is_file(), "untouched");
    assert!(!lock.exists(), "no lock file was created");
    assert!(calls(&log).is_empty(), "no tool ran: {:?}", calls(&log));
    assert!(!warnings.contains("stray"), "nothing logged: {warnings}");
}

#[test]
fn a_lock_with_no_folder_is_removed_quietly() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let lock = root.path().join("crashed.lock");
    std::fs::write(&lock, b"").expect("a lock file");
    let (tool, _log) = fake(temp.path());
    let ((), warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    });
    assert!(!lock.exists());
    assert!(warnings.is_empty(), "{warnings}");
}

#[test]
fn with_nothing_to_clear_no_tool_runs() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (tool, log) = fake(temp.path());
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    assert_eq!((report.cleared, report.left), (0, 0));
    assert!(calls(&log).is_empty(), "{:?}", calls(&log));
}

#[test]
fn an_image_already_unlinked_leaves_only_empty_folders_to_remove() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    std::fs::remove_file(folder.join("p/home.sparseimage")).expect("a crash mid-removal");
    let (tool, log) = fake(temp.path());
    clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    assert!(!folder.exists() && !lock.exists());
    assert!(
        calls(&log).iter().all(|c| !c.starts_with("detach")),
        "{:?}",
        calls(&log)
    );
    // Unknown content stays, and the folder with it.
    let (lock, folder) = dead_gateway(&root, "third");
    std::fs::write(folder.join("p/theirs"), b"x").expect("something unknown");
    std::fs::remove_file(folder.join("p/home.sparseimage")).expect("no image");
    let ((), warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    });
    assert!(folder.join("p/theirs").exists() && lock.exists());
    assert!(warnings.contains("left"), "named: {warnings}");
}

/// The name's lock file is already there, so making it fresh fails and the
/// name is dropped. A cleaner taking the lock between our making the file and
/// our locking it is not shown here: nothing can be put between those two.
#[test]
fn a_name_whose_lock_file_exists_is_dropped_for_a_new_one() {
    let (_temp, root) = root();
    let lock = root.path().join("taken.lock");
    std::fs::write(&lock, b"").expect("a lock file");
    let _cleaner = held(&lock);
    let claimed = GatewayFolder::claim(&root, "taken").expect("not a failure");
    assert!(claimed.is_none(), "the name is dropped");
    assert!(
        !root.path().join("taken").exists(),
        "no folder beside a lock not ours"
    );
    assert!(
        GatewayFolder::make(&root).is_ok(),
        "the first preview goes ahead"
    );
}

#[test]
fn a_name_whose_folder_exists_is_dropped_and_leaves_no_lock_file() {
    let (_temp, root) = root();
    let folder = root.path().join("taken");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .expect("a folder at the name");
    let claimed = GatewayFolder::claim(&root, "taken").expect("not a failure");
    assert!(claimed.is_none(), "the name is dropped");
    assert!(
        !root.path().join("taken.lock").exists(),
        "its fresh lock file goes too"
    );
    assert!(folder.is_dir(), "the folder there is untouched");
}

#[test]
fn a_slow_detach_is_cut_to_what_is_left_of_the_budget() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (_lock, folder) = dead_gateway(&root, "slow");
    let image = folder.join("p/home.sparseimage");
    // Still attached, no mount: a plain detach is tried, and it hangs.
    let printed = temp.path().join("attached.plist");
    let text = super::super::binding_tests::listing(&[(&image, "/dev/disk987654", None)]);
    std::fs::write(&printed, text).expect("write");
    let file = temp.path().join("hang.sh");
    let entered = temp.path().join("detach-entered");
    std::fs::write(
        &file,
        format!(
            "[ \"$1\" = info ] && exec cat '{}'\n\
             [ \"$1\" = detach ] && : > '{}' && exec sleep 60\nexit 0\n",
            printed.display(),
            entered.display()
        ),
    )
    .expect("write");
    let (mut tool, _log) = fake(temp.path());
    tool.lead = vec![file.into_os_string()];
    // Each step's own deadline is far longer than the budget: uncut, the
    // hung detach alone would hold the step 40 s, well past the 15 s bound.
    tool.detach = Duration::from_secs(40);
    tool.info = Duration::from_secs(40);
    let started = std::time::Instant::now();
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(3));
    let elapsed = started.elapsed();
    assert!(entered.exists(), "the hanging detach was started");
    assert!(
        elapsed < Duration::from_secs(15),
        "cut to the budget: {elapsed:?}"
    );
    assert_eq!(report.left, 1, "the folder is left, never forced");
    assert!(image.is_file());
}

#[test]
fn past_the_deadline_the_rest_is_named_in_one_line() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    dead_gateway(&root, "one");
    dead_gateway(&root, "two");
    let (tool, log) = fake(temp.path());
    let (report, warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::ZERO)
    });
    assert_eq!(report.left, 2, "two gateway folders: {warnings}");
    assert!(calls(&log).is_empty(), "nothing opened: {:?}", calls(&log));
    let lines: Vec<&str> = warnings
        .lines()
        .filter(|l| l.contains("not looked at in time"))
        .collect();
    assert_eq!(lines.len(), 1, "one line: {warnings}");
}

#[test]
fn a_gateway_killed_during_a_slow_attach_is_left_until_the_tool_ends() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "dying");
    let locked = held(&lock);
    // The gateway's tool steps get a copy of its locked file as stdin. This
    // step leaves a child behind (an attach still running) and exits; the
    // child runs until the row creates `go`, or 60 s as a safety limit, so
    // the first look never depends on the runner's speed.
    let (mut tool, _log) = fake(temp.path());
    let script = temp.path().join("slow.sh");
    let go = temp.path().join("go");
    // A non-interactive shell gives a background job /dev/null as stdin
    // unless the job names its own: the child keeps the inherited one.
    std::fs::write(
        &script,
        format!(
            "exec 3<&0\n\
             ( i=0; while [ ! -e '{go}' ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done ) <&3 > /dev/null 2>&1 &\n\
             exit 0\n",
            go = go.display()
        ),
    )
    .expect("write");
    tool.lead = vec![script.into_os_string()];
    tool.hold = Some(std::sync::Arc::new(locked));
    let (ran, _) = tool.run_program(
        Path::new("/bin/sh"),
        &["attach".as_ref()],
        std::time::Instant::now() + Duration::from_secs(10),
        super::super::Output::Exit,
    );
    assert_eq!(ran, super::super::Ran::Ok);
    // The gateway dies: every descriptor of its own closes.
    drop(tool);
    std::fs::create_dir(temp.path().join("cleaner")).expect("the cleaner's scratch");
    let (cleaner, _calls) = fake(&temp.path().join("cleaner"));
    let first = clear_leftovers(&cleaner, &root, &own, Duration::from_secs(20));
    let untouched = folder.join("p/home.sparseimage").is_file();
    // The orphaned attach ends.
    std::fs::write(&go, b"").expect("let the child go");
    let end = std::time::Instant::now() + Duration::from_secs(10);
    let mut cleared = 0;
    while cleared == 0 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
        cleared = clear_leftovers(&cleaner, &root, &own, Duration::from_secs(20)).cleared;
    }
    assert!(
        first.cleared == 0 && untouched,
        "while the orphaned attach runs, its lock is held and nothing is touched"
    );
    assert_eq!(cleared, 1, "once it ends, the folder is cleared");
    assert!(!folder.exists() && !lock.exists());
}

#[test]
fn a_cleanup_step_holds_the_lock_of_the_folder_it_clears() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let image = folder.join("p/home.sparseimage");
    // Our image still attached with no mount: plain detaches are tried, and
    // each leaves a child behind (a detach still running) and says busy.
    let (tool, _log) = scripted(
        temp.path(),
        Some(&listing(&[(&image, "/dev/disk987654", None)])),
        "if [ \"$1\" = detach ]; then exec 3<&0; sleep 3 <&3 > /dev/null 2>&1 & \
         echo 'hdiutil: detach failed - Resource busy' >&2; exit 16; fi",
    );
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    assert_eq!(report.left, 1, "busy, so left: {report:?}");
    // The cleaner is done (as if it died): only the orphaned detaches hold
    // the dead run's lock now.
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .open(&lock)
        .expect("open");
    let try_lock =
        || rustix::fs::flock(&probe, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok();
    let held_by_the_step = !try_lock();
    let end = std::time::Instant::now() + Duration::from_secs(10);
    let mut freed = false;
    while !freed && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
        freed = try_lock();
    }
    assert!(
        held_by_the_step,
        "the orphaned detach keeps the folder's lock held"
    );
    assert!(freed, "and frees it when it ends");
}

#[test]
fn a_link_in_place_of_a_dead_runs_folder_is_left_and_named() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, real) = dead_gateway(&root, "real");
    std::fs::remove_file(&lock).expect("the real folder has no lock");
    let link_lock = root.path().join("linked.lock");
    std::fs::write(&link_lock, b"").expect("a lock file");
    let link = root.path().join("linked");
    std::os::unix::fs::symlink(&real, &link).expect("a link to another folder");
    let (tool, log) = fake(temp.path());
    let (report, warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20))
    });
    assert_eq!((report.cleared, report.left), (0, 1), "{report:?}");
    assert!(
        real.join("p/home.sparseimage").is_file(),
        "nothing behind the link is touched"
    );
    assert!(link_lock.exists(), "its lock file stays");
    assert!(warnings.contains("linked"), "named: {warnings}");
    assert!(calls(&log).is_empty(), "no tool ran: {:?}", calls(&log));
}

/// Kills "any lock file names a gateway folder": without their ending, these
/// two names are the root itself and the folder above it.
#[test]
fn a_lock_file_naming_the_root_or_its_parent_is_skipped() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (live, folder) = dead_gateway(&root, "live");
    let _holder = held(&live);
    for name in ["..lock", "...lock"] {
        std::fs::write(root.path().join(name), b"").expect("a lock file");
    }
    let (tool, log) = fake(temp.path());
    let (report, warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20))
    });
    assert_eq!((report.cleared, report.left), (0, 0), "{warnings}");
    assert!(folder.join("p/home.sparseimage").is_file(), "untouched");
    assert!(calls(&log).is_empty(), "no tool ran: {:?}", calls(&log));
}

/// Kills "a folder that cannot be removed goes unsaid": its previews are
/// cleared, but a file nobody expected keeps the folder.
#[test]
fn a_dead_runs_folder_that_cannot_be_removed_is_counted_and_named() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    std::fs::write(folder.join("stray"), b"").expect("a stray file");
    let (tool, _log) = fake(temp.path());
    let (report, warnings) = crate::test_log_capture::capture_warnings(|| {
        clear_leftovers(&tool, &root, &own, Duration::from_secs(20))
    });
    assert_eq!((report.cleared, report.left), (1, 1), "{warnings}");
    assert!(lock.is_file(), "its lock file stays for the next run");
    let named = folder.display().to_string();
    assert!(warnings.contains(&named), "named: {warnings}");
}

/// A fake tool logging each call's arguments to `<base>/calls`: `info`
/// prints `printed` (fails when None), every other step runs `rest`.
fn scripted(base: &Path, printed: Option<&str>, rest: &str) -> (Hdiutil, PathBuf) {
    let (mut tool, log) = fake(base);
    let info = match printed {
        Some(text) => {
            let file = base.join("listing.plist");
            std::fs::write(&file, text).expect("write the listing");
            format!("exec cat '{}'", file.display())
        }
        None => "exit 1".to_owned(),
    };
    let file = base.join("scripted.sh");
    std::fs::write(
        &file,
        format!(
            "echo \"$*\" >> '{}'\n[ \"$1\" = info ] && {info}\n{rest}\nexit 0\n",
            log.display()
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    (tool, log)
}

/// Kills "no image file, so nothing is attached": a failed create removes its
/// file and can leave the disk attached (macOS 26.7.3). The next run finds
/// that disk by our path and detaches it before the folder goes.
#[test]
fn a_disk_whose_image_file_is_gone_is_detached_before_its_folder_goes() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let image = folder.join("p/home.sparseimage");
    std::fs::remove_file(&image).expect("the failed create left no file");
    let attached = listing(&[(&image, "/dev/disk987654", None)]);
    let empty = temp.path().join("none.plist");
    std::fs::write(&empty, listing(&[])).expect("write");
    let detach = format!(
        "[ \"$1\" = detach ] && cp '{}' '{}'",
        empty.display(),
        temp.path().join("listing.plist").display()
    );
    let (tool, log) = scripted(temp.path(), Some(&attached), &detach);
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let detaches: Vec<String> = calls(&log)
        .into_iter()
        .filter(|c| c.starts_with("detach"))
        .collect();
    assert_eq!(detaches, ["detach /dev/disk987654"]);
    assert_eq!(report.cleared, 1, "{report:?}");
    assert!(!folder.exists() && !lock.exists(), "then the folders go");
}

/// Kills "one listing without our image is proof": an attach that outlived
/// its killed tool shows up a moment later, and its disk is detached first.
#[test]
fn an_image_listed_only_on_a_later_read_is_detached_before_its_folder_goes() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let image = folder.join("p/home.sparseimage");
    let ours = temp.path().join("ours.plist");
    std::fs::write(&ours, listing(&[(&image, "/dev/disk987654", None)])).expect("write");
    let (mut tool, log) = fake(temp.path());
    let file = temp.path().join("late.sh");
    std::fs::write(
        &file,
        format!(
            "echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = detach ]; then : > '{gone}'; exit 0; fi\n\
             if [ -f '{gone}' ] || [ $(grep -c info '{log}') -eq 1 ]; then exec cat '{empty}'; fi\n\
             exec cat '{ours}'\n",
            log = log.display(),
            gone = temp.path().join("gone").display(),
            empty = temp.path().join("empty.plist").display(),
            ours = ours.display(),
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let detaches: Vec<String> = calls(&log)
        .into_iter()
        .filter(|c| c.starts_with("detach"))
        .collect();
    assert_eq!(detaches, ["detach /dev/disk987654"]);
    assert_eq!(report.cleared, 1, "{report:?}");
    assert!(!folder.exists() && !lock.exists(), "then the folders go");
}

#[test]
fn a_lock_file_replaced_after_its_lock_is_taken_is_let_go() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let (tool, log) = fake(temp.path());
    // A second cleaner replaces the lock file between our lock and the check.
    let report = clear_with(&tool, &root, &own, Duration::from_secs(20), &mut |path| {
        let fresh = path.with_extension("new");
        std::fs::write(&fresh, b"").expect("a replacement");
        std::fs::rename(&fresh, path).expect("put in place");
    });
    assert_eq!(report.cleared, 0, "{report:?}");
    assert!(
        folder.join("p/home.sparseimage").is_file(),
        "no folder touched"
    );
    assert!(lock.is_file(), "the replacement stays");
    assert!(calls(&log).is_empty(), "no tool ran: {:?}", calls(&log));
}

/// Kills "one stuck image takes the whole sweep": it gets half the plain
/// budget, so the start of the first preview keeps its time.
#[test]
fn an_image_that_stays_busy_gets_half_the_plain_budget() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (_lock, folder) = dead_gateway(&root, "other");
    let image = folder.join("p/home.sparseimage");
    let attached = listing(&[(&image, "/dev/disk987654", None)]);
    let busy = "[ \"$1\" = detach ] && exit 16";
    let (mut tool, log) = scripted(temp.path(), Some(&attached), busy);
    tool.detach = Duration::from_secs(16);
    let started = std::time::Instant::now();
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(40));
    let elapsed = started.elapsed();
    assert_eq!((report.cleared, report.left), (0, 1), "{report:?}");
    assert!(elapsed < Duration::from_secs(14), "{elapsed:?}");
    let ran = calls(&log);
    let tries = ran.iter().filter(|c| c.starts_with("detach"));
    assert!(tries.count() > 3, "tries for as long as it lasts: {ran:?}");
}

#[test]
fn our_busy_entry_gets_plain_tries_and_never_a_forced_detach() {
    let (temp, root) = root();
    let own = GatewayFolder::make(&root).expect("our own folder");
    let (lock, folder) = dead_gateway(&root, "other");
    let (image, mount) = (folder.join("p/home.sparseimage"), folder.join("p/home"));
    let attached = temp.path().join("attached.plist");
    std::fs::write(
        &attached,
        listing(&[(&image, "/dev/disk987654", Some(&mount))]),
    )
    .expect("write");
    let (empty, done, tries) = (
        temp.path().join("empty.plist"),
        temp.path().join("done"),
        temp.path().join("tries"),
    );
    // Busy twice, then free; once free the listing names the image nowhere.
    let (mut tool, log) = fake(temp.path());
    let file = temp.path().join("busy.sh");
    std::fs::write(
        &file,
        format!(
            "echo \"$*\" >> '{log}'\n\
             if [ \"$1\" = info ]; then [ -e '{done}' ] && exec cat '{empty}'; exec cat '{attached}'; fi\n\
             if [ \"$1\" = detach ]; then echo x >> '{tries}'\n\
             [ $(wc -l < '{tries}') -ge 3 ] && touch '{done}' && exit 0\n\
             echo 'hdiutil: detach failed - Resource busy' >&2; exit 16; fi\n\
             exit 0\n",
            log = log.display(),
            done = done.display(),
            empty = empty.display(),
            attached = attached.display(),
            tries = tries.display(),
        ),
    )
    .expect("write the fake tool");
    tool.lead = vec![file.into_os_string()];
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let detaches: Vec<String> = calls(&log)
        .into_iter()
        .filter(|c| c.starts_with("detach"))
        .collect();
    assert_eq!(detaches.len(), 3, "busy twice, then free: {detaches:?}");
    assert!(
        detaches.iter().all(|c| !c.contains("-force")),
        "never forced: {detaches:?}"
    );
    assert_eq!(report.cleared, 1, "{report:?}");
    assert!(
        !folder.exists() && !lock.exists(),
        "then the folders and the lock file go"
    );
}

#[test]
fn a_wrong_or_unknown_entry_is_never_touched() {
    let elsewhere = Path::new("/Volumes/elsewhere");
    for case in ["elsewhere", "several", "unknown"] {
        let (temp, root) = root();
        let own = GatewayFolder::make(&root).expect("our own folder");
        let (lock, folder) = dead_gateway(&root, "other");
        let (image, mount) = (folder.join("p/home.sparseimage"), folder.join("p/home"));
        let printed = match case {
            "elsewhere" => Some(listing(&[(&image, "/dev/disk987654", Some(elsewhere))])),
            "several" => Some(listing(&[
                (&image, "/dev/disk987654", Some(&mount)),
                (&image, "/dev/disk987655", None),
            ])),
            _ => None,
        };
        let (tool, log) = scripted(temp.path(), printed.as_deref(), "");
        let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
        let detached = calls(&log).iter().any(|c| c.starts_with("detach"));
        assert!(!detached, "{case}: no detach: {:?}", calls(&log));
        assert_eq!((report.cleared, report.left), (0, 1), "{case}: {report:?}");
        assert!(
            image.is_file() && lock.is_file(),
            "{case}: everything stays"
        );
    }
}

#[test]
fn preparing_the_root_clears_a_dead_runs_leftover_and_leaves_a_live_ones() {
    let (temp, root) = root();
    let (dead_lock, dead) = dead_gateway(&root, "dead");
    let (live_lock, live) = dead_gateway(&root, "live");
    let _live_gateway = held(&live_lock);
    let tool = clean_root_tool(temp.path());
    let prepared = super::super::root_acl::prepare_with(&tool, temp.path()).expect("prepared");
    assert!(
        !dead.exists() && !dead_lock.exists(),
        "the dead run's folder and lock go"
    );
    assert!(
        live.join("p/home.sparseimage").is_file(),
        "the live run's stay"
    );
    let own = prepared.folder().path();
    assert!(
        own.is_dir() && own.parent() == Some(root.path()),
        "our folder is in the root"
    );
    let second = std::fs::OpenOptions::new()
        .read(true)
        .open(own.with_extension("lock"))
        .expect("our lock file");
    assert!(
        rustix::fs::flock(
            &second,
            rustix::fs::FlockOperation::NonBlockingLockExclusive
        )
        .is_err(),
        "our lock is held"
    );
    assert!(prepared.tool().hold.is_some(), "every later step holds it");
}

/// A fake whose ACL steps answer clean and whose listing names no image.
fn clean_root_tool(base: &Path) -> Hdiutil {
    let (tool, _log) = scripted(
        base,
        Some(&listing(&[])),
        "[ \"$1\" = -lde ] && echo 'drwx------  2 me  staff  64 x /r' && exit 0",
    );
    tool
}

/// Kills "the prepared folder is reused unseen": the system's temporary-file
/// cleanup can take a long-running gateway's folder, and the next preview
/// must still get one it can use.
#[test]
fn a_prepared_folder_that_is_gone_is_made_again() {
    let (temp, root) = root();
    let tool = clean_root_tool(temp.path());
    let first = super::super::root_acl::prepare_with(&tool, temp.path()).expect("prepared");
    let old = first.folder().path().to_path_buf();
    drop(first);
    std::fs::remove_dir(&old).expect("the folder is taken away");
    let second = super::super::root_acl::prepare_with(&tool, temp.path()).expect("prepared again");
    let new = second.folder().path();
    assert!(new.is_dir() && new != old, "a new folder: {new:?}");
    assert!(new.with_extension("lock").is_file(), "with its lock file");
    let preview = super::PreviewDir::make(&root, new, "p");
    assert!(preview.is_ok(), "a preview can use it: {preview:?}");
    assert!(
        !old.with_extension("lock").exists(),
        "the old lock file, held by no preview, is cleared"
    );
}

/// Kills "only the folder is looked at": without its lock file a folder is
/// one no later run would clear, so it is not used again. A preview still in
/// it keeps it.
#[test]
fn a_prepared_folder_whose_lock_file_is_gone_is_left_for_a_new_one() {
    let (temp, _root) = root();
    let tool = clean_root_tool(temp.path());
    let first = super::super::root_acl::prepare_with(&tool, temp.path()).expect("prepared");
    let old = first.folder().path().to_path_buf();
    let preview = old.join("p");
    std::fs::create_dir(&preview).expect("a preview in it");
    std::fs::write(preview.join("marker"), b"x").expect("a file in the preview");
    std::fs::remove_file(old.with_extension("lock")).expect("the lock file is taken away");
    let second = super::super::root_acl::prepare_with(&tool, temp.path()).expect("prepared again");
    let new = second.folder().path();
    assert!(new.is_dir() && new != old, "a new folder: {new:?}");
    assert!(new.with_extension("lock").is_file(), "with its lock file");
    assert!(
        preview.join("marker").is_file(),
        "the preview still in the old folder is not touched"
    );
}
