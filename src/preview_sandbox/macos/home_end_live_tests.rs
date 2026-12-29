// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How a real preview image ends, with the real `hdiutil` on macOS only: a
//! listing that is a moment late does not end the teardown, and the next run
//! clears what a killed gateway left attached.

use std::path::Path;
use std::time::{Duration, Instant};

use super::super::super::super::home::{PreviewDir, Root};
use super::super::super::leftovers::{GatewayFolder, clear_leftovers};
use super::super::super::{Detached, Hdiutil, Image, bound};
use super::super::cleanup_detach;
use super::{keep, preview_dir, real_image, serial};

/// A listing that names no image.
const EMPTY: &str = "<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>";

/// The system's tool and its deadlines, with each step logged to `steps` in
/// `base` and `script` (shell text) run before it.
fn behind(base: &Path, script: &str) -> Hdiutil {
    let file = base.join("behind.sh");
    let steps = base.join("steps");
    std::fs::write(
        &file,
        format!(
            "echo \"$1\" >> '{}'\n{script}\nexec /usr/bin/hdiutil \"$@\"\n",
            steps.display()
        ),
    )
    .expect("write the script");
    Hdiutil {
        program: "/bin/sh".into(),
        lead: vec![file.into_os_string()],
        ..Hdiutil::system()
    }
}

/// The steps [`behind`] logged, taken out of the log.
fn steps(base: &Path) -> Vec<String> {
    let log = base.join("steps");
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    said.lines().map(str::to_owned).collect()
}

/// Kills "the first listing after a detach is final": the system can still
/// show the image for a moment after a detach that succeeded.
#[test]
fn an_image_listed_a_moment_after_its_detach_ends_clean() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let (image, temp) = real_image(&Hdiutil::system(), dir, temp);
    let old = temp.path().join("old.plist").display().to_string();
    let late = behind(
        temp.path(),
        &format!(
            "[ \"$1\" = detach ] && /usr/bin/hdiutil info -plist > '{old}'\n\
             if [ \"$1\" = info ] && [ -s '{old}' ]; then mv '{old}' '{old}.read'; exec cat '{old}.read'; fi"
        ),
    );
    let detached = image.detach(&late);
    let ran = steps(temp.path());
    let shown = std::fs::read_to_string(format!("{old}.read")).unwrap_or_default();
    if detached == Detached::Failed && image.detach(&Hdiutil::system()) == Detached::Failed {
        keep(temp);
    }
    // The system names a temporary folder with or without its `/private`.
    let ours = path.join("home.sparseimage").display().to_string();
    assert!(
        shown.contains(ours.trim_start_matches("/private")),
        "the old listing was read and shows our image: {ran:?}, {shown}"
    );
    assert!(
        matches!(detached, Detached::Plain | Detached::Forced),
        "{detached:?} after {ran:?}"
    );
    assert!(!path.exists(), "the folder goes with its image");
}

/// Kills "a detach that says it worked is believed": while a volume is mounted
/// at our mount point, no listing makes the end clean.
#[test]
fn a_volume_still_mounted_after_a_claimed_detach_never_ends_clean() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let (image, temp) = real_image(&Hdiutil::system(), dir, temp);
    let said = temp.path().join("said").display().to_string();
    let mut claims = behind(
        temp.path(),
        &format!(
            "[ \"$1\" = detach ] && : > '{said}' && exit 0\n\
             [ \"$1\" = info ] && [ -e '{said}' ] && echo '{EMPTY}' && exit 0"
        ),
    );
    claims.info = Duration::from_secs(5);
    let claimed = image.detach(&claims);
    let ran = steps(temp.path());
    let kept = path.join("home.sparseimage").is_file();
    let freed = image.detach(&Hdiutil::system());
    if freed == Detached::Failed {
        keep(temp);
    }
    assert_eq!(claimed, Detached::Failed, "{ran:?}");
    assert!(
        ran.contains(&"detach".to_owned()),
        "it claimed one: {ran:?}"
    );
    assert!(kept, "the image stays");
}

/// Kills "a listing without our image ends the plain tries": while our volume
/// is still mounted the listing is read again. A read that shows the image is
/// still what lets a detach run: with none, nothing is detached.
#[test]
fn a_mounted_image_missing_from_one_listing_is_still_detached() {
    let _serial = serial();
    let (temp, dir, path) = preview_dir();
    let (image, temp) = real_image(&Hdiutil::system(), dir, temp);
    let mut blind = behind(
        temp.path(),
        &format!("[ \"$1\" = info ] && echo '{EMPTY}' && exit 0"),
    );
    blind.detach = Duration::from_secs(2);
    let began = Instant::now();
    let unseen = image.detach(&blind);
    let elapsed = began.elapsed();
    let unseen_steps = steps(temp.path());
    let seen = temp.path().join("seen").display().to_string();
    let late = behind(
        temp.path(),
        &format!(
            "if [ \"$1\" = info ] && [ ! -e '{seen}' ]; then : > '{seen}'; echo '{EMPTY}'; exit 0; fi"
        ),
    );
    let detached = image.detach(&late);
    let ran = steps(temp.path());
    let gap_used = Path::new(&seen).exists();
    if detached == Detached::Failed && image.detach(&Hdiutil::system()) == Detached::Failed {
        keep(temp);
    }
    assert!(gap_used, "one listing lacked the image: {ran:?}");
    assert_eq!(unseen, Detached::Failed, "{unseen_steps:?}");
    assert!(
        unseen_steps.iter().all(|step| step == "info"),
        "no detach without a listing that shows the image: {unseen_steps:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "inside the plain budget: {elapsed:?}"
    );
    assert!(
        matches!(detached, Detached::Plain | Detached::Forced),
        "{detached:?} after {ran:?}"
    );
    assert!(
        ran.starts_with(&["info".to_owned(), "info".to_owned()]),
        "a second read came before the detach: {ran:?}"
    );
    assert!(!path.exists(), "the folder goes with its image");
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
    let words = temp.path().join("child.out");
    let out = std::fs::File::create(&words).expect("a file for the child's words");
    let mut child = crate::test_home::test_binary()
        .args([
            row.as_str(),
            "--exact",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD_BASE, temp.path())
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone().expect("the same file"))
        .stderr(out)
        .spawn()
        .expect("the child gateway");
    let ready = temp.path().join("ready");
    let started = std::time::Instant::now();
    let mut ended = None;
    while !ready.exists() && ended.is_none() && started.elapsed() < Duration::from_secs(90) {
        std::thread::sleep(Duration::from_millis(200));
        ended = child.try_wait().ok().flatten();
    }
    let took = started.elapsed();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        ready.exists(),
        "the child attached no image in {took:?}; it ended by itself: {ended:?}; its words:\n{}",
        std::fs::read_to_string(&words).unwrap_or_default()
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
    let attached = bound(&tool, &image)
        .only_at(&folder.join("p/home"))
        .is_some();
    // The next run: its own folder, then the clearing step.
    let own = GatewayFolder::make(&root).expect("our own folder");
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let cleared = !image.exists() && !folder.exists() && !lock.exists();
    if !cleared {
        // A helper still holding the lock, or a refused detach.
        let _ = cleanup_detach(&folder.join("p/home"), temp.path());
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
