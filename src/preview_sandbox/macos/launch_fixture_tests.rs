// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the launch's rows and the web UI route's rows share (test builds
//! only, no row of its own): a guard with a real home image, and a memory
//! watchdog whose kill never takes, so it reports `Survived`.

use super::*;

/// A guard holding a fresh home image under its own root, and that home.
/// The folder goes last: it holds the image.
pub(super) fn guard_with_home() -> (Guard, PathBuf, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let prepared = prepare_root(temp.path()).expect("the root is prepared");
    let mark = crate::ids::new_v4().simple().to_string();
    let mut guard = Guard::new(Arc::clone(&prepared), mark.clone());
    let dir = PreviewDir::make(prepared.root(), prepared.folder().path(), &mark)
        .expect("the preview folder");
    let image = guard
        .image
        .insert(Image::make(prepared.tool(), dir).expect("the home image"));
    let home = image.home().path().to_owned();
    (guard, home, temp)
}

/// A group over any bound whose kill never takes.
struct Unkillable;

impl watchdog::Group for Unkillable {
    fn members(&mut self) -> Option<Vec<u32>> {
        Some(vec![1])
    }
    fn footprint(&mut self, _: u32) -> Option<u64> {
        Some(1)
    }
    fn same_leader(&mut self) -> bool {
        true
    }
    fn kill(&mut self) -> Kill {
        Kill::NotTaken
    }
}

/// A watchdog holding `leader` that has already decided its stop, so
/// finishing it reports [`Killing::Survived`].
pub(super) fn surviving(leader: Leader) -> Watchdog<Leader> {
    // limit-under-test (absorbed-by: HANG_BOUND): only the poll interval; a slow runner polls later, within the wait below
    let watchdog = Watchdog::scripted_holding(leader, Unkillable, 0, Duration::from_millis(1))
        .expect("the watchdog starts");
    let until = Instant::now() + crate::test_wait::HANG_BOUND;
    while watchdog.outcome().is_none() {
        assert!(Instant::now() < until, "the watchdog never decided a stop");
        std::thread::sleep(Duration::from_millis(1));
    }
    watchdog
}

/// A preview over `leader`, which leads its own group, whose watchdog will
/// report `Survived`; with its home, and the folder to keep until the end.
#[cfg(feature = "webui")]
pub(crate) fn survived_preview(leader: Leader) -> (Preview, PathBuf, tempfile::TempDir) {
    let (mut guard, home, temp) = guard_with_home();
    guard.read_leader(&leader);
    assert!(
        guard.group.is_some() && guard.root.is_some(),
        "the leader is read"
    );
    guard.watchdog = Some(surviving(leader));
    (Preview::guarded(guard), home, temp)
}

/// Detach a kept home by its mount point: a row's own cleanup, once the
/// guard that held the image is gone.
#[cfg(feature = "webui")]
pub(crate) fn detach_kept(home: &std::path::Path) {
    let status = std::process::Command::new("/usr/bin/hdiutil")
        .args(["detach", "-quiet", "-force"])
        .arg(home)
        .status()
        .expect("hdiutil runs");
    assert!(status.success(), "the kept home detaches: {status}");
}
