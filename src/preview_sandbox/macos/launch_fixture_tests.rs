// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the launch's rows and the web UI route's rows share (test builds
//! only, no row of its own): a guard with a real home image, a detach a row
//! can hold back or make fail, and a memory watchdog whose kill never takes,
//! so it reports `Survived`.

/// The turn every row with a real image takes; the route's rows take it here.
#[cfg(feature = "webui")]
pub(crate) use super::super::home_image::real_tool_rows;
use super::super::home_image::{Hdiutil, root_acl::prepare_with};
use super::*;

/// A guard holding a fresh home image under its own root, and that home.
/// The folder goes last: it holds the image.
pub(super) fn guard_with_home() -> (Guard, PathBuf, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("a temporary base");
    guard_with_tool(&Hdiutil::system(), temp)
}

/// The system's tools, except that every detach first runs `before` in a
/// shell whose `$0` is `file`.
pub(super) fn detaching(before: &str, file: &Path) -> Hdiutil {
    stepping("detach", before, file)
}

/// The refusal of a home whose real `hdiutil create` fails: the image file's
/// name is taken just before it.
#[cfg(feature = "webui")]
pub(crate) fn failed_create() -> Refusal {
    let temp = tempfile::tempdir().expect("a temporary base");
    let taken = "for last; do :; done; : > \"$last\"";
    let tool = stepping("create", taken, temp.path());
    let prepared = prepare_with(&tool, temp.path()).expect("the root is prepared");
    let dir = PreviewDir::make(prepared.root(), prepared.folder().path(), "taken")
        .expect("the preview folder");
    Image::make(prepared.tool(), dir).expect_err("the create fails")
}

/// The system's tools, with `before` run ahead of every `step` of `hdiutil`,
/// as [`detaching`] says.
fn stepping(step: &str, before: &str, file: &Path) -> Hdiutil {
    let script = format!(
        "case \"$1\" in -h) exec /bin/chmod \"$@\" ;; -lde) exec /bin/ls \"$@\" ;; \
         {step}) {before} ;; esac; exec /usr/bin/hdiutil \"$@\""
    );
    let shell = PathBuf::from("/bin/sh");
    Hdiutil {
        program: shell.clone(),
        chmod: shell.clone(),
        ls: shell,
        lead: vec!["-c".into(), script.into(), file.into()],
        ..Hdiutil::system()
    }
}

/// [`guard_with_home`] under `temp`, with `tool` for every step.
pub(super) fn guard_with_tool(
    tool: &Hdiutil,
    temp: tempfile::TempDir,
) -> (Guard, PathBuf, tempfile::TempDir) {
    let prepared = prepare_with(tool, temp.path()).expect("the root is prepared");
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

/// The watchdog's own words for a preview over its memory bound.
#[cfg(feature = "webui")]
pub(crate) fn over_bound() -> &'static str {
    watchdog::Stop::OverBound { seen: 0 }.words()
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

/// A preview over `leader`, which leads its own group, whose scan killed
/// process 124 and whose home detaches only once the returned file exists;
/// with its home, and the folder to keep until the end.
#[cfg(feature = "webui")]
pub(crate) fn held_detach_preview(
    leader: Leader,
) -> (Preview, PathBuf, PathBuf, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let let_go = temp.path().join("let-go");
    let mut tool = detaching("while [ ! -e \"$0\" ]; do sleep 0.1; done", &let_go);
    // Past any teardown limit, so that limit is what passes, not this one.
    tool.detach = Duration::from_secs(120);
    let (guard, home, temp) = guard_with_tool(&tool, temp);
    (killing_124(guard, leader), home, let_go, temp)
}

/// A preview over `leader`, which leads its own group, whose scan killed
/// process 124 and whose end is clean; with the folder to keep until the end.
#[cfg(feature = "webui")]
pub(crate) fn clean_preview(leader: Leader) -> (Preview, tempfile::TempDir) {
    let (guard, _home, temp) = guard_with_home();
    (killing_124(guard, leader), temp)
}

/// The preview of `guard` over `leader`, whose scan settles after it killed
/// process 124.
#[cfg(feature = "webui")]
fn killing_124(mut guard: Guard, leader: Leader) -> Preview {
    guard.read_leader(&leader);
    assert!(
        guard.group.is_some() && guard.root.is_some(),
        "the leader is read"
    );
    guard.leader = Some(leader);
    guard.scanner = |_, _, _| Scanned {
        killed: vec![124],
        clean: true,
        ..Scanned::default()
    };
    Preview::guarded(guard)
}

/// Detach a kept home: a row's own cleanup, once the guard that held the
/// image is gone. A try that is refused as busy may have unmounted the home
/// all the same, so every try names the image's disk, read before the first.
pub(crate) fn detach_kept(home: &Path) {
    /// How `hdiutil` exits for "Resource busy".
    const BUSY: i32 = 16;
    let hdiutil = || std::process::Command::new("/usr/bin/hdiutil");
    let listed = hdiutil()
        .args(["info", "-plist"])
        .output()
        .expect("hdiutil lists the images");
    let image = home.with_file_name("home.sparseimage");
    let disk = super::super::home_info::binding(&listed.stdout, &image)
        .only_at(home)
        .map(|one| one.disk.clone())
        .expect("the listing names the kept home's disk");
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let tried = hdiutil()
            .args(["detach", "-force"])
            .arg(&disk)
            .output()
            .expect("hdiutil runs");
        if tried.status.code() != Some(BUSY) || Instant::now() >= end {
            assert!(tried.status.success(), "the kept home detaches: {tried:?}");
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
