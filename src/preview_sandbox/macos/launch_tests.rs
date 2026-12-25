// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The launch's guard with the real `hdiutil` and a real process group, on
//! macOS only: the stages the launch rows cannot reach through the helper.
//! A refusal after the spawn, before the watchdog, ends the group and the
//! home; an end whose scan does not settle keeps the home attached.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncBufReadExt as _;

use super::super::MARK;
use super::super::home_image::real_tool_rows;
use super::*;

/// A guard holding a fresh home image under its own root, and `sh` leading
/// its own group with one background child, both carrying the marker.
struct Rig {
    guard: Guard,
    leader: u32,
    child: u32,
    home: PathBuf,
    _temp: tempfile::TempDir,
}

/// The rig, its leader under the watchdog when `watched`, else held by the
/// guard alone, as a launch refused after its spawn holds it.
async fn rig(watched: bool) -> Rig {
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
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args(["-c", "sleep 300 & echo $!; exec sleep 300"])
        .env(MARK, &mark)
        .stdout(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut leader = command.spawn().expect("the group starts");
    guard.read_leader(&leader);
    assert!(
        guard.group.is_some() && guard.root.is_some(),
        "the leader is read"
    );
    let stdout = leader.stdout.take().expect("piped");
    let line = tokio::io::BufReader::new(stdout)
        .lines()
        .next_line()
        .await
        .expect("read the child's pid")
        .expect("a line");
    let child = line.trim().parse().expect("a pid");
    if watched {
        let watchdog = Watchdog::over(leader, watchdog::BOUND, watchdog::EVERY)
            .map_err(|refused| refused.1)
            .expect("the watchdog starts");
        guard.watchdog = Some(watchdog);
    } else {
        guard.leader = Some(leader);
    }
    Rig {
        leader: guard.pid.expect("a pid"),
        guard,
        child,
        home,
        _temp: temp,
    }
}

fn exists(pid: u32) -> bool {
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    rustix::process::test_kill_process(pid).is_ok()
}

/// `pid` gone within 10 s: a killed child is launchd's to reap.
fn gone_soon(pid: u32) -> bool {
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if !exists(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// The rig on a runtime of its own, which the row keeps while it runs.
fn rig_on(watched: bool) -> (tokio::runtime::Runtime, Rig) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let rig = runtime.block_on(rig(watched));
    (runtime, rig)
}

/// A launch refused after its spawn, before the watchdog took the leader:
/// the guard still kills the group, scans, reaps the leader and detaches
/// the home, and calls that end clean.
#[test]
fn a_refusal_after_the_spawn_ends_the_group_and_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(false);
    assert!(rig.home.exists(), "premise: the home is attached");
    assert!(rig.guard.finish(), "the end is clean");
    assert!(!exists(rig.leader), "the leader is reaped");
    assert!(gone_soon(rig.child), "the group's child is ended");
    assert!(!rig.home.exists(), "the home is detached and removed");
}

/// A Mac that cannot kill by identity is refused, and told which macOS it
/// needs; one that can goes on.
#[test]
fn a_mac_without_the_kill_by_identity_is_refused_by_name() {
    assert_eq!(can_end(true), Ok(()));
    let refused = can_end(false).expect_err("refused").to_string();
    assert!(refused.contains("macOS 15 or later"), "{refused}");
}

/// Kills "a leader no group kill reached is only waited for": with no group
/// known, the leader itself is still ended through its own handle, before
/// the reap that waits for it. The scan is kept out, as it could end the
/// leader too; it runs afterwards as the row's own cleanup.
#[test]
fn a_leader_without_a_known_group_is_still_ended() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(false);
    rig.guard.group = None;
    rig.guard.scanner = |_, _, _| false;
    let clean = rig.guard.finish();
    let ended = !exists(rig.leader);
    rig.guard.scanner = host_scan;
    rig.guard.scanned(Kill::NotTaken);
    let child_gone = gone_soon(rig.child);
    let image = rig.guard.image.take().expect("the guard kept the image");
    let detached = image.detach(rig.guard.prepared.tool());
    assert!(ended, "the leader is ended and reaped");
    assert!(!clean, "an end with no group kill is not a clean one");
    assert!(child_gone, "cleanup: the marked child is ended");
    assert_ne!(
        detached,
        Detached::Failed,
        "cleanup: the kept image detaches"
    );
}

/// The system's denied trees count as well as the protected ones, a folder
/// beside a denied one is fine, and a tree every preview may read is not.
#[test]
fn the_homes_place_is_outside_every_denied_path() {
    let protected = ["/private/var/x/data".to_owned()];
    for (root, fine) in [
        ("/private/var/x/previews", true),
        ("/private/var/x/data-beside/previews", true),
        ("/private/var/x/data/previews", false),
        ("/Users/u/tmp/previews", false),
        // In a tree every preview may read, one could read another's home.
        ("/Library/Frameworks/previews", false),
    ] {
        let placed = outside_denied(Path::new(root), &protected, None);
        assert_eq!(placed.is_ok(), fine, "{root}: {placed:?}");
    }
}

/// Kills "an unclean end detaches anyway": a scan that does not settle makes
/// the end unclean, and the home stays attached with the guard, named, for
/// whoever can still look at it; the group kill still went out.
#[test]
fn an_end_whose_scan_does_not_settle_keeps_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(true);
    rig.guard.scanner = |_, _, _| false;
    assert!(!rig.guard.finish(), "the end is not clean");
    assert!(rig.home.exists(), "the home is kept attached");
    assert!(gone_soon(rig.child), "the group kill still went out");
    // The row's own cleanup: the kept image, detached by hand.
    let image = rig.guard.image.take().expect("the guard kept the image");
    let detached = image.detach(rig.guard.prepared.tool());
    assert_ne!(detached, Detached::Failed, "the kept image detaches");
}
