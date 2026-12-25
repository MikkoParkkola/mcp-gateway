// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The launch's guard with the real `hdiutil` and a real process group, on
//! macOS only: the stages the launch rows cannot reach through the helper.
//! A refusal after the spawn, before the watchdog, ends the group and the
//! home; an end whose scan does not settle, or whose watchdog reports
//! survivors, keeps the home attached; an end names the processes its scan
//! killed or could not confirm ended.

use std::path::PathBuf;
use std::process::Stdio;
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

/// Who holds the rig's leader.
#[derive(Clone, Copy)]
enum Held {
    /// The guard alone, as a launch refused after its spawn holds it.
    Guard,
    /// The memory watchdog, as a running preview's.
    Watchdog,
    /// A watchdog whose kill never takes, so it reports `Survived`.
    Surviving,
}

/// The rig, its leader held as `held` says.
async fn rig(held: Held) -> Rig {
    let (mut guard, home, temp) = fixture::guard_with_home();
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args(["-c", "sleep 300 & echo $!; exec sleep 300"])
        .env(MARK, &guard.mark)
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
    match held {
        Held::Guard => guard.leader = Some(leader),
        Held::Watchdog => {
            let watchdog = Watchdog::over(leader, watchdog::BOUND, watchdog::EVERY)
                .map_err(|refused| refused.1)
                .expect("the watchdog starts");
            guard.watchdog = Some(watchdog);
        }
        Held::Surviving => guard.watchdog = Some(fixture::surviving(leader)),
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
fn rig_on(held: Held) -> (tokio::runtime::Runtime, Rig) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let rig = runtime.block_on(rig(held));
    (runtime, rig)
}

/// A row's own cleanup: the image an unclean end kept, detached by hand.
fn detach_kept(rig: &mut Rig) {
    let image = rig.guard.image.take().expect("the guard kept the image");
    let detached = image.detach(rig.guard.prepared.tool());
    assert_ne!(detached, Detached::Failed, "the kept image detaches");
}

/// A launch refused after its spawn, before the watchdog took the leader:
/// the guard still kills the group, scans, reaps the leader and detaches
/// the home, and calls that end clean.
#[test]
fn a_refusal_after_the_spawn_ends_the_group_and_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Guard);
    assert!(rig.home.exists(), "premise: the home is attached");
    assert!(rig.guard.finish().clean, "the end is clean");
    assert!(!exists(rig.leader), "the leader is reaped");
    assert!(gone_soon(rig.child), "the group's child is ended");
    assert!(!rig.home.exists(), "the home is detached and removed");
}

/// Kills "an unclean end detaches anyway": a scan that does not settle makes
/// the end unclean, and the home stays attached with the guard, named, for
/// whoever can still look at it; the group kill still went out. The end
/// names, once each, every process the scan signalled or left unresolved,
/// and calls none of them killed.
#[test]
fn an_end_whose_scan_does_not_settle_keeps_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Watchdog);
    rig.guard.scanner = |_, _, _| Scanned {
        signalled: vec![41, 43],
        reported: vec![42, 43],
        ..Scanned::default()
    };
    let ended = rig.guard.finish();
    assert!(!ended.clean, "the end is not clean");
    assert!(rig.home.exists(), "the home is kept attached");
    assert!(gone_soon(rig.child), "the group kill still went out");
    detach_kept(&mut rig);
    assert_eq!(ended.left, [41, 42, 43]);
    assert!(ended.killed.is_empty(), "{:?}", ended.killed);
}

/// A watchdog that reports `Survived` makes the end unclean and keeps the
/// home, even when the scan after it settles. What that scan killed is
/// known ended, so it is never named as unconfirmed.
#[test]
fn an_end_whose_watchdog_reports_survived_keeps_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Surviving);
    rig.guard.scanner = settled_scan;
    let ended = rig.guard.finish();
    assert!(!ended.clean, "the end is not clean");
    assert!(rig.home.exists(), "the home is kept attached");
    detach_kept(&mut rig);
    assert!(ended.left.is_empty(), "{:?}", ended.left);
}

/// A scan that settled after killing 51, and after a kill of 52 that was
/// refused before 52 ended.
fn settled_scan(_: &str, _: Kill, _: scan::Preview) -> Scanned {
    Scanned {
        killed: vec![51],
        reported: vec![52],
        clean: true,
        ..Scanned::default()
    }
}

/// A clean end names what its scan killed, and nobody as unconfirmed.
#[test]
fn a_clean_end_names_the_escapees_its_scan_killed() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Watchdog);
    rig.guard.scanner = settled_scan;
    let ended = rig.guard.finish();
    assert!(ended.clean, "the end is clean");
    assert_eq!(ended.killed, [51]);
    assert!(ended.left.is_empty(), "{:?}", ended.left);
}

/// The report lists the folders the profile opens by stat alone: here the
/// home's ancestors, outermost first.
#[test]
fn the_report_lists_the_folders_read_by_stat_only() {
    let report = isolation("/private/tmp/previews/home", &[], None).expect("the report");
    let report = serde_json::to_value(report).expect("JSON");
    assert_eq!(
        report["stat_only"],
        serde_json::json!(["/private", "/private/tmp", "/private/tmp/previews"])
    );
}
