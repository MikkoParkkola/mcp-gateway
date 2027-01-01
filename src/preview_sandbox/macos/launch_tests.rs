// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The launch's guard with the real `hdiutil` and a real process group, on
//! macOS only: the stages the launch rows cannot reach through the helper.
//! A refusal after the spawn, before the watchdog, ends the group and the
//! home; an end whose scan does not settle, or whose watchdog reports
//! survivors, keeps the home attached; an end names the processes its scan
//! killed or only found.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::AsyncBufReadExt as _;

use super::super::MARK;
use super::super::home_image::real_tool_rows;
use super::*;
use crate::transport::procargs::{Ident, Killed, Listed, Mark};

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

/// Kills "the target starts before its watchdog": the start waits for a line
/// the guard refuses to send until the watchdog holds the leader, and then
/// goes on. `echo` stands in for the gateway's helper.
#[tokio::test]
async fn nothing_starts_before_the_watchdog_holds_the_leader() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let prepared = prepare_root(temp.path()).expect("the root is prepared");
    let mut guard = Guard::new(prepared, "held".to_owned());
    let held = || {
        let mut leader = tokio::process::Command::new("/bin/sh")
            .args(["-c", &held_start(), "/bin/echo", "started"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .expect("the shell starts");
        let stdin = leader.stdin.take().expect("piped");
        let stdout = leader.stdout.take().expect("piped");
        (leader, stdin, tokio::io::BufReader::new(stdout).lines())
    };

    // Its input ends with no line sent, so it ends too, and never started.
    let (_unwatched, stdin, mut lines) = held();
    assert!(guard.let_go(&stdin).is_err(), "refused with no watchdog");
    drop(stdin);
    let line = tokio::time::timeout(crate::test_wait::HANG_BOUND, lines.next_line()).await;
    let line = line.expect("in time").expect("read");
    assert_eq!(line, None, "started unwatched");

    let (leader, stdin, mut lines) = held();
    guard.read_leader(&leader);
    let watchdog = Watchdog::over(leader, watchdog::BOUND, watchdog::EVERY)
        .map_err(|refused| refused.1)
        .expect("the watchdog starts");
    guard.watchdog = Some(watchdog);
    guard.let_go(&stdin).expect("let go");
    let line = tokio::time::timeout(crate::test_wait::HANG_BOUND, lines.next_line()).await;
    let line = line.expect("in time").expect("read").expect("a line");
    assert_eq!(line, "started");
    guard.finish();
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
    let (_runtime, mut rig) = rig_on(Held::Guard);
    rig.guard.group = None;
    rig.guard.scanner = |_, _, _| Scanned::default();
    let clean = rig.guard.finish().clean;
    let ended = !exists(rig.leader);
    rig.guard.scanner = host_scan;
    rig.guard.scanned(Kill::NotTaken);
    let child_gone = gone_soon(rig.child);
    detach_kept(&mut rig);
    assert!(ended, "the leader is ended and reaped");
    assert!(!clean, "an end with no group kill is not a clean one");
    assert!(child_gone, "cleanup: the marked child is ended");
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
/// whoever can still look at it; the group kill still went out. The end
/// names each process once: killed when the scan's kill was sent, left when
/// the scan only found it; and it names the group it killed.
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
    assert_eq!(ended.killed, [41, 43]);
    assert_eq!(ended.left, [42]);
    assert!(ended.unsettled, "the end says the scan did not settle");
    let (pid, killed) = (rig.leader, true);
    assert_eq!(ended.group, Some(GroupKill { pid, killed }));
    let said = ended.unconfirmed();
    assert_eq!(said[said.len() - 2..], [OTHERS_LEFT, HOME_OPEN]);
}

/// What an end that is not clean says of processes beside those it names, of
/// processes when it names none left, and of the home it kept.
const OTHERS_LEFT: &str = "other processes may be left";
const NOBODY_KNOWN: &str = "it is not known which processes are left";
const HOME_OPEN: &str = "the cleanup of its home image was not confirmed. \
    Restart the gateway; its next preview tries to clear it.";

/// A busy host's process table: in every pass, one pid is gone before its
/// read. Its clock moves only when the scan waits.
struct Churn {
    pid: u32,
    clock: Duration,
}

impl Churn {
    /// Any pid but the scan's `own`, which a pass leaves out.
    fn beside(own: u32) -> Self {
        Self {
            pid: own.wrapping_add(1),
            clock: Duration::ZERO,
        }
    }
}

impl scan::Table for Churn {
    fn listing(&mut self) -> Option<Listed> {
        Some(Listed::Whole(vec![self.pid]))
    }
    fn identity(&mut self, _: u32) -> Ident {
        Ident::Gone
    }
    fn marked(&mut self, _: u32) -> Mark {
        Mark::Unreadable
    }
    fn kill(&mut self, _: u32, _: u32) -> Killed {
        Killed::NoSuchIdentity
    }
    fn now(&mut self) -> Duration {
        self.clock
    }
    fn idle(&mut self, pause: Duration) {
        self.clock += pause;
    }
}

/// Kills "a stranger is named as a process of the preview": a scan kept from
/// settling by other programs' short processes leaves the end open, and its
/// words name the preview's own group and nobody else.
#[test]
fn an_end_kept_open_by_strangers_names_none_of_them() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Watchdog);
    rig.guard.scanner = |_, kill, who| scan::scan(&mut Churn::beside(who.own), kill, who);
    let ended = rig.guard.finish();
    let child_gone = gone_soon(rig.child);
    detach_kept(&mut rig);
    let group = format!("process group {} killed", rig.leader);
    let want = [group.as_str(), NOBODY_KNOWN, HOME_OPEN];
    assert_eq!(ended.unconfirmed(), want);
    assert!(child_gone, "cleanup: the group is ended");
}

/// Kills "the log blames a process without saying why": an unclean scan's
/// warning says it ran out of time, and counts the strangers by reason with
/// none of their pids.
#[test]
fn an_unsettled_scan_is_logged_with_its_reason() {
    let who = scan::Preview {
        root: 1,
        own: 1,
        uid: 1,
    };
    let (_, log) = crate::test_log_capture::capture_warnings(|| {
        let mut churn = Churn::beside(who.own);
        told("m", scan::scan(&mut churn, Kill::Signalled, who))
    });
    // The launch rows run again on these two fields (tests/preview_sandbox_macos).
    assert!(log.contains(r#"mark="m" settled=false"#), "{log}");
    assert!(log.contains("list_failed_or_cut=false"), "{log}");
    assert!(log.contains("unnamed={GoneBeforeRead: 1}"), "{log}");
    assert!(log.contains("reported={}"), "{log}");
}

/// Kills "a failed fetch row keeps its reason to itself": what those rows
/// print of a scan kept open by other programs or by the preview's own
/// process, and nothing of a clean one.
#[test]
fn the_fetch_rows_print_why_a_scan_stayed_open() {
    use super::super::fetch::rows::why_open;
    let who = scan::Preview {
        root: 1,
        own: 1,
        uid: 1,
    };
    let open = scan::scan(&mut Churn::beside(who.own), Kill::Signalled, who);
    let said = why_open(&open).expect("a reason");
    for part in ["settled=false", "cut=false", "{GoneBeforeRead: 1}"] {
        assert!(said.contains(part), "{said}");
    }
    let own = Scanned {
        settled: true,
        why: [(7, scan::Why::KillRefused)].into(),
        ..Scanned::default()
    };
    let said = why_open(&own).expect("a reason");
    assert!(said.contains("reported={7: KillRefused}"), "{said}");
    let clean = Scanned {
        clean: true,
        settled: true,
        ..Scanned::default()
    };
    assert_eq!(why_open(&clean), None);
}

/// Kills "an early and a late reader disagree": what the end told before its
/// detach is replaced once the detach is done.
#[test]
fn a_late_reader_is_told_the_finished_end() {
    let _serial = real_tool_rows();
    let (runtime, rig) = rig_on(Held::Watchdog);
    let preview = Preview::guarded(rig.guard);
    let known = preview.known();
    let ended = runtime.block_on(preview.finish());
    assert!(ended.clean, "{ended:?}");
    assert_eq!(known.so_far(), ended);
}

/// A group whose every pass waits until its sender is dropped.
struct Stuck(std::sync::mpsc::Receiver<()>);

impl watchdog::Group for Stuck {
    fn members(&mut self) -> Option<Vec<u32>> {
        let _ = self.0.recv();
        Some(Vec::new())
    }
    fn footprint(&mut self, _: u32) -> Option<u64> {
        None
    }
    fn same_leader(&mut self) -> bool {
        true
    }
    fn kill(&mut self) -> Kill {
        Kill::NotTaken
    }
}

/// Kills "a dropped preview runs on until its teardown thread gets to it":
/// the group is killed by the drop itself. The teardown cannot get past the
/// watchdog here until the row lets it, so no other kill can be the one seen.
#[test]
fn a_dropped_preview_is_killed_before_its_teardown_runs() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Guard);
    let leader = rig.guard.leader.take().expect("the guard holds the leader");
    let (hold, stuck) = std::sync::mpsc::channel();
    let watchdog =
        Watchdog::scripted_holding(leader, Stuck(stuck), watchdog::BOUND, watchdog::EVERY)
            .expect("the watchdog starts");
    rig.guard.watchdog = Some(watchdog);
    drop(rig.guard);
    let killed = gone_soon(rig.child);
    drop(hold);
    let until = Instant::now() + crate::test_wait::HANG_BOUND;
    while rig.home.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(killed, "the drop itself killed the group");
    assert!(!rig.home.exists(), "the teardown then removed the home");
}

/// Kills "the teardown after a drop loses a leader the guard itself holds": a
/// preview dropped before its watchdog took over still ends whole.
#[test]
fn a_dropped_guard_that_holds_its_leader_ends_it() {
    let _serial = real_tool_rows();
    let (_runtime, rig) = rig_on(Held::Guard);
    drop(rig.guard);
    let until = Instant::now() + crate::test_wait::HANG_BOUND;
    while (exists(rig.leader) || rig.home.exists()) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!exists(rig.leader), "the leader is ended and reaped");
    assert!(gone_soon(rig.child), "its group is ended");
    assert!(!rig.home.exists(), "the home is detached and removed");
}

/// Kills "a dropped preview's unclean end is thrown away": nobody waits for
/// that end, so the log names what it left open.
#[test]
fn a_dropped_previews_unclean_end_is_logged() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Watchdog);
    rig.guard.scanner = |_, _, _| Scanned {
        reported: vec![42],
        ..Scanned::default()
    };
    let ((), log) = crate::test_log_capture::capture_warnings(|| rig.guard.finish_dropped());
    let child_gone = gone_soon(rig.child);
    detach_kept(&mut rig);
    assert!(log.contains("processes found, not killed: 42"), "{log}");
    assert!(child_gone, "cleanup: the group is ended");
}

/// The preview folders of this process that exist now.
fn previews() -> Vec<PathBuf> {
    let prepared = prepare_root(&std::env::temp_dir()).expect("the preview root");
    std::fs::read_dir(prepared.folder().path())
        .expect("the gateway's folder")
        .map(|entry| entry.expect("an entry").path())
        .collect()
}

/// When an entry was last made or removed in the folder that holds this
/// process's previews.
fn last_change() -> std::time::SystemTime {
    let prepared = prepare_root(&std::env::temp_dir()).expect("the preview root");
    std::fs::metadata(prepared.folder().path())
        .and_then(|meta| meta.modified())
        .expect("the folder's time")
}

/// A launch of `/bin/echo` with `arg` that must be refused: the refusal's
/// text, whether it made a preview folder, which every image lies in, even
/// one it removed again, and the preview folders that it left.
/// `/usr/bin/true` stands in for the gateway.
fn refused_launch(arg: std::ffi::OsString, order: &Order) -> (String, bool, Vec<PathBuf>) {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let _inside = runtime.enter();
    let target = Target {
        program: "/bin/echo".into(),
        args: vec![arg],
    };
    let before = previews();
    let changed = last_change();
    let launched = launch(Path::new("/usr/bin/true"), &target, &[], order);
    let made = last_change() != changed;
    let mut left = previews();
    left.retain(|made| !before.contains(made));
    (launched.expect_err("refused").to_string(), made, left)
}

/// Kills "a step refused once the home exists returns before the teardown":
/// an argument that is not UTF-8 is found out only then, and the home is
/// gone by the time the refusal is there.
#[test]
fn a_refusal_after_the_home_is_made_comes_after_its_teardown() {
    use std::os::unix::ffi::OsStringExt as _;
    let _serial = real_tool_rows();
    let deadline = tokio::time::Instant::now() + crate::test_wait::HANG_BOUND;
    let order = Order::new(deadline, None);
    let (said, made, left) = refused_launch(std::ffi::OsString::from_vec(vec![0xff]), &order);
    assert!(said.contains("reading an argument (not UTF-8)"), "{said}");
    assert!(made, "a home made and removed again shows");
    assert!(left.is_empty(), "{left:?}");
}

/// Kills "a caller that has left still gets a home made": the argument that
/// is not UTF-8 would be refused right after the home, so the word of the
/// caller comes from a check before that; and no preview folder was made, so
/// no image was, not even one the teardown removed.
#[test]
fn a_launch_whose_caller_has_left_makes_no_home() {
    use std::os::unix::ffi::OsStringExt as _;
    let _serial = real_tool_rows();
    let deadline = tokio::time::Instant::now() + crate::test_wait::HANG_BOUND;
    let order = Order::new(deadline, None);
    order.dropped.cancel();
    let (said, made, left) = refused_launch(std::ffi::OsString::from_vec(vec![0xff]), &order);
    assert!(said.contains("the request was dropped"), "{said}");
    assert!(!made, "a preview folder was made");
    assert!(left.is_empty(), "{left:?}");
}

/// Kills "a refused start hides the home it could not detach": the refusal
/// keeps its kind and reason and adds what the teardown left open; after a
/// clean teardown it is unchanged. [`launch`] calls [`torn_down`] on the only
/// path that refuses once a home exists, so the row calls it directly.
#[test]
fn a_refused_start_whose_detach_fails_says_so() {
    let _serial = real_tool_rows();
    let temp = tempfile::tempdir().expect("a temporary base");
    let mut tool = fixture::detaching("exit 1", Path::new("sh"));
    tool.detach = Duration::from_secs(4);
    let (mut guard, _home, _temp) = fixture::guard_with_tool(&tool, temp);
    let said = torn_down(&mut guard, Refusal::Step("a step".to_owned()));
    let image = guard.image.take().expect("the guard kept the image");
    let detached = image.detach(&super::super::home_image::Hdiutil::system());
    assert_ne!(detached, Detached::Failed, "cleanup: the image detaches");
    assert_eq!(said, Refusal::Step(format!("a step; {HOME_OPEN}")));

    let (mut guard, _home, _temp) = fixture::guard_with_home();
    let refusal = Refusal::Command("a reason".to_owned());
    assert_eq!(torn_down(&mut guard, refusal.clone()), refusal);
}

/// Kills "a refused start hides that its watchdog ended it": the refusal
/// keeps its kind and gives the watchdog's reason first, then what the
/// teardown left open.
#[test]
fn a_refused_start_names_why_its_watchdog_ended_it() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Surviving);
    rig.guard.scanner = settled_scan;
    let said = torn_down(&mut rig.guard, Refusal::Command("a reason".to_owned()));
    detach_kept(&mut rig);
    let said = match said {
        Refusal::Command(said) => said,
        other => panic!("another kind of refusal: {other:?}"),
    };
    let why = "a reason; its processes together passed 4 GiB; ";
    assert!(said.starts_with(why), "{said}");
    assert!(said.ends_with(&format!("; {HOME_OPEN}")), "{said}");
}

#[test]
fn a_held_detach_leaves_the_fetchs_killed_processes_told() {
    let _serial = real_tool_rows();
    let temp = tempfile::tempdir().expect("a temporary base");
    let let_go = temp.path().join("let-go");
    let mut tool = fixture::detaching("while [ ! -e \"$0\" ]; do sleep 0.1; done", &let_go);
    // Past the row's own wait, so the row lets the detach go, not this limit.
    tool.detach = 2 * crate::test_wait::HANG_BOUND;
    let (guard, _home, _temp) = fixture::guard_with_tool(&tool, temp);
    let preview = Preview::guarded(guard).after_fetch(vec![412, 413]);
    let known = preview.known();
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let ending = runtime.spawn(preview.finish());
    let until = Instant::now() + crate::test_wait::HANG_BOUND;
    let mut told = known.so_far();
    while told.unsettled && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
        told = known.so_far();
    }
    std::fs::write(&let_go, "").expect("the detach is let go");
    let ended = runtime.block_on(ending).expect("the end");
    assert!(!told.unsettled, "the end told nothing before its detach");
    assert!(told.home_unconfirmed, "told before the detach: {told:?}");
    assert_eq!(told.killed, [412, 413]);
    assert!(ended.clean, "{ended:?}");
    assert_eq!(known.so_far(), ended);
}

/// A detach that failed leaves the end unclean, and the end says that the
/// home's cleanup is what is open; one that succeeded says nothing of it.
#[test]
fn an_end_whose_detach_fails_says_so() {
    let _serial = real_tool_rows();
    let temp = tempfile::tempdir().expect("a temporary base");
    let mut tool = fixture::detaching("exit 1", Path::new("sh"));
    tool.detach = Duration::from_secs(4);
    let (mut guard, home, _temp) = fixture::guard_with_tool(&tool, temp);
    let ended = guard.finish();
    let kept = home.exists();
    let image = guard.image.take().expect("the guard kept the image");
    let detached = image.detach(&super::super::home_image::Hdiutil::system());
    assert_ne!(detached, Detached::Failed, "cleanup: the image detaches");
    assert!(kept, "the home is kept attached");
    assert!(!ended.clean && ended.home_unconfirmed, "{ended:?}");

    let (mut guard, _home, _temp) = fixture::guard_with_home();
    let ended = guard.finish();
    assert!(ended.clean && !ended.home_unconfirmed, "{ended:?}");
}

/// Only a kill that did not take is reported as one: a group found empty,
/// with no kill sent, is not named at all, and one kill that was sent counts
/// whatever a later one says.
#[test]
fn the_group_is_named_by_what_its_kills_did() {
    let named = |killed| Some(GroupKill { pid: 7, killed });
    for (sent, last, want) in [
        (false, Kill::Signalled, named(true)),
        (true, Kill::SeenEmpty, named(true)),
        (true, Kill::NotTaken, named(true)),
        (false, Kill::SeenEmpty, None),
        (false, Kill::NotTaken, named(false)),
    ] {
        assert_eq!(group_kill(Some(7), sent, last), want, "{sent} {last:?}");
    }
    assert_eq!(group_kill(None, false, Kill::NotTaken), None);
}

/// A watchdog that reports `Survived` makes the end unclean and keeps the
/// home, even when the scan after it settles. What that scan killed is
/// named killed, never as found and not killed; and the end says that others
/// may be left, and that the home was kept.
#[test]
fn an_end_whose_watchdog_reports_survived_keeps_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Surviving);
    rig.guard.scanner = settled_scan;
    let ended = rig.guard.finish();
    assert!(!ended.clean, "the end is not clean");
    assert!(rig.home.exists(), "the home is kept attached");
    detach_kept(&mut rig);
    assert_eq!(ended.killed, [51]);
    assert!(ended.left.is_empty(), "{:?}", ended.left);
    assert_eq!(ended.cause, Some("its processes together passed 4 GiB"));
    let said = ended.unconfirmed();
    assert_eq!(said[said.len() - 2..], [NOBODY_KNOWN, HOME_OPEN]);
}

/// A marked process that left the preview's group and session (a double fork
/// around `setsid`), adopted by launchd: its pid. It ends by itself after a
/// minute if nothing ends it.
fn escapee(mark: &str) -> u32 {
    let script = "use POSIX; exit if fork; defined(POSIX::setsid()) or exit 3; exit if fork; \
                  $| = 1; print $$; close STDOUT; exec '/bin/sleep', '60';";
    let out = std::process::Command::new("/usr/bin/perl")
        .args(["-e", script])
        .env(MARK, mark)
        .stdin(Stdio::null())
        // The escapee keeps it open, and the read below waits for its end.
        .stderr(Stdio::null())
        .output()
        .expect("perl runs");
    let pid = String::from_utf8_lossy(&out.stdout);
    pid.trim().parse().expect("the escapee's pid")
}

/// The real scan ends a real escapee, and the end names it. Another test's
/// processes can keep a scan from settling, so either list may name it.
#[test]
fn an_end_kills_and_names_a_process_that_left_the_group() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Watchdog);
    let escapee = escapee(&rig.guard.mark);
    assert!(exists(escapee), "premise: the escapee runs");
    let ended = rig.guard.finish();
    if !ended.clean {
        detach_kept(&mut rig);
    }
    assert!(gone_soon(escapee), "the escapee {escapee} is ended");
    let named = ended.killed.contains(&escapee) || ended.left.contains(&escapee);
    assert!(named, "{escapee} is not named: {ended:?}");
}

/// The report says what the end does and what it cannot find, and nowhere
/// calls a process "stopped" or "gone".
#[test]
fn the_report_states_the_cleanup_and_never_says_stopped_or_gone() {
    let report = isolation("/private/tmp/previews/home", &[], None, None).expect("the report");
    assert_eq!(
        report.cleanup,
        "process group killed, then marked escapees; a process the scan cannot find stays \
         inside the sandbox; the home image detached"
    );
    let report = serde_json::to_string(&report).expect("JSON");
    for word in ["stopped", "gone"] {
        assert!(!report.contains(word), "{word:?}: {report}");
    }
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

/// A clean end names what its scan killed, and nobody as not killed.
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

/// Kills "a fetch step's end takes the home with it": the step's own guard
/// ends its processes by the preview's marker, and the home stays for the
/// next phase, until the preview's guard ends.
#[test]
fn a_fetch_steps_end_leaves_the_home() {
    let _serial = real_tool_rows();
    let (_runtime, mut rig) = rig_on(Held::Guard);
    let mut step = rig.guard.phase(settled_scan);
    assert_eq!(step.mark, rig.guard.mark);
    step.leader = rig.guard.leader.take();
    step.group = rig.guard.group.take();
    (step.pid, step.root) = (rig.guard.pid.take(), rig.guard.root.take());
    let ended = step.finish();
    assert!(ended.clean, "the step ended clean: {ended:?}");
    assert_eq!(ended.killed, [51]);
    assert!(rig.home.exists(), "the step's end left the home");
    assert!(rig.guard.finish().clean, "the end is clean");
    assert!(!rig.home.exists(), "the home is detached and removed");
}

/// The report lists the folder whose names alone the profile opens, the root,
/// and the folders it opens by stat alone: here the home's ancestors,
/// outermost first.
#[test]
fn the_report_lists_the_folders_not_fully_readable() {
    let report = isolation("/private/tmp/previews/home", &[], None, None).expect("the report");
    let report = serde_json::to_value(report).expect("JSON");
    assert_eq!(report["listed_only"], serde_json::json!(["/"]));
    assert_eq!(
        report["stat_only"],
        serde_json::json!(["/private", "/private/tmp", "/private/tmp/previews"])
    );
}
