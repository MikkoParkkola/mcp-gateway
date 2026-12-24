// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS launch through the shipped binary (ADR-027), dark: the rows
//! call the launch directly. A system tool runs in its own home image under
//! the run profile, speaks over its pipes, and its end leaves nothing: no
//! process of its group and no home.

use std::path::{Path, PathBuf};
use std::time::Duration;

use mcp_gateway::preview_sandbox::{Started, Target, start_macos_with_helper};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::gateway_bin;

fn target(program: &str, args: &[&str]) -> Target {
    Target {
        program: PathBuf::from(program),
        args: args.iter().map(Into::into).collect(),
    }
}

async fn start(program: &str, args: &[&str]) -> Started {
    start_macos_with_helper(Path::new(gateway_bin::path()), &target(program, args), &[])
        .await
        .expect("the preview starts")
}

/// Whether a process with `pid` still exists (a zombie counts).
fn exists(pid: u32) -> bool {
    rustix::process::test_kill_process(as_pid(pid)).is_ok()
}

fn as_pid(pid: u32) -> rustix::process::Pid {
    rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap()
}

/// `pid` and `home` both gone within `within`.
async fn gone(pids: &[u32], home: &Path, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < until {
        if !home.exists() && !pids.iter().any(|&pid| exists(pid)) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The script every row runs: it prints its home and a background child's
/// pid, then echoes its input. The child stays in the preview's group.
const SCRIPT: &str = r#"sleep 300 & echo "$HOME $!"; exec /bin/cat"#;

/// One line of the preview's output: its home and its child's pid.
async fn first_line(started: &mut Started) -> (PathBuf, u32) {
    let mut lines = BufReader::new(&mut started.stdout).lines();
    let line = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("the preview printed within 20 s")
        .expect("read the preview's output")
        .expect("a first line");
    let (home, child) = line.rsplit_once(' ').expect("home and pid");
    (PathBuf::from(home), child.parse().expect("a pid"))
}

/// A system tool starts in its own home image and answers over its pipes;
/// its end is clean and leaves no process of its group and no home.
#[tokio::test]
async fn a_system_tool_runs_in_its_home_and_its_end_leaves_nothing() {
    let mut started = start("/bin/sh", &["-c", SCRIPT]).await;
    let (home, child) = first_line(&mut started).await;
    let leader = started.preview.id().expect("the leader runs");
    assert!(home.exists(), "the home is mounted: {}", home.display());
    assert_eq!(started.isolation.os, "macos");
    assert!(
        started
            .isolation
            .writable
            .iter()
            .any(|w| Path::new(w) == home),
        "the report names the home writable: {:?}",
        started.isolation.writable
    );
    started.stdin.write_all(b"echoed\n").await.unwrap();
    let mut lines = BufReader::new(&mut started.stdout).lines();
    let echoed = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("the echo came within 20 s")
        .unwrap();
    assert_eq!(echoed.as_deref(), Some("echoed"));
    assert!(
        started.preview.try_wait().unwrap().is_none(),
        "still running"
    );
    assert!(started.preview.end().await, "the end was clean");
    assert!(!exists(leader), "the leader is reaped");
    // The killed child is launchd's to reap: it may linger a moment.
    assert!(
        gone(&[child], &home, Duration::from_secs(10)).await,
        "the group's child is gone and the home removed"
    );
}

/// A preview whose leader exited is seen exited, with its status, before
/// its end reaps it (the watchdog holds its pid, the group id, until then).
#[tokio::test]
async fn an_exited_preview_is_seen_exited_before_its_end_reaps_it() {
    let mut started = start("/bin/sh", &["-c", "exit 3"]).await;
    let leader = started.preview.id().expect("the leader ran");
    let status = tokio::time::timeout(Duration::from_secs(20), started.preview.wait())
        .await
        .expect("it exited within 20 s")
        .unwrap();
    assert_eq!(status.code(), Some(3));
    // Read again: a status read that reaped would have nothing left to read.
    let again = started.preview.try_wait().unwrap();
    assert_eq!(again.and_then(|s| s.code()), Some(3), "still waitable");
    assert!(started.preview.end().await, "the end was clean");
    assert!(!exists(leader), "reaped by the end");
}

/// Kills "the status read reaps the leader": a target that exits and leaves
/// a child is seen exited while its leader stays unreaped, so the leader's
/// pid, the group id, is still the preview's when the end's group kill and
/// escapee scan run, and that child is ended with the rest.
#[tokio::test]
async fn an_exited_leader_stays_unreaped_so_its_end_still_ends_its_group() {
    let script = r#"sleep 300 & echo "$HOME $!"; exit 3"#;
    let mut started = start("/bin/sh", &["-c", script]).await;
    let (home, child) = first_line(&mut started).await;
    let leader = started.preview.id().expect("the leader ran");
    let status = tokio::time::timeout(Duration::from_secs(20), started.preview.wait())
        .await
        .expect("it exited within 20 s")
        .unwrap();
    assert_eq!(status.code(), Some(3));
    assert!(exists(child), "the child outlived its leader");
    assert_eq!(
        rustix::process::getpgid(Some(as_pid(child))),
        Ok(as_pid(leader)),
        "the child is still in the exited leader's group"
    );
    let again = started.preview.try_wait().unwrap();
    assert_eq!(
        again.and_then(|s| s.code()),
        Some(3),
        "the leader is unreaped"
    );
    assert!(started.preview.end().await, "the end was clean");
    // The killed child is launchd's to reap now: it may linger a moment.
    assert!(
        gone(&[child], &home, Duration::from_secs(10)).await,
        "the end ended the child and removed the home"
    );
}

/// A dropped preview is torn down on a thread of its own, never on the one
/// worker of this runtime: right after the drop the home is still there,
/// and the group and the home are gone after that thread's teardown.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_preview_is_torn_down_off_the_runtime() {
    let mut started = start("/bin/sh", &["-c", SCRIPT]).await;
    let (home, child) = first_line(&mut started).await;
    let leader = started.preview.id().expect("the leader runs");
    drop(started);
    // A teardown run inside the drop would have removed the home already.
    assert!(home.exists(), "the drop ran the teardown on the worker");
    assert!(
        gone(&[leader, child], &home, Duration::from_secs(30)).await,
        "the dropped preview's group and home are gone"
    );
}

/// A program outside the profile's table and the node layouts is refused
/// by name before anything is made.
#[tokio::test]
async fn a_program_outside_the_table_is_refused_before_anything_runs() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let refused = start_macos_with_helper(
        Path::new(gateway_bin::path()),
        &target(tool.to_str().unwrap(), &[]),
        &[],
    )
    .await
    .expect_err("refused");
    assert!(
        refused.to_string().contains("system tools and node"),
        "{refused}"
    );
}
