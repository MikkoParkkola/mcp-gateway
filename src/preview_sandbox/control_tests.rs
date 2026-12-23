// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! T8 (the peer is the helper) and T4 (framing) for the control socket.

use super::{CONTROL_BOUNDS, ControlBounds, MAX_LINE, peer_is_helper, read_line, started_by};
use std::time::Duration;
use tokio::io::{AsyncWriteExt as _, BufReader};

/// `/proc/<pid>/status` of a process whose parent is `ppid`, running as `uid`.
fn status(ppid: &str, uid: &str) -> String {
    format!(
        "Name:\tmcp-gateway\nState:\tS (sleeping)\nPid:\t4242\nPPid:\t{ppid}\nTracerPid:\t0\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\n"
    )
}

/// T8, kills "the peer check is skipped".
#[test]
fn t8_the_helper_under_the_spawned_unshare_as_the_gateway_uid_passes() {
    assert!(peer_is_helper(&status("4241", "1000\t1000\t1000\t1000"), 4241, 1000).is_ok());
}

/// T8, kills "any parent is accepted".
#[test]
fn t8_a_peer_under_another_parent_is_refused() {
    assert!(peer_is_helper(&status("4240", "1000\t1000\t1000\t1000"), 4241, 1000).is_err());
}

/// T8, kills "the uid is not checked, or only one of its fields is".
#[test]
fn t8_a_peer_with_another_uid_is_refused() {
    for uid in [
        "0\t0\t0\t0",
        "1000\t0\t1000\t1000",
        "0\t1000\t1000\t1000",
        "1000\t1000\t1000\t0",
    ] {
        assert!(
            peer_is_helper(&status("4241", uid), 4241, 1000).is_err(),
            "{uid}"
        );
    }
}

/// T8, kills "unreadable parentage reads as a match".
#[test]
fn t8_unreadable_parentage_is_refused() {
    let no_ppid = status("4241", "1000\t1000\t1000\t1000").replace("PPid:\t4241\n", "");
    let no_uid =
        status("4241", "1000\t1000\t1000\t1000").replace("Uid:\t1000\t1000\t1000\t1000\n", "");
    for text in [
        String::new(),
        no_ppid,
        no_uid,
        status("x", "1000\t1000\t1000\t1000"),
        status("4241", "1000"),
        status("4241", "1000\t1000\tx\t1000"),
    ] {
        assert!(peer_is_helper(&text, 4241, 1000).is_err(), "{text:?}");
    }
}

/// A row's bounds: the design's, with the first byte allowed the same.
const B: ControlBounds = CONTROL_BOUNDS;

/// T4, kills "a frame over the cap is read".
#[tokio::test]
async fn t4_a_line_over_one_kib_is_refused() {
    let fits = format!("{}\n", "a".repeat(MAX_LINE - 1));
    let mut reader = BufReader::new(fits.as_bytes());
    assert_eq!(
        read_line(&mut reader, B.frame, B)
            .await
            .expect("a full-size line"),
        "a".repeat(MAX_LINE - 1)
    );
    let over = format!("{}\n", "a".repeat(MAX_LINE));
    let mut reader = BufReader::new(over.as_bytes());
    assert!(read_line(&mut reader, B.frame, B).await.is_err());
}

/// T4, kills "the cap is checked only when a newline arrives": a line read
/// in small chunks is refused at the cap, not buffered until the peer
/// closes or the frame bound ends.
#[tokio::test]
async fn t4_a_line_read_in_chunks_is_refused_at_the_cap() {
    let endless = "a".repeat(2 * MAX_LINE);
    let mut reader = BufReader::with_capacity(16, endless.as_bytes());
    let refused = read_line(&mut reader, B.frame, B)
        .await
        .expect_err("a line with no newline past the cap");
    assert!(format!("{refused:?}").contains("over 1 KiB"), "{refused:?}");
}

/// T4, kills "a frame cut off by a close is taken as a line".
#[tokio::test]
async fn t4_a_line_cut_off_by_a_close_is_refused() {
    for text in ["", "{\"fetch_done\":tr"] {
        let mut reader = BufReader::new(text.as_bytes());
        assert!(
            read_line(&mut reader, B.frame, B).await.is_err(),
            "{text:?}"
        );
    }
}

/// T4, kills "a partial frame may stall forever" and "a silent peer may".
#[tokio::test(start_paused = true)]
async fn t4_a_stalled_frame_and_a_silent_peer_are_cut_off() {
    let (mut helper, gateway) = tokio::io::duplex(4096);
    helper.write_all(b"{\"fetch_").await.expect("write");
    let mut reader = BufReader::new(gateway);
    // The first byte arrived: the rest has `frame`, not the long `first`.
    let read = read_line(&mut reader, Duration::from_secs(3600), B);
    let read = tokio::time::timeout(GUARD, read).await;
    assert!(
        read.expect("a stalled frame was not cut off within the guard")
            .is_err(),
        "a stalled frame was read as a line"
    );
    let (_silent, gateway) = tokio::io::duplex(4096);
    let mut reader = BufReader::new(gateway);
    let read =
        tokio::time::timeout(GUARD, read_line(&mut reader, Duration::from_secs(10), B)).await;
    assert!(
        read.expect("a silent peer was not cut off within the guard")
            .is_err(),
        "a silent peer produced a line"
    );
    drop(helper);
}

/// Over the 10 s hang-guard floor and past every bound a row uses.
const GUARD: Duration = Duration::from_secs(15);

/// Accept one connection from this test process on a fresh socket, expecting
/// its parent to be `parent` and its uid `uid`.
#[cfg(target_os = "linux")]
async fn accept_from_self(parent: u32, uid: u32) -> Result<(), crate::preview_sandbox::Refusal> {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).expect("bind");
    let connect = tokio::spawn(tokio::net::UnixStream::connect(path));
    let accepted =
        tokio::time::timeout(GUARD, super::accept_helper(listener, parent, uid, B, far()))
            .await
            .expect("the accept did not end within the guard");
    let _peer = connect.await.expect("join");
    accepted.map(drop)
}

/// T8 on a real socket, kills "the peer's credentials are not read from the
/// kernel": the connecting process is this one, whose parent is the runner.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn t8_a_real_peer_is_judged_by_its_kernel_credentials() {
    let uid = rustix::process::getuid().as_raw();
    let parent = std::os::unix::process::parent_id();
    assert!(
        accept_from_self(parent, uid).await.is_ok(),
        "the real parent and uid"
    );
    assert!(
        accept_from_self(u32::MAX, uid).await.is_err(),
        "another parent"
    );
    assert!(
        accept_from_self(parent, uid.wrapping_add(1)).await.is_err(),
        "another uid"
    );
}

/// T8, kills "the accept waits for a helper forever".
#[tokio::test(start_paused = true)]
async fn t8_no_connection_within_the_bound_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let listener = tokio::net::UnixListener::bind(dir.path().join("control.sock")).expect("bind");
    let accepted = tokio::time::timeout(GUARD, super::accept_helper(listener, 1, 0, B, far()))
        .await
        .expect("the accept did not end within the guard");
    assert!(accepted.is_err());
}

/// T8, kills "the first matching status line wins": a process name cannot
/// smuggle a second parent or uid line ahead of the real ones.
#[test]
fn t8_a_duplicated_status_field_is_refused() {
    let forged = format!(
        "Name:\tx\nPPid:\t4241\nUid:\t1000\t1000\t1000\t1000\n{}",
        status("1", "1000\t1000\t1000\t1000")
    );
    assert!(peer_is_helper(&forged, 4241, 1000).is_err());
}

/// T8, kills "the listener outlives the accept" and "a second connection is
/// taken": once the helper's one connection is taken, whatever the peer check
/// said, no second connection is served. A connect that goes through must be
/// reset (when read, or already while connecting): it was queued on a copy of
/// the listener's fd that a child another test forks holds until its exec, and
/// closing the last copy resets it. An accepted connection reads an end or a byte instead, or hangs. The
/// row then waits for a refused connect: a live listener never refuses (once
/// its backlog is full it answers "try again"), so the guard fails the row.
/// Linux only: the sandbox runs nowhere else, and on macOS a full backlog
/// refuses.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn t8_no_second_connection_is_served() {
    use tokio::io::AsyncReadExt as _;
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).expect("bind");
    let first = tokio::spawn(tokio::net::UnixStream::connect(path.clone()));
    let accepted = tokio::time::timeout(GUARD, super::accept_helper(listener, 1, 0, B, far()))
        .await
        .expect("the accept did not end within the guard");
    drop(accepted);
    let _first = first.await.expect("join");
    let mut last = String::from("none");
    let refused = tokio::time::timeout(GUARD, async {
        loop {
            match tokio::net::UnixStream::connect(&path).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                Ok(mut taken) => {
                    let read = taken.read(&mut [0_u8; 1]).await;
                    assert!(
                        matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
                        "a second connection was served: its read gave {read:?}"
                    );
                    last = "a queued connect, reset".into();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    last = "a full backlog's try again".into();
                }
                // Queued, then reset before the connect finished: the same
                // closed copy as a taken connect reset on its read.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    last = "a queued connect, reset while connecting".into();
                }
                Err(e) => panic!("a connect after the accept failed otherwise: {e}"),
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        refused.is_ok(),
        "a listener still took connections after the accept; last answer: {last}"
    );
}

/// A `/proc/<pid>/stat` line: field 22, the start time, is `start`.
fn stat(name: &str, start: u64) -> String {
    format!("4242 ({name}) S 1 4242 4242 0 -1 4194560 10 0 0 0 0 0 0 0 20 0 1 0 {start} 1000 10")
}

/// T8, kills "the start time is not checked" and "a start in the accept's
/// own tick refuses": the pid must name a process no newer than the accept.
#[test]
fn t8_a_peer_started_after_the_accept_is_refused() {
    assert!(started_by(&stat("x", 101), 100).is_err(), "a later start");
    assert!(started_by(&stat("x", 100), 100).is_ok(), "the same tick");
    assert!(started_by(&stat("x", 99), 100).is_ok(), "an earlier start");
}

/// T8, kills "the fields are counted from the first ')'": a process name
/// holding ') 1 2' would otherwise shift the start time to a forged field.
#[test]
fn t8_a_crafted_process_name_cannot_shift_the_start_time() {
    assert!(started_by(&stat("a) 1 2", 500), 100).is_err());
}

/// T8, kills "an unreadable start time reads as early".
#[test]
fn t8_an_unreadable_start_time_is_refused() {
    let not_a_number = stat("x", 1).replace(" 1 1000", " y 1000");
    assert_ne!(not_a_number, stat("x", 1), "the start field was replaced");
    for text in [
        "",
        "4242 (x S 1 2",
        "4242 (x) S 1 2 3",
        not_a_number.as_str(),
    ] {
        assert!(started_by(text, u64::MAX).is_err(), "{text:?}");
    }
}

/// T8 on a real process, the kernel row (also run on the 5.4 target): a
/// `/proc/<pid>` directory opened while the child lived never reads its pid
/// again once the child is reaped, so a reused pid cannot be judged.
#[cfg(target_os = "linux")]
#[test]
fn t8_a_proc_directory_never_follows_a_reaped_pid() {
    use super::{boot_ticks, judge_dir, open_peer, read_peer};
    let uid = rustix::process::getuid().as_raw();
    let me = std::process::id();
    let before = boot_ticks();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn");
    let pid = i32::try_from(child.id()).expect("pid");
    let dir = open_peer(pid).expect("the live child's /proc directory");
    assert!(
        judge_dir(&dir, boot_ticks(), me, uid).is_ok(),
        "the live child"
    );
    assert!(
        judge_dir(&dir, 0, me, uid).is_err(),
        "a start after the accept"
    );
    assert!(
        judge_dir(&dir, before.saturating_sub(1), me, uid).is_err(),
        "a child spawned after the clock was read started after it"
    );
    assert!(
        judge_dir(&dir, boot_ticks(), me.wrapping_add(1), uid).is_err(),
        "another parent"
    );
    child.kill().expect("kill");
    child.wait().expect("reap");
    assert!(
        read_peer(&dir, "status").is_err(),
        "status of the reaped child"
    );
    assert!(read_peer(&dir, "stat").is_err(), "stat of the reaped child");
    assert!(
        judge_dir(&dir, u64::MAX, me, uid).is_err(),
        "the reaped child"
    );
}

/// A peer that stopped reading: no write ever completes.
struct Stuck;

impl tokio::io::AsyncWrite for Stuck {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// T4, kills "a write waits for the peer forever": a helper that stops
/// reading its control socket cannot hold the session open past the bound.
#[tokio::test(start_paused = true)]
async fn t4_a_peer_that_stops_reading_is_cut_off() {
    let written = tokio::time::timeout(GUARD, super::write_line(&mut Stuck, "x", B))
        .await
        .expect("the write did not end within the guard");
    assert!(written.is_err());
}

/// A deadline no row reaches.
fn far() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(60)
}

/// R7e, kills "the accept outlives the preview's deadline": a deadline
/// sooner than the accept bound cuts the wait off (the accept bound here is
/// past the guard, so only the deadline can end it in time).
#[tokio::test]
async fn r7e_the_accept_ends_at_the_preview_deadline() {
    let dir = tempfile::tempdir().expect("dir");
    let listener = tokio::net::UnixListener::bind(dir.path().join("control.sock")).expect("bind");
    let bounds = ControlBounds {
        accept: Duration::from_secs(30),
        ..B
    };
    let soon = tokio::time::Instant::now() + Duration::from_secs(1);
    let accepted = tokio::time::timeout(GUARD, super::accept_helper(listener, 1, 0, bounds, soon))
        .await
        .expect("the accept did not end within the guard");
    assert!(accepted.is_err());
}

/// R7j, kills "a step is still polled after the preview's deadline": once the
/// deadline has passed, a step that would finish at once (a ready write) is
/// refused without being polled.
#[tokio::test(start_paused = true)]
async fn r7j_a_step_after_the_deadline_is_never_polled() {
    let polled = std::cell::Cell::new(false);
    let passed = tokio::time::Instant::now();
    let step = async {
        polled.set(true);
        Ok(())
    };
    assert!(super::by_deadline(passed, "a write", step).await.is_err());
    assert!(!polled.get(), "the step ran after the deadline");
}

/// R7k, kills "a write outlives the preview's deadline": a helper that stops
/// reading is cut off at the deadline, not at the frame bound (past the guard
/// here).
#[tokio::test(start_paused = true)]
async fn r7k_a_stuck_write_ends_at_the_deadline() {
    let bounds = ControlBounds {
        frame: Duration::from_secs(3600),
        ..B
    };
    let soon = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut stuck = Stuck;
    let write = super::write_line(&mut stuck, "x", bounds);
    let written = tokio::time::timeout(GUARD, super::by_deadline(soon, "a write", write))
        .await
        .expect("the write did not end within the guard");
    assert!(written.is_err());
}

/// RF4 (NPM.8), kills "a step's wire name drifts" and "`refused` takes any
/// string or null": each step round-trips through `fetch_done` by its fixed
/// name, an absent `refused` is no step, and `null`, a dropped step name or a
/// step in another case refuse the line.
#[test]
fn rf4_each_step_round_trips_and_nothing_else_parses() {
    use crate::preview_sandbox::control_msg::{FetchDone, FetchStep};
    let names = [
        "setup",
        "npm-install",
        "lock-check",
        "npm-ci",
        "sweep",
        "relay",
        "proxy-socket",
        "uv-install",
        "direct-url-check",
    ];
    assert_eq!(FetchStep::ALL.len(), names.len());
    for (step, name) in FetchStep::ALL.into_iter().zip(names) {
        let done = FetchDone {
            fetch_done: true,
            refused: Some(step),
            reason: None,
        };
        let line = serde_json::to_string(&done).expect("encode");
        assert_eq!(
            line,
            format!("{{\"fetch_done\":true,\"refused\":\"{name}\"}}")
        );
        assert_eq!(
            serde_json::from_str::<FetchDone>(&line).expect("parse"),
            done
        );
    }
    let plain: FetchDone = serde_json::from_str("{\"fetch_done\":true}").expect("parse");
    assert_eq!(plain.refused, None);
    assert_eq!(
        serde_json::to_string(&plain).expect("encode"),
        "{\"fetch_done\":true}"
    );
    for line in [
        "{\"fetch_done\":true,\"refused\":null}",
        "{\"fetch_done\":true,\"refused\":\"deadline\"}",
        "{\"fetch_done\":true,\"refused\":\"NpmCi\"}",
        "{\"fetch_done\":true,\"refused\":1}",
    ] {
        assert!(serde_json::from_str::<FetchDone>(line).is_err(), "{line}");
    }
}

/// U-steps (the uv fetch, design 8), kills "a step echoes another's words" and "a
/// step is dropped": each of the nine steps carries its own fixed words,
/// written here as literals, never read back from `describe`.
#[test]
fn u_steps_every_step_has_its_own_words() {
    use crate::preview_sandbox::control_msg::FetchStep;
    let words = [
        (FetchStep::Setup, "preparing the fetch"),
        (FetchStep::NpmInstall, "the fetch's npm install"),
        (FetchStep::LockCheck, "the fetch's lock check"),
        (FetchStep::NpmCi, "the fetch's npm ci"),
        (FetchStep::Sweep, "the fetch's sweep"),
        (FetchStep::Relay, "stopping the fetch's relay"),
        (FetchStep::ProxySocket, "removing the fetch's proxy socket"),
        (FetchStep::UvInstall, "the fetch's uv install"),
        (FetchStep::DirectUrlCheck, "the fetch's direct-URL check"),
    ];
    assert_eq!(
        FetchStep::ALL.to_vec(),
        words.iter().map(|(step, _)| *step).collect::<Vec<_>>()
    );
    for (step, want) in words {
        assert_eq!(step.describe(), want, "{step:?}");
    }
}

/// N13, kills "the session shuts the caller's write direction" (the macOS
/// launch writes its go and the target's requests on the same end): served
/// on borrowed halves of one end of a pair, the session answers the
/// helper's done status, and afterwards the caller still writes on that end
/// and the helper's end reads it, byte for byte.
#[tokio::test]
async fn n13_a_session_on_borrowed_halves_leaves_the_callers_end_open() {
    use tokio::io::AsyncReadExt as _;
    let (gateway, mut helper) = tokio::net::UnixStream::pair().expect("a socket pair");
    helper
        .write_all(b"{\"setup_done\":true}\n")
        .await
        .expect("the status");
    helper.shutdown().await.expect("the helper shuts its side");
    let (read, mut write) = gateway.into_split();
    let mut read = BufReader::new(read);
    let status = super::serve_control_on(&mut read, &mut write, None, far(), CONTROL_BOUNDS).await;
    assert!(matches!(status, Ok(super::SetupStatus::Done)), "{status:?}");
    write
        .write_all(b"after\n")
        .await
        .expect("the caller's end still writes");
    let mut got = [0_u8; 6];
    helper
        .read_exact(&mut got)
        .await
        .expect("the helper's end reads it");
    assert_eq!(&got, b"after\n");
}
