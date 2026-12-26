// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the one start (`start_with`): the prepare runs off the runtime's
//! thread, for the start and the probe alike, binds its sockets there, the
//! deadline is checked after it, and a launch happens at most once.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{launcher, start_with};
use crate::preview_sandbox::{Refusal, StartFailed, Target};

/// The launch closure's answer.
type Launched = std::future::Ready<Result<u8, Box<StartFailed>>>;

/// A launch closure that counts its calls and answers the prepared value.
fn counting(launches: &Arc<AtomicUsize>) -> impl FnOnce(u8) -> Launched {
    let launches = Arc::clone(launches);
    move |x| {
        launches.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(x))
    }
}

/// R21a, kills "the deadline is not checked after the prepare" and "a late
/// prepare still launches": an instant prepare launches once; a 600 ms one
/// against a 300 ms deadline is refused no sooner than 600 ms, unlaunched.
#[cfg(tp4)]
#[tokio::test]
async fn r21a_the_deadline_is_checked_after_the_prepare() {
    let launches = Arc::new(AtomicUsize::new(0));
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    let quick = start_with(|| Ok(7_u8), counting(&launches), deadline).await;
    assert_eq!(quick.map_err(|f| f.refusal), Ok(7));
    assert_eq!(launches.load(Ordering::SeqCst), 1);

    let launches = Arc::new(AtomicUsize::new(0));
    let begun = tokio::time::Instant::now();
    let deadline = begun + Duration::from_millis(300);
    let slow = || {
        std::thread::sleep(Duration::from_millis(600));
        Ok(7_u8)
    };
    let late = start_with(slow, counting(&launches), deadline).await;
    assert!(begun.elapsed() >= Duration::from_millis(600));
    assert_eq!(
        late.map_err(|f| f.refusal),
        Err(Refusal::Step(
            "the preview's deadline passed before the launch".into()
        ))
    );
    assert_eq!(
        launches.load(Ordering::SeqCst),
        0,
        "a late prepare launched"
    );
}

/// A 10 ms heartbeat on the test's own (current-thread) runtime: its count.
fn heartbeat() -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let beats = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&beats);
    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    (beats, task)
}

/// R21c, kills "the prepare runs on the runtime's thread": on a
/// current-thread runtime a prepare that blocks 2 s leaves a 10 ms heartbeat
/// beating at least 100 times.
#[cfg(tp4)]
#[tokio::test(flavor = "current_thread")]
async fn r21c_a_blocking_prepare_leaves_the_runtime_free() {
    let (beats, task) = heartbeat();
    let launches = Arc::new(AtomicUsize::new(0));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let blocking = || {
        std::thread::sleep(Duration::from_secs(2));
        Ok(1_u8)
    };
    let started = start_with(blocking, counting(&launches), deadline).await;
    task.abort();
    assert!(started.is_ok());
    let beaten = beats.load(Ordering::SeqCst);
    assert!(beaten >= 100, "the heartbeat beat {beaten} times in 2 s");
}

/// R11e, kills "the probe's prepare runs on the runtime's thread": the same
/// 2 s blocking prepare through the probe leaves the heartbeat beating at
/// least 100 times; the prepare refuses, so nothing is spawned.
#[cfg(tp4)]
#[tokio::test(flavor = "current_thread")]
async fn r11e_a_blocking_probe_prepare_leaves_the_runtime_free() {
    let (beats, task) = heartbeat();
    let blocking = || {
        std::thread::sleep(Duration::from_secs(2));
        Err(Refusal::Step("the row's prepare".into()))
    };
    let spawn = |_: &'static std::path::Path, _: &super::plan::Plan| -> Result<_, Refusal> {
        panic!("a refused prepare spawned")
    };
    let host = super::HostFacts::default();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let probed = super::probe_with(blocking, spawn, &host, deadline).await;
    task.abort();
    assert_eq!(probed, Err(Refusal::Step("the row's prepare".into())));
    let beaten = beats.load(Ordering::SeqCst);
    assert!(beaten >= 100, "the heartbeat beat {beaten} times in 2 s");
}

/// R11f, kills "the probe ends at its deadline while its prepare still runs"
/// (the availability lock would then free beside a running prepare): with
/// its deadline already past, the probe stays pending while its prepare is
/// held, and once released answers the prepare's refusal.
#[cfg(tp4)]
#[tokio::test]
async fn r11f_the_probe_ends_only_after_its_prepare() {
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let held = move || match gate.recv_timeout(Duration::from_secs(60)) {
        Ok(()) => Err(Refusal::Step("the row's prepare".into())),
        // Bounded so a broken row ends; the assert below names this answer.
        Err(_) => Err(Refusal::Step("R11f: the prepare was never released".into())),
    };
    let spawn = |_: &'static std::path::Path, _: &super::plan::Plan| -> Result<_, Refusal> {
        panic!("a refused prepare spawned")
    };
    let host = super::HostFacts::default();
    let probe = super::probe_with(held, spawn, &host, tokio::time::Instant::now());
    tokio::pin!(probe);
    // Bounded only so a broken row ends: the old code answered at once.
    let early = tokio::time::timeout(Duration::from_millis(50), &mut probe).await;
    assert!(
        early.is_err(),
        "the probe ended before its prepare: {early:?}"
    );
    release.send(()).expect("the prepare is waiting");
    assert_eq!(probe.await, Err(Refusal::Step("the row's prepare".into())));
}

/// The real prepare for `target` in `phase`, run through [`start_with`] on
/// the test's current-thread runtime, the launch handing the result back.
async fn prepared(target: Target, phase: launcher::Phase) -> launcher::Prepared {
    let ambient = super::Ambient {
        ca_bundle: None,
        runtime_dir: None,
        path: std::env::var_os("PATH"),
    };
    let prepare = move || launcher::prepare(&target, &[], ambient, phase);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let launch = |prepared| std::future::ready(Ok(prepared));
    match start_with(prepare, launch, deadline).await {
        Ok(prepared) => prepared,
        Err(failed) => panic!("the prepare refused: {}", failed.refusal),
    }
}

/// The control socket `prepared` bound exists, in an owner-only directory.
fn assert_control_bound(prepared: &launcher::Prepared) {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    let control = std::path::Path::new(&prepared.plan.control);
    let meta = std::fs::metadata(control).expect("the control socket exists");
    assert!(meta.file_type().is_socket(), "{}", control.display());
    let dir = control.parent().expect("the socket's directory");
    let mode = std::fs::metadata(dir).expect("dir").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{}", dir.display());
}

/// R47, kills "the prepare binds no control socket": the real prepare for
/// `sh`, run in the blocking closure, binds its control socket, and for an
/// npx target its proxy too, whose accept task answers a CONNECT with no
/// credential 407. Tokio's blocking threads already carry the runtime, so
/// no row can kill dropping the closure's explicit `enter()`; it stays so
/// the bind never depends on that.
#[cfg(tp4)]
#[tokio::test(flavor = "current_thread")]
async fn r47_the_real_prepare_binds_inside_the_blocking_closure() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let sh = Target {
        program: "/bin/sh".into(),
        args: Vec::new(),
    };
    let run = prepared(sh, launcher::Phase::Run).await;
    assert_control_bound(&run);
    assert!(run.proxy.is_none(), "the run phase started a proxy");

    if super::fetch_rows::host_npx().is_none() {
        return;
    }
    let npx = Target {
        program: "npx".into(),
        args: vec!["mcp-fake".into()],
    };
    let phase = launcher::Phase::Fetch {
        resolve: Arc::new(super::fetch_registry::TestResolve),
        connect: Arc::new(super::fetch_registry::TestDialer(0)),
    };
    let fetch = prepared(npx, phase).await;
    assert_control_bound(&fetch);
    let proxy = fetch.proxy.as_ref().expect("the fetch phase's proxy");
    let mut client = tokio::net::UnixStream::connect(proxy.unix_path())
        .await
        .expect("the proxy's socket accepts");
    let ask = "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n";
    client.write_all(ask.as_bytes()).await.expect("write");
    let mut head = [0_u8; 12];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut head))
        .await
        .expect("the proxy answered within 10 s")
        .expect("read");
    assert_eq!(&head, b"HTTP/1.1 407", "{}", String::from_utf8_lossy(&head));
}
