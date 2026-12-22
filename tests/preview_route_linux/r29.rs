// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! R29 through the route of a running gateway: a process that leaves the
//! preview's session (`setsid`, then a fork whose parent exits) must not
//! outlive the preview, whether it ends in a 200, a 504 or a dropped client.
//! Each row first finds that process on the host with the shape it claims:
//! exactly one, in a session of its own, orphaned onto the namespace's init
//! (the fixture's own parent). Then it pulls the trigger and looks again.
//! The fixture sleeps once stdin closes instead of exiting, so the route's
//! teardown is the only thing that can end it.
//!
//! Known limit of r29c: a Busy released before teardown ends is seen only
//! while the escapee outlives the start of the admitted preview's marker
//! child. When the escapee dies before that child is forked, `/proc` holds
//! no trace of the overlap; seeing it needs ordering evidence from the
//! product side.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::marker_scan::{Stat, argv, pids, sleeping, sleeping_each, stat};
use super::{
    BEARER, FIXTURE, Gateway, PREVIEW, SudoDir, elf_fixture, gateway_bin, sandbox_runs, sudo_dir,
    write_config,
};

/// How long a row waits for the escapee's whole shape to show.
const TOPOLOGY: Duration = Duration::from_secs(10);
/// How long `/proc` may lag a teardown the route awaited before answering:
/// the floor for a poll budget in new test code, and a small part of the
/// 120 s a surviving escapee lives.
const GONE: Duration = Duration::from_secs(10);
/// The disconnect row's hang guard: well clear of the preview's deadline and
/// teardown together, so only a Busy that is never released runs it out.
const RELEASED: Duration = Duration::from_secs(60);
// limit-under-test (absorbed-by: GONE): it only paces polls, each bounded by GONE, TOPOLOGY or RELEASED
const POLL: Duration = Duration::from_millis(100);

/// One row's sleep length, unique to this test process and row and short
/// enough that a survivor of a red run ends by itself in about two minutes.
fn marker(row: u8) -> String {
    marker_of(std::process::id(), row)
}

/// Fixed width (a Linux pid has at most 7 digits, a row at most 3), so every
/// marker has one length and none can sit inside another: `fixture_pid`'s
/// search of a script's text finds only its own fixture.
fn marker_of(pid: u32, row: u8) -> String {
    format!("120.{pid:07}{row:03}")
}

#[test]
fn no_marker_is_inside_another() {
    let (short, long) = (marker_of(1234, 1), marker_of(12341, 1));
    assert_eq!(short.len(), long.len());
    assert!(!long.contains(&short) && !short.contains(&long));
}

/// A shell loop that waits until `go` exists, giving up after about a
/// minute. A fixture that gave up never serves: it goes straight to its
/// final bounded sleep, so one left behind by a red run ends on its own and
/// no row has to find and kill processes on the host.
fn wait_for(go: &str) -> String {
    format!(
        "i=0; until [ -e '{go}' ] || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done\n\
         [ -e '{go}' ] || exec sleep 120\n"
    )
}

/// The fixture at `dir/name`: it leaves the escapee behind, waits until `go`
/// exists, then serves like [`FIXTURE`]; when stdin ends it sleeps on.
fn escaping(dir: &Path, name: &str, marker: &str, go: &Path) -> PathBuf {
    let go = go.to_str().expect("UTF-8 go path");
    let prelude = format!(
        "setsid sh -c 'exec 0</dev/null 1>/dev/null 2>&1; sleep {marker} & exit' \
         0</dev/null 1>/dev/null 2>&1 &\n{}",
        wait_for(go)
    );
    program(dir, name, &prelude)
}

/// The disconnect row's second preview: no escapee, only a `sleep <marker>`
/// child that shows it has started, then a wait on its own `go`.
fn control(dir: &Path, marker: &str, go: &Path) -> PathBuf {
    let go = go.to_str().expect("UTF-8 go path");
    let prelude = format!("sleep {marker} &\n{}", wait_for(go));
    program(dir, "control", &prelude)
}

fn program(dir: &Path, name: &str, prelude: &str) -> PathBuf {
    let serve = FIXTURE
        .replace("@CANARY@", "/nonexistent-r29-canary")
        .replace("@CONTROL@", "/nonexistent-r29-control");
    std::fs::create_dir_all(dir).expect("the fixture's folder");
    elf_fixture::sh_elf(dir, name, &format!("{prelude}{serve}\nexec sleep 120\n"))
}

/// The fixture's own shell: `sh -c` running the script that names `marker`
/// and calls `setsid` (the short-lived middle shell's script does neither).
fn fixture_pid(marker: &str) -> Option<u32> {
    pids().into_iter().find(|pid| {
        let args = argv(*pid);
        args.len() >= 3
            && args[0] == "sh"
            && args[1] == "-c"
            && args[2].contains("setsid")
            && args[2].contains(marker)
    })
}

/// The escapee's pid once its whole shape holds, or what is still missing.
fn escaped(marker: &str) -> Result<u32, String> {
    let found = sleeping(marker);
    let [sleeper] = found[..] else {
        return Err(format!("{} sleepers for {marker}", found.len()));
    };
    let fixture = fixture_pid(marker).ok_or("no fixture shell")?;
    let (Some(s), Some(f)) = (stat(sleeper), stat(fixture)) else {
        return Err("a stat read failed".into());
    };
    if s.session == f.session {
        return Err(format!("same session as the fixture: {s:?} {f:?}"));
    }
    if s.parent != f.parent {
        return Err(format!("not yet orphaned onto init: {s:?} {f:?}"));
    }
    Ok(sleeper)
}

/// Wait for the escapee's shape, and fail naming what was seen if it never
/// holds: the ticket's fail-fast, so a host that cannot show it fails here.
async fn see_escapee(marker: &str, gateway: &Gateway) -> u32 {
    let started = Instant::now();
    loop {
        match escaped(marker) {
            Ok(pid) => return pid,
            Err(why) if started.elapsed() >= TOPOLOGY => panic!(
                "no escapee of the claimed shape within {TOPOLOGY:?}: {why}\n\
                 sleepers: {:?}\n{}",
                sleeping(marker)
                    .iter()
                    .map(|p| (*p, stat(*p)))
                    .collect::<Vec<_>>(),
                gateway.logs()
            ),
            Err(_) => tokio::time::sleep(POLL).await,
        }
    }
}

/// Fail unless every `sleep <marker>` is gone within `GONE`.
async fn assert_gone(marker: &str, what: &str) {
    let started = Instant::now();
    while !sleeping(marker).is_empty() {
        let left: Vec<(u32, Option<Stat>)> =
            sleeping(marker).iter().map(|p| (*p, stat(*p))).collect();
        assert!(started.elapsed() < GONE, "{what}: still running: {left:?}");
        tokio::time::sleep(POLL).await;
    }
}

/// At the row's end, writes every `go` the row named, so a fixture a red run
/// left behind stops waiting at once instead of after its minute. Nothing is
/// killed: every wait and sleep in the fixtures is bounded, so what a red
/// run leaves ends on its own within about three minutes.
struct Leftovers {
    gos: Vec<PathBuf>,
}

impl Drop for Leftovers {
    fn drop(&mut self) {
        for go in &self.gos {
            let _ = std::fs::write(go, b"");
        }
    }
}

/// The sudo-made bind with a config in it, and a gateway on that config.
struct Rig {
    bind: SudoDir,
    gateway: Gateway,
    _state: tempfile::TempDir,
}

async fn rig() -> Option<Rig> {
    if !sandbox_runs(Path::new(gateway_bin::path())).await {
        return None;
    }
    let bind = sudo_dir()?;
    // The route hides the loaded config's folder from the preview, so the
    // config gets a folder of its own: the fixtures and `go` files stay
    // readable in the bind around it.
    let hidden = bind.path().join("hidden");
    std::fs::create_dir(&hidden).expect("a folder for the r29 config");
    let yaml = hidden.join("r29.yaml");
    write_config(&yaml);
    let state = tempfile::tempdir().expect("a home for the r29 gateway");
    let gateway = Gateway::start(state.path(), &yaml).await;
    Some(Rig {
        bind,
        gateway,
        _state: state,
    })
}

fn request(name: &str, program: &Path) -> Value {
    json!({"name": name, "command": program.to_str().expect("UTF-8")})
}

/// One admin request to the preview route on a task of its own, with no
/// client timeout, so the row can drop it mid-flight.
fn post(port: u16, body: Value) -> tokio::task::JoinHandle<(u16, Value)> {
    tokio::spawn(async move {
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("an HTTP client")
            .post(format!("http://127.0.0.1:{port}{PREVIEW}"))
            .bearer_auth(BEARER)
            .json(&body)
            .send()
            .await
            .expect("the preview request");
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, value)
    })
}

/// Describe `body` and return it with the confirmation the answer carried.
async fn described(gateway: &Gateway, body: &Value) -> Value {
    let (status, answer) = gateway.preview(body).await;
    assert_eq!(status, 202, "describe step: {answer}\n{}", gateway.logs());
    let mut confirm = body.clone();
    confirm["confirm"] = answer["confirm"].clone();
    confirm
}

/// How a run of the escaping fixture ends.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// `go` is written once the escapee is seen: the preview answers 200.
    Answered,
    /// `go` is never written: the preview runs out its deadline, 504.
    Deadline,
}

/// Run the escaping fixture to `ending`. The route awaits its teardown
/// before it answers, so the escapee should be gone at the answer already;
/// the row allows [`GONE`] (10 s, the timing check's floor for a poll budget
/// in new test code) for `/proc` to show it, against the 120 s a survivor
/// lives. That is checked before the status, so a survivor fails the row
/// whatever the status.
async fn escapee_gone_after(row: u8, ending: Ending, expected: u16) {
    let Some(rig) = rig().await else { return };
    let mark = marker(row);
    let go = rig.bind.path().join(format!("go-{row}"));
    let _leftovers = Leftovers {
        gos: vec![go.clone()],
    };
    let fixture = escaping(
        &rig.bind.path().join("bin"),
        &format!("r29-{row}"),
        &mark,
        &go,
    );
    // Described first, so the topology's clock starts with the run itself.
    let confirm = described(&rig.gateway, &request("r29", &fixture)).await;
    let preview = rig.gateway.preview(&confirm);
    let watch = async {
        see_escapee(&mark, &rig.gateway).await;
        if let Ending::Answered = ending {
            std::fs::write(&go, b"").expect("the go file");
        }
    };
    let ((status, answer), ()) = tokio::join!(preview, watch);
    assert_gone(&mark, &format!("{ending:?}")).await;
    assert_eq!(status, expected, "{answer}\n{}", rig.gateway.logs());
    rig.gateway.stop().await;
}

/// R29a: after a 200.
#[tokio::test]
async fn r29a_a_double_forked_escapee_is_gone_after_a_200() {
    require_private_home!();
    escapee_gone_after(1, Ending::Answered, 200).await;
}

/// R29b: after a 504, the preview's deadline run out.
#[tokio::test]
async fn r29b_a_double_forked_escapee_is_gone_after_a_504() {
    require_private_home!();
    escapee_gone_after(2, Ending::Deadline, 504).await;
}

/// R29c: after the client drops its request. The run goes on to its
/// deadline holding Busy; a second, harmless preview is refused as Busy
/// while the escapee lives, and once admitted, the escapee must be gone. A
/// sampled check also fails the row if the two are ever seen running at
/// once (sampled every 100 ms: it catches an overlap longer than a sample,
/// not a proof of none).
#[tokio::test]
async fn r29c_a_double_forked_escapee_is_gone_after_a_client_disconnect() {
    require_private_home!();
    let Some(rig) = rig().await else { return };
    let (mark, started_mark) = (marker(3), marker(4));
    let bin = rig.bind.path().join("bin");
    let (never, go) = (rig.bind.path().join("go-3"), rig.bind.path().join("go-4"));
    let _leftovers = Leftovers {
        gos: vec![never.clone(), go.clone()],
    };
    let fixture = escaping(&bin, "r29-3", &mark, &never);
    let first = described(&rig.gateway, &request("r29", &fixture)).await;
    let second = control(&bin, &started_mark, &go);
    // Busy is checked before the token is spent, so one confirmation of the
    // second preview serves every try.
    let confirm = described(&rig.gateway, &request("r29-control", &second)).await;
    let began = Instant::now();
    // The same hang guard as a deadline, the form a poll's guard takes.
    let released_by = Instant::now() + RELEASED;
    let dropped = post(rig.gateway.port, first);
    see_escapee(&mark, &rig.gateway).await;

    // While the first run surely holds Busy: one refusal, with the escapee
    // seen alive after it.
    let (status, answer) = until_answered(post(rig.gateway.port, confirm.clone()), began).await;
    assert_busy(status, &answer);
    assert!(
        !sleeping(&mark).is_empty(),
        "the escapee ended before the disconnect"
    );

    dropped.abort();
    let cancelled = dropped.await;
    assert!(
        cancelled
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_cancelled),
        "the first request was not cancelled: {cancelled:?}"
    );

    // Refused while Busy is held; admitted once the run is torn down. The
    // overlap check is sampled every 100 ms: it catches an overlap longer
    // than a sample, not a proof of none. Each poll reads both markers from
    // one pass over `/proc`, and the second preview's sleeper seen beside the
    // escapee fails the row.
    let running = 'admitted: loop {
        let attempt = post(rig.gateway.port, confirm.clone());
        while !attempt.is_finished() {
            assert!(
                Instant::now() < released_by,
                "Busy was never released\n{}",
                rig.gateway.logs()
            );
            let seen = sleeping_each(&[&mark, &started_mark]);
            if !seen[1].is_empty() {
                // One pass suffices: `pids()` lists `/proc` whole before any
                // read, so a control in the listing already existed when the
                // escapee was read, and an escapee read live then (born
                // first) was alive beside it.
                assert!(
                    seen[0].is_empty(),
                    "the second preview started beside the escapee: {seen:?}"
                );
                break 'admitted attempt;
            }
            tokio::time::sleep(POLL).await;
        }
        let (status, answer) = attempt.await.expect("the refused attempt");
        assert_busy(status, &answer);
        tokio::time::sleep(POLL).await;
    };
    std::fs::write(&go, b"").expect("the control's go file");
    let (status, answer) = tokio::time::timeout(RELEASED, running)
        .await
        .expect("the second preview answered")
        .expect("the second preview's task");
    assert_eq!(status, 200, "{answer}\n{}", rig.gateway.logs());
    assert_gone(&mark, "after the disconnect").await;
    rig.gateway.stop().await;
}

/// Only Busy may turn the second preview away here; any other refusal (a
/// bad, expired or spent confirmation) fails the row.
fn assert_busy(status: u16, answer: &Value) {
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"], "a preview is already running", "{answer}");
}

/// Wait for an attempt's answer, within the row's hang guard.
async fn until_answered(
    attempt: tokio::task::JoinHandle<(u16, Value)>,
    began: Instant,
) -> (u16, Value) {
    while !attempt.is_finished() {
        assert!(began.elapsed() < RELEASED, "no answer within {RELEASED:?}");
        tokio::time::sleep(POLL).await;
    }
    attempt.await.expect("the attempt's task")
}
