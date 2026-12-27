// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS launch through the shipped binary (ADR-027): the rows
//! call the launch directly. A system tool runs in its own home image under
//! the run profile, speaks over its pipes, and its end leaves nothing: no
//! process of its group and no home. A fake nvm node serves an MCP request
//! the same way. The launch reads the user's home (the nvm layout lives
//! there), so every row runs on a private one.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use mcp_gateway::preview_sandbox::{Refusal, Started, Target, start_macos_with_helper};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::gateway_bin;

fn target(program: &str, args: &[&str]) -> Target {
    Target {
        program: PathBuf::from(program),
        args: args.iter().map(Into::into).collect(),
    }
}

/// The launch's answer for `program args`, with the route's own `protected`
/// paths; the deadline only bounds a fetch.
async fn launched(program: &str, args: &[&str], protected: &[PathBuf]) -> Result<Started, Refusal> {
    let gateway = Path::new(gateway_bin::path());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    start_macos_with_helper(gateway, &target(program, args), protected, deadline, None).await
}

async fn start(program: &str, args: &[&str]) -> Started {
    let started = launched(program, args, &[]).await;
    started.expect("the preview starts")
}

/// Whether a process with `pid` still exists (a zombie counts).
fn exists(pid: u32) -> bool {
    rustix::process::test_kill_process(as_pid(pid)).is_ok()
}

fn as_pid(pid: u32) -> rustix::process::Pid {
    rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap()
}

/// `pids`, and `home` if one is given, all gone within `within`.
async fn gone(pids: &[u32], home: Option<&Path>, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < until {
        if !home.is_some_and(Path::exists) && !pids.iter().any(|&pid| exists(pid)) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The library's warnings so far, from every row of this test program.
static WARNINGS: Mutex<String> = Mutex::new(String::new());

/// Keeps each warning in [`WARNINGS`] and prints it.
struct Tee;

impl std::io::Write for Tee {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        let mut kept = WARNINGS.lock().unwrap_or_else(PoisonError::into_inner);
        kept.push_str(&String::from_utf8_lossy(line));
        std::io::stdout().write_all(line)?;
        Ok(line.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

/// Whether the library warned that the escapee scan of the preview whose home
/// is `home` did not settle. The preview's marker is its folder's name, before
/// the `-2` of a home made on the second try.
fn scan_did_not_settle(home: &Path) -> bool {
    let warnings = WARNINGS.lock().unwrap_or_else(PoisonError::into_inner);
    home.iter().filter_map(|name| name.to_str()).any(|name| {
        let mark = name.strip_suffix("-2").unwrap_or(name);
        warnings.contains(&format!("mark=\"{mark}\" settled=false"))
    })
}

/// How often a row may meet an end whose escapee scan did not settle.
const TRIES: usize = 3;

/// End the preview `run` started and, with it, the `children` it names. On a
/// busy Mac the escapee scan may reach its limit unsettled (ADR-027): that end
/// is not confirmed and keeps its home by design, so the row runs again, and
/// [`TRIES`] such ends fail it. An end not confirmed for any other reason
/// fails at once. No process may outlive any end, confirmed or not, and no
/// home a confirmed one.
async fn ends_leaving_nothing(run: &impl AsyncFn() -> (Started, Vec<u32>)) {
    // The end answers only yes or no here; the library's own warnings say
    // which part of it was not clean.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(|| Tee)
        .try_init();
    let mut unconfirmed = Vec::new();
    for attempt in 1..=TRIES {
        let (started, children) = run().await;
        let leader = started.preview.id().expect("the leader ran");
        let writable = &started.isolation.writable;
        let home = writable
            .iter()
            .find(|path| path.contains("/mcp-gateway-previews/"))
            .map(PathBuf::from)
            .expect("the report names the home");
        let clean = started.preview.end().await;
        let seen = || {
            let end = if clean { "confirmed" } else { "not confirmed" };
            let children: Vec<String> = children
                .iter()
                .map(|&pid| format!("child {pid} exists={}", exists(pid)))
                .collect();
            format!(
                "end {end} (try {attempt} of {TRIES}): leader {leader} exists={}, [{}], home {} \
                 exists={}; the WARN lines name the reason",
                exists(leader),
                children.join(", "),
                home.display(),
                home.exists()
            )
        };
        assert!(!exists(leader), "the leader is not reaped: {}", seen());
        // A killed child is launchd's to reap: it may linger a moment.
        let due = clean.then_some(home.as_path());
        assert!(
            gone(&children, due, Duration::from_secs(10)).await,
            "the end left something behind: {}",
            seen()
        );
        if clean {
            return;
        }
        assert!(
            scan_did_not_settle(&home),
            "not the scan's limit, so no second try: {}",
            seen()
        );
        unconfirmed.push(seen());
    }
    panic!("no end was confirmed:\n{}", unconfirmed.join("\n"));
}

/// The script every row runs: it prints its home and a background child's
/// pid, then echoes its input. The child stays in the preview's group.
const SCRIPT: &str = r#"sleep 300 & echo "$HOME $!"; exec /bin/cat"#;

/// What the preview wrote on stderr, read for at most 5 s: a row that got no
/// answer names the helper's refusal with it.
async fn stderr_of(started: &mut Started) -> String {
    use tokio::io::AsyncReadExt as _;
    let mut text = String::new();
    let mut capped = (&mut started.stderr).take(64 * 1024);
    let read = capped.read_to_string(&mut text);
    let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
    text
}

/// One line of the preview's output: its home and its child's pid.
async fn first_line(started: &mut Started) -> (PathBuf, u32) {
    let mut lines = BufReader::new(&mut started.stdout).lines();
    let line = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("the preview printed within 20 s")
        .expect("read the preview's output");
    let Some(line) = line else {
        panic!("no first line; stderr: {}", stderr_of(started).await);
    };
    let (home, child) = line.rsplit_once(' ').expect("home and pid");
    (PathBuf::from(home), child.parse().expect("a pid"))
}

/// A system tool starts in its own home image and answers over its pipes;
/// its end is clean and leaves no process of its group and no home.
#[tokio::test]
async fn a_system_tool_runs_in_its_home_and_its_end_leaves_nothing() {
    require_private_home!();
    ends_leaving_nothing(&async || {
        let mut started = start("/bin/sh", &["-c", SCRIPT]).await;
        let (home, child) = first_line(&mut started).await;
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
        drop(lines);
        assert_eq!(echoed.as_deref(), Some("echoed"));
        assert!(
            started.preview.try_wait().unwrap().is_none(),
            "still running"
        );
        (started, vec![child])
    })
    .await;
}

/// A preview whose leader exited is seen exited, with its status, before
/// its end reaps it (the watchdog holds its pid, the group id, until then).
#[tokio::test]
async fn an_exited_preview_is_seen_exited_before_its_end_reaps_it() {
    require_private_home!();
    ends_leaving_nothing(&async || {
        let mut started = start("/bin/sh", &["-c", "exit 3"]).await;
        let status = tokio::time::timeout(Duration::from_secs(20), started.preview.wait())
            .await
            .expect("it exited within 20 s")
            .unwrap();
        if status.code() != Some(3) {
            let stderr = stderr_of(&mut started).await;
            panic!("exit {:?}; stderr: {stderr}", status.code());
        }
        // Read again: a status read that reaped would have nothing left to read.
        let again = started.preview.try_wait().unwrap();
        assert_eq!(again.and_then(|s| s.code()), Some(3), "still waitable");
        (started, Vec::new())
    })
    .await;
}

/// Kills "the status read reaps the leader": a target that exits and leaves
/// a child is seen exited while its leader stays unreaped, so the leader's
/// pid, the group id, is still the preview's when the end's group kill and
/// escapee scan run, and that child is ended with the rest.
#[tokio::test]
async fn an_exited_leader_stays_unreaped_so_its_end_still_ends_its_group() {
    require_private_home!();
    let script = r#"sleep 300 & echo "$HOME $!"; exit 3"#;
    ends_leaving_nothing(&async || {
        let mut started = start("/bin/sh", &["-c", script]).await;
        let (_, child) = first_line(&mut started).await;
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
        (started, vec![child])
    })
    .await;
}

/// A real node starts a detached child, which leaves the preview's group and
/// session (`setsid`); the end finds it by its marker and kills it. That the
/// end also names it is the library's row: the door here gives no pids.
#[tokio::test]
async fn a_descendant_that_left_the_session_is_ended_with_the_preview() {
    require_private_home!();
    let Some(node) = super::node::homebrew_node() else {
        super::required::skip_or_fail("a node installed with Homebrew");
        return;
    };
    let script = "const child = require('child_process').spawn('/bin/sleep', ['300'], \
                  { detached: true, stdio: 'ignore' }); \
                  console.log(process.env.HOME + ' ' + child.pid); process.stdin.resume();";
    ends_leaving_nothing(&async || {
        let mut started = start(node.to_str().unwrap(), &["-e", script]).await;
        let (_, escapee) = first_line(&mut started).await;
        assert!(exists(escapee), "premise: the escapee runs");
        assert_eq!(
            rustix::process::getsid(Some(as_pid(escapee))),
            Ok(as_pid(escapee)),
            "premise: the escapee leads a session of its own"
        );
        (started, vec![escapee])
    })
    .await;
}

/// A dropped preview is torn down on a thread of its own, never on the one
/// worker of this runtime: right after the drop the home is still there,
/// and the group and the home are gone after that thread's teardown.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_preview_is_torn_down_off_the_runtime() {
    require_private_home!();
    let mut started = start("/bin/sh", &["-c", SCRIPT]).await;
    let (home, child) = first_line(&mut started).await;
    let leader = started.preview.id().expect("the leader runs");
    drop(started);
    // A teardown run inside the drop would have removed the home already.
    assert!(home.exists(), "the drop ran the teardown on the worker");
    // A busy Mac can take long to let go of the disk image; the wait ends as
    // soon as all is gone.
    assert!(
        gone(&[leader, child], Some(&home), Duration::from_secs(120)).await,
        "the dropped preview's group and home are gone"
    );
}

/// A program outside the profile's table and the node layouts is refused
/// by name before anything is made.
#[tokio::test]
async fn a_program_outside_the_table_is_refused_before_anything_runs() {
    require_private_home!();
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool");
    crate::test_stub::write_executable(&tool, "#!/bin/sh\n");
    let refused = launched(tool.to_str().unwrap(), &[], &[])
        .await
        .expect_err("refused");
    assert!(
        refused.to_string().contains("system tools and node"),
        "{refused}"
    );
}

/// Kills "nothing checks where the home lies": with the temporary folder
/// itself protected (a config file kept in it), the home would lie inside a
/// path the profile denies, and the preview would fail in a way that names
/// nothing. The launch refuses first, and names that path.
#[tokio::test]
async fn a_home_inside_a_denied_path_is_refused_by_name() {
    require_private_home!();
    let temp = std::fs::canonicalize(std::env::temp_dir()).expect("canonical");
    let protected = std::slice::from_ref(&temp);
    let refused = launched("/bin/sh", &["-c", "exit 0"], protected)
        .await
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("placing the preview's home") && refused.contains(temp.to_str().unwrap()),
        "{refused}"
    );
}

/// SBX.2: a whole preview reads no canary in the gateway's real state
/// folder, in the folder of its config file (handed over the way the route
/// does) or in the user's home; the same `cat` reads each one outside, and
/// reads a file of the preview's own home inside. The two gateway folders are
/// named hidden as well: they lie outside the preview's home, so the default
/// deny alone would refuse these reads.
#[tokio::test]
async fn a_preview_reads_no_canary_in_the_gateways_folders_or_the_home() {
    use tokio::io::AsyncReadExt as _;
    require_private_home!();
    let home = std::env::var_os("MCP_GATEWAY_TEST_HOME_DIR").expect("the private home");
    let home = std::fs::canonicalize(home).expect("canonical");
    let made = |dir: PathBuf| {
        std::fs::create_dir_all(&dir).expect("the folder");
        std::fs::canonicalize(dir).expect("canonical")
    };
    let state = made(mcp_gateway::config_persistence::gateway_data_dir());
    let config = made(home.join(".config/mcp-gateway"));
    let canaries = [&state, &config, &home].map(|dir| {
        let canary = tempfile::NamedTempFile::new_in(dir).expect("a canary");
        std::fs::write(canary.path(), "secret").expect("write the canary");
        canary
    });
    let paths = [0, 1, 2].map(|i| canaries[i].path().to_str().expect("UTF-8"));

    let read_each = r#"for p in "$@"; do /bin/cat "$p"; echo " exit $?"; done"#;
    let outside = std::process::Command::new("/bin/sh")
        .args(["-c", read_each, "sh"])
        .args(paths)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&outside.stdout),
        "secret exit 0\n".repeat(3)
    );

    let script = format!(r#"printf own > "$HOME/own"; set -- "$HOME/own" "$@"; {read_each}"#);
    let mut args = vec!["-c", script.as_str(), "sh"];
    args.extend(paths);
    let started = launched("/bin/sh", &args, std::slice::from_ref(&config)).await;
    let mut started = started.expect("the preview starts");
    let (mut stdout, mut stderr) = (String::new(), String::new());
    let read = async {
        tokio::join!(
            started.stdout.read_to_string(&mut stdout),
            started.stderr.read_to_string(&mut stderr)
        )
    };
    let (out, err) = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("the preview finished within 20 s");
    out.and(err).expect("read the preview's output");
    // Whether the end was clean is the other rows' claim.
    started.preview.end().await;

    let want = format!("own exit 0\n{}", " exit 1\n".repeat(3));
    assert_eq!(stdout, want, "{stderr}");
    for path in paths {
        let denial = format!("{path}: Operation not permitted");
        assert!(stderr.contains(&denial), "{path}: {stderr}");
    }
    let hidden = &started.isolation.hidden;
    for dir in [&state, &config] {
        assert!(
            hidden.iter().any(|h| Path::new(h) == dir),
            "{} is not hidden: {hidden:?}",
            dir.display()
        );
    }
}

/// A fake node under the private home's nvm tree: `--version` answers, any
/// other call reads one line on stdin and answers an `initialize` request.
fn fake_nvm_node(home: &Path) -> PathBuf {
    let bin = home.join(".nvm/versions/node/v1.0.0/bin");
    std::fs::create_dir_all(&bin).expect("the nvm tree");
    let node = bin.join("node");
    let script = r#"#!/bin/sh
if [ "$1" = --version ]; then echo v1.0.0; exit 0; fi
IFS= read -r line
case "$line" in
    *'"method":"initialize"'*)
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake-node","version":"1"}}}' ;;
    *) exit 3 ;;
esac
"#;
    crate::test_stub::write_executable(&node, script);
    node
}

/// Kills "the launch's stdin never reaches a node target": a fake nvm node,
/// started by the macOS launch, passes its version call, reads an MCP
/// `initialize` on the stdin the launch hands out and answers it on stdout;
/// the end is clean.
#[tokio::test]
async fn a_fake_nvm_node_answers_an_mcp_request_on_the_launchs_stdin() {
    require_private_home!();
    let home = std::env::var_os("MCP_GATEWAY_TEST_HOME_DIR").expect("the private home");
    let home = std::fs::canonicalize(home).expect("canonical");
    let node = fake_nvm_node(&home);
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"row","version":"1"}}}"#;
    ends_leaving_nothing(&async || {
        let mut started = start(node.to_str().unwrap(), &["server.js"]).await;
        started.stdin.write_all(request).await.unwrap();
        started.stdin.write_all(b"\n").await.unwrap();
        let mut lines = BufReader::new(&mut started.stdout).lines();
        let answer = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
            .await
            .expect("the fake node answered within 20 s")
            .expect("read the answer");
        drop(lines);
        let Some(answer) = answer else {
            panic!("no answer line; stderr: {}", stderr_of(&mut started).await);
        };
        assert!(
            answer.contains(r#""id":1"#) && answer.contains(r#""result""#),
            "{answer}"
        );
        (started, Vec::new())
    })
    .await;
}
