// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows T1a-c, T2a, T3a-g, T5, and S1-S8 for the shared stream reader. The terminal ones are Linux only, through
//! tests/common/pty.rs.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/pty.rs"]
mod pty;
#[path = "common/stream.rs"]
mod stream;
#[path = "common/upgrading_entry.rs"]
mod upgrading_entry;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

// Only a hang may reach it: on Windows each refused connection takes 2 s, and removing an OAuth server makes eight.
const LIMIT: Duration = Duration::from_secs(30);
const CONFIG: &str = "backends:\n  a:\n    command: echo a\n  b:\n    command: echo b\n";
const REGISTRY: &str =
    r#"{"schema":1,"skills":{"s":{"name":"s","description":"a skill","body":"b\n"}}}"#;

/// A private home holding a gateway.yaml with backends a and b, and a skills registry with skill s.
fn home() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("home");
    let config = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&config, CONFIG).expect("config");
    let registry = dir.path().join("skills.json");
    mcp_gateway::gateway::test_helpers::write_owner_only(&registry, REGISTRY).expect("registry");
    (dir, config, registry)
}

/// The binary in `home` with `args`, nothing inherited, the home as its working directory.
fn gateway(home: &Path, args: &[&str]) -> Command {
    let mut command = gateway_bin::command(home, gateway_bin::Inherit::Nothing);
    command.current_dir(home).args(args);
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command
}

/// Run with stdin `stdin`; a pipe is held open by the row and never written to, so a read would block rather than
/// see the end of input. The child must finish within LIMIT, or the row fails with what it printed.
fn within_limit(mut command: Command, stdin: Stdio) -> Output {
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn() // spawn-check: waits for exit: within_limit polls the child to its exit and kills it at the deadline
        .expect("spawn");
    let held = child.stdin.take();
    // Read both pipes while the child runs, so a full pipe cannot stall it until the deadline.
    let stdout = stream::start(
        child.stdout.take().expect("stdout pipe"),
        stream::no_error_ends,
    );
    let stderr = stream::start(
        child.stderr.take().expect("stderr pipe"),
        stream::no_error_ends,
    );
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll") {
            break status;
        }
        if started.elapsed() > LIMIT {
            let bound = Instant::now() + Duration::from_secs(1);
            stream::kill_within(&mut child, bound);
            // Each stream gets its own second after the cleanup, so one held open cannot use up the other's time.
            let out = stdout.shown(Instant::now() + Duration::from_secs(1));
            let err = stderr.shown(Instant::now() + Duration::from_secs(1));
            panic!(
                "waited past {LIMIT:?} for an answer off a terminal; stdout:\n{out}\nstderr:\n{err}"
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(held);
    // The pipes must end by the deadline too (a grandchild holding one fails the row), with at least a second after a
    // child that exits right at it.
    let until = (started + LIMIT).max(Instant::now() + Duration::from_secs(1));
    let read = |name: &str, reading: stream::Reading| {
        reading.wait(until).unwrap_or_else(|(why, bytes)| {
            panic!(
                "{name}: {why}; it carried:\n{}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    Output {
        status,
        stdout: read("stdout", stdout),
        stderr: read("stderr", stderr),
    }
}

/// Run with stdin a pipe held open and never written to (T2a: a read would block, not see the end of input).
fn piped_open(command: Command) -> Output {
    within_limit(command, Stdio::piped())
}

/// Run with stdin from /dev/null (piped, closed): the scripted case, under the same deadline.
fn piped(command: Command) -> Output {
    within_limit(command, Stdio::null())
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// T2a: off a terminal, without --yes, each deleting or picking command stops at once with exit 2 and exactly the
/// house two-line error (`error: <message>`, then the remedy), byte for byte: its own question, "stdin is not a
/// terminal" and the --yes remedy; nothing it would change has changed.
#[test]
fn t2a_off_a_terminal_without_yes_exits_two_and_names_yes() {
    let (dir, config, registry) = home();
    let out_file = dir.path().join("wizard.yaml");
    // Each command's own question, as its handler asks it (add_remove.rs, skills.rs, entry.rs).
    let cases: [(&str, &str, Vec<String>); 3] = [
        (
            "remove",
            "Remove backend 'a'?",
            vec![
                "--config".into(),
                config.display().to_string(),
                "remove".into(),
                "a".into(),
            ],
        ),
        (
            "skills remove",
            "Remove skill 's'?",
            vec![
                "skills".into(),
                "remove".into(),
                "s".into(),
                "--registry".into(),
                registry.display().to_string(),
            ],
        ),
        (
            "setup wizard",
            "Which discovered servers should be imported?",
            vec![
                "setup".into(),
                "wizard".into(),
                "--output".into(),
                out_file.display().to_string(),
            ],
        ),
    ];
    for (label, question, args) in cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = piped_open(gateway(dir.path(), &args));
        let stderr = text(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label}: exit; stderr:\n{stderr}"
        );
        // Byte for byte: `fail(CliExit::Usage, message, remedy)`'s two lines, each ending in a newline.
        assert_eq!(
            stderr,
            format!(
                "error: this command asks \"{question}\" and stdin is not a terminal\nPass --yes to proceed.\n"
            ),
            "{label}: stderr"
        );
        // Nothing on stdout: the question is not printed when nobody can answer it.
        assert_eq!(text(&out.stdout), "", "{label}: stdout");
        assert_eq!(
            std::fs::read_to_string(&config).expect("config"),
            CONFIG,
            "{label}: the config is unchanged"
        );
        assert_eq!(
            std::fs::read_to_string(&registry).expect("registry"),
            REGISTRY,
            "{label}: the registry is unchanged"
        );
        assert!(!out_file.exists(), "{label}: the wizard wrote nothing");
    }
}

/// T3d: --yes removes with stdin piped, and asks nothing.
#[test]
fn t3d_yes_removes_piped_without_asking() {
    let (dir, config, registry) = home();
    let out = piped(gateway(
        dir.path(),
        &[
            "--config",
            &config.display().to_string(),
            "remove",
            "--yes",
            "a",
        ],
    ));
    assert!(out.status.success(), "remove --yes: {}", text(&out.stderr));
    assert!(
        !std::fs::read_to_string(&config)
            .expect("config")
            .contains("\n  a:\n"),
        "a is gone"
    );
    assert!(!text(&out.stderr).contains("[y/N]"), "no question");
    let reg = registry.display().to_string();
    let out = piped(gateway(
        dir.path(),
        &["skills", "remove", "--yes", "s", "--registry", &reg],
    ));
    assert!(
        out.status.success(),
        "skills remove --yes: {}",
        text(&out.stderr)
    );
    assert!(
        !std::fs::read_to_string(&registry)
            .expect("registry")
            .contains("\"s\""),
        "s is gone"
    );
    assert!(!text(&out.stderr).contains("[y/N]"), "no question");
}

/// T3e: --force on remove is consent: removed piped, nothing asked.
#[test]
fn t3e_force_is_consent() {
    let (dir, config, _) = home();
    let out = piped(gateway(
        dir.path(),
        &[
            "--config",
            &config.display().to_string(),
            "remove",
            "--force",
            "a",
        ],
    ));
    assert!(
        out.status.success(),
        "remove --force: {}",
        text(&out.stderr)
    );
    assert!(
        !std::fs::read_to_string(&config)
            .expect("config")
            .contains("\n  a:\n"),
        "remove --force removed a"
    );
    assert!(!text(&out.stderr).contains("[y/N]"), "no question");
}

/// Removing a server that signs in with OAuth prints how its sign-in ended, on stdout. Nobody listens on port 9.
#[test]
fn remove_prints_how_the_sign_in_ended() {
    let (dir, config, _) = home();
    let entry = "backends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\"\n    oauth:\n      enabled: true\n";
    mcp_gateway::gateway::test_helpers::write_owner_only(&config, entry).expect("config");
    let config = config.display().to_string();
    let out = piped(gateway(
        dir.path(),
        &["--config", &config, "remove", "--yes", "a"],
    ));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("Removed 'a'."), "{stdout}");
    assert!(
        stdout.contains("saved sign-in could not be found"),
        "{stdout}\n{stderr}"
    );
}

/// T3g: a command whose own flag states consent asks nothing more (here `add --force`; the `validate --fix` and
/// `import apply --force` legs are the next row).
#[test]
fn t3g_add_force_asks_nothing() {
    let (dir, config, _) = home();
    let out = piped(gateway(
        dir.path(),
        &[
            "--config",
            &config.display().to_string(),
            "add",
            "--force",
            "c",
            "--command",
            "echo c",
        ],
    ));
    assert!(out.status.success(), "add --force: {}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("[y/N]"), "no question");
}

/// A shipped capability the validator reports on; rows copy it so `--fix` never touches the tree.
const CAPABILITY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/capabilities/utility/uuid_generate.yaml"
);

/// A one-operation `OpenAPI` document `import apply` turns into drafts.
const OPENAPI: &str = r#"{"openapi":"3.0.0","servers":[{"url":"https://api.example.com"}],"info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"operationId":"getX","responses":{"200":{"description":"ok"}}}}}}"#;

/// T3g, the other legs: `validate --fix` and `import apply --force` already state consent, so piped they run as
/// today and ask nothing.
#[test]
fn t3g_fix_and_force_legs_ask_nothing() {
    let dir = tempfile::tempdir().expect("home");
    let capability = dir.path().join("uuid_generate.yaml");
    std::fs::copy(CAPABILITY, &capability).expect("copy capability");
    let fixed = piped(gateway(
        dir.path(),
        &["validate", "--fix", &capability.display().to_string()],
    ));
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "validate --fix: {}",
        text(&fixed.stderr)
    );
    assert!(!text(&fixed.stderr).contains("[y/N]"), "no question");

    let source = dir.path().join("api.json");
    std::fs::write(&source, OPENAPI).expect("openapi");
    let drafts = dir.path().join("drafts").display().to_string();
    let source = source.display().to_string();
    let args = [
        "import", "apply", "--kind", "openapi", &source, "--output", &drafts, "--force",
    ];
    // Twice: the second run overwrites the first one's drafts, which is what --force consents to.
    for run in ["first", "second"] {
        let out = piped(gateway(dir.path(), &args));
        assert!(
            out.status.success(),
            "import apply --force, {run} run: {}",
            text(&out.stderr)
        );
        assert!(!text(&out.stderr).contains("[y/N]"), "no question");
    }
}

/// T5: the upgrade note tells scripts what changed: it names the three commands and `--yes`. (The fragment's form
/// is checked by `scripts/release/upgrading_fragments.py check`.)
#[test]
fn t5_upgrade_note_names_the_commands_and_yes() {
    let note =
        upgrading_entry::entry("Commands that delete ask first, and need --yes without a terminal");
    for word in ["`remove", "skills remove", "setup wizard", "--yes"] {
        assert!(note.contains(word), "the upgrade note names {word}");
    }
}

/// The shared stream reader's own rows (S1-S4): no child process, just readers whose behaviour is known.
mod stream_reader {
    use super::stream::{self, no_error_ends};
    use std::io::{self, Read};
    use std::time::{Duration, Instant};

    /// Reads `first`, then fails with `error`.
    struct ThenFails {
        first: Option<&'static [u8]>,
        error: fn() -> io::Error,
    }

    impl Read for ThenFails {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.first.take() {
                Some(bytes) => {
                    buf[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                None => Err((self.error)()),
            }
        }
    }

    /// Never ends: 64 bytes on every read, as fast as it is asked, counting up (wrapping at 256) so a kept prefix can
    /// be told apart from other output of the same length.
    struct Flood(u8);

    impl Read for Flood {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(64);
            for byte in &mut buf[..n] {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(n)
        }
    }

    /// Hands over each piece on its own read, in order, then ends.
    struct InOrder(std::collections::VecDeque<&'static [u8]>);

    impl Read for InOrder {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(piece) = self.0.pop_front() else {
                return Ok(0);
            };
            buf[..piece.len()].copy_from_slice(piece);
            Ok(piece.len())
        }
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    /// S1: a stream that ends gives back every byte it carried, across several reads, in order.
    #[test]
    fn s1_complete_output_is_returned_whole() {
        let pieces = InOrder([&b"one\n"[..], b"two\n", b"three\n"].into_iter().collect());
        let reading = stream::start(pieces, no_error_ends);
        assert_eq!(reading.wait(soon()).expect("ended"), b"one\ntwo\nthree\n");
    }

    /// S2: a read error fails the wait and keeps what was read before it; an error `is_end` names is a normal end.
    #[test]
    fn s2_a_read_error_fails_and_an_end_error_ends() {
        let broken = ThenFails {
            first: Some(b"ab"),
            error: || io::Error::other("cut"),
        };
        let (why, bytes) = stream::start(broken, no_error_ends)
            .wait(soon())
            .expect_err("a read error is not an end");
        assert!(why.starts_with("a read failed"), "{why}");
        assert_eq!(bytes, b"ab");
        let ends = ThenFails {
            first: Some(b"ab"),
            error: || io::Error::other("end"),
        };
        let whole = stream::start(ends, |_| true)
            .wait(soon())
            .expect("the named end");
        assert_eq!(whole, b"ab");
    }

    /// S3: a stream something keeps open fails at the deadline (with what it carried) instead of waiting forever.
    #[test]
    fn s3_a_held_open_stream_fails_at_the_deadline() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        io::Write::write_all(&mut writer, b"partial").expect("write");
        let (why, bytes) = stream::start(reader, no_error_ends)
            .wait(soon())
            .expect_err("still open");
        assert_eq!(why, "the stream was still open at the deadline");
        assert_eq!(bytes, b"partial");
        drop(writer);
    }

    /// S4: a stream that never stops writing still ends the wait at its deadline (gpt delta confirm's finding). The
    /// queue already holds pieces when the wait starts and the sender stays alive, so a wait that receives before it
    /// checks its deadline would take those pieces; this one returns at once and takes nothing.
    #[test]
    fn s4_steady_output_stops_at_the_deadline() {
        let passed = Instant::now();
        let (sent, pieces) = std::sync::mpsc::channel();
        for _ in 0..4 {
            sent.send(stream::Piece::Bytes(vec![b'q'; 64]))
                .expect("queue a piece");
        }
        let (why, bytes) = stream::Reading::of(pieces)
            .wait(passed)
            .expect_err("never ends");
        drop(sent);
        assert_eq!(why, "the stream was still open at the deadline");
        assert!(
            bytes.is_empty(),
            "the deadline is checked before any piece is taken: {} bytes",
            bytes.len()
        );
    }

    /// S5: a stream that carries more than the cap fails the row, keeping exactly its first `KEPT_BYTES`, in order.
    #[test]
    fn s5_more_than_the_cap_fails_with_the_prefix() {
        let far = Instant::now() + Duration::from_secs(60);
        let (why, bytes) = stream::start(Flood(0), no_error_ends)
            .wait(far)
            .expect_err("over the cap");
        assert_eq!(
            why,
            format!("the stream carried more than {} bytes", stream::KEPT_BYTES)
        );
        assert_eq!(bytes.len(), stream::KEPT_BYTES);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| usize::from(b) == i % 256),
            "the kept bytes are the stream's first KEPT_BYTES, in order"
        );
    }

    /// S6: past the cap the reader keeps reading and discarding, so a writer is never left blocked on a full pipe (a
    /// child that could not exit would turn the cap into a false timeout): a writer of more than `KEPT_BYTES` finishes
    /// while nobody waits, and the wait then reports the cap with the exact prefix.
    #[test]
    fn s6_a_writer_past_the_cap_is_drained_while_nobody_waits() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let reading = stream::start(reader, no_error_ends);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let total = stream::KEPT_BYTES + 1024 * 1024;
            let mut flood = Flood(0);
            let mut chunk = [0u8; 64];
            let mut written = 0;
            let result = loop {
                if written >= total {
                    break Ok(written);
                }
                let n = flood.read(&mut chunk).expect("fill");
                if let Err(e) = io::Write::write_all(&mut writer, &chunk[..n]) {
                    break Err(e); // the reader let go of the pipe
                }
                written += n;
            };
            drop(writer);
            let _ = done.send(result);
        });
        let written = finished
            .recv_timeout(Duration::from_secs(30))
            .expect("the writer finished, so no full pipe left it blocked")
            .expect("the reader kept the pipe open and drained past the cap");
        assert!(written > stream::KEPT_BYTES);
        let (why, bytes) = reading.wait(soon()).expect_err("over the cap");
        assert_eq!(
            why,
            format!("the stream carried more than {} bytes", stream::KEPT_BYTES)
        );
        assert_eq!(bytes.len(), stream::KEPT_BYTES);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| usize::from(b) == i % 256),
            "the kept bytes are the writer's first KEPT_BYTES, in order"
        );
    }

    /// Ends after `left` counting bytes, `step` per read.
    struct Finite {
        left: usize,
        step: usize,
        next: u8,
    }

    impl Read for Finite {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.left.min(self.step).min(buf.len());
            for byte in &mut buf[..n] {
                *byte = self.next;
                self.next = self.next.wrapping_add(1);
            }
            self.left -= n;
            Ok(n)
        }
    }

    /// S7: a stream of exactly `KEPT_BYTES` is within the cap: it ends normally, whole.
    #[test]
    fn s7_exactly_the_cap_ends_normally() {
        let exact = Finite {
            left: stream::KEPT_BYTES,
            step: 4096,
            next: 0,
        };
        let bytes = stream::start(exact, no_error_ends)
            .wait(Instant::now() + Duration::from_secs(60))
            .expect("exactly the cap is not over it");
        assert_eq!(bytes.len(), stream::KEPT_BYTES);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| usize::from(b) == i % 256)
        );
    }

    /// S8: a read that crosses the cap is cut inside the read: the wait reports the cap with exactly `KEPT_BYTES`.
    #[test]
    fn s8_a_read_across_the_cap_is_cut_inside_it() {
        // 100-byte reads: KEPT_BYTES is not a multiple of 100, so one read straddles the cap.
        let across = Finite {
            left: stream::KEPT_BYTES + 150,
            step: 100,
            next: 0,
        };
        let (why, bytes) = stream::start(across, no_error_ends)
            .wait(Instant::now() + Duration::from_secs(60))
            .expect_err("over the cap");
        assert_eq!(
            why,
            format!("the stream carried more than {} bytes", stream::KEPT_BYTES)
        );
        assert_eq!(bytes.len(), stream::KEPT_BYTES);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| usize::from(b) == i % 256)
        );
    }
}

/// T1a: `validate` with stdout piped prints no colour.
#[test]
fn t1a_piped_validate_has_no_colour() {
    let dir = tempfile::tempdir().expect("home");
    let out = piped(gateway(dir.path(), &["validate", CAPABILITY]));
    assert!(
        !out.stdout.contains(&0x1b),
        "no escape byte on a pipe:\n{}",
        text(&out.stdout)
    );
}

#[cfg(target_os = "linux")]
mod on_a_terminal {
    use super::*;

    /// `validate` of the shipped capability on a terminal, with `NO_COLOR` set to `no_color` or left unset.
    fn validate_on_terminal(no_color: Option<&str>) -> pty::Ran {
        let dir = tempfile::tempdir().expect("home");
        let mut command = gateway(dir.path(), &["validate", CAPABILITY]);
        if let Some(value) = no_color {
            command.env("NO_COLOR", value);
        }
        pty::run(command, "")
    }

    /// T1b: on a terminal, `NO_COLOR=1` turns colour off.
    #[test]
    fn t1b_no_color_on_a_terminal_has_no_colour() {
        let ran = validate_on_terminal(Some("1"));
        assert!(
            ran.screen.contains("AX-001"),
            "the report is shown:\n{}",
            ran.screen
        );
        assert!(
            !ran.screen.contains('\u{1b}'),
            "no escape byte:\n{}",
            ran.screen
        );
    }

    /// T1c: on a terminal with `NO_COLOR` unset, the report is coloured.
    #[test]
    fn t1c_a_terminal_gets_colour() {
        let ran = validate_on_terminal(None);
        assert!(
            ran.screen.contains("AX-001"),
            "the report is shown:\n{}",
            ran.screen
        );
        assert!(
            ran.screen.contains('\u{1b}'),
            "an escape byte:\n{}",
            ran.screen
        );
    }

    fn remove_on_terminal(typed: &str) -> (pty::Ran, PathBuf, tempfile::TempDir) {
        let (dir, config, _) = home();
        let ran = pty::run(
            gateway(
                dir.path(),
                &["--config", &config.display().to_string(), "remove", "a"],
            ),
            typed,
        );
        (ran, config, dir)
    }

    /// T3a: answering no, or an empty line, changes nothing and exits 7.
    #[test]
    fn t3a_no_or_empty_changes_nothing() {
        for typed in ["n\n", "\n"] {
            let (ran, config, _dir) = remove_on_terminal(typed);
            assert_eq!(
                ran.status.code(),
                Some(7),
                "answer {typed:?}; screen:\n{}",
                ran.screen
            );
            assert!(
                ran.screen.contains("Nothing was changed."),
                "{}",
                ran.screen
            );
            assert_eq!(std::fs::read_to_string(&config).expect("config"), CONFIG);
        }
    }

    /// T3b: yes removes; the question is shown exactly once.
    #[test]
    fn t3b_yes_removes_after_one_question() {
        let (ran, config, _dir) = remove_on_terminal("y\n");
        assert!(ran.status.success(), "screen:\n{}", ran.screen);
        assert!(ran.screen.contains("Removed 'a'."), "{}", ran.screen);
        assert_eq!(
            ran.screen.matches("Remove backend 'a'").count(),
            1,
            "one question:\n{}",
            ran.screen
        );
        assert!(
            !std::fs::read_to_string(&config)
                .expect("config")
                .contains("\n  a:\n")
        );
    }

    /// T3c: skills remove asks the same way: no keeps the registry, yes removes.
    #[test]
    fn t3c_skills_remove_asks() {
        let (dir, _, registry) = home();
        let reg = registry.display().to_string();
        let no = pty::run(
            gateway(dir.path(), &["skills", "remove", "s", "--registry", &reg]),
            "n\n",
        );
        assert_eq!(no.status.code(), Some(7), "{}", no.screen);
        assert!(no.screen.contains("Nothing was changed."), "{}", no.screen);
        assert_eq!(
            std::fs::read_to_string(&registry).expect("registry"),
            REGISTRY
        );
        let yes = pty::run(
            gateway(dir.path(), &["skills", "remove", "s", "--registry", &reg]),
            "y\n",
        );
        assert!(yes.status.success(), "{}", yes.screen);
        assert!(yes.screen.contains("Removed 's' from"), "{}", yes.screen);
        assert!(
            !std::fs::read_to_string(&registry)
                .expect("registry")
                .contains("\"s\""),
            "yes removed skill s"
        );
        assert_eq!(
            yes.screen.matches("Remove skill 's'").count(),
            1,
            "{}",
            yes.screen
        );
    }

    /// T3f: a backend that is not there is refused as today, exit 1, before any question.
    #[test]
    fn t3f_missing_is_refused_before_asking() {
        let (dir, config, _) = home();
        let ran = pty::run(
            gateway(
                dir.path(),
                &[
                    "--config",
                    &config.display().to_string(),
                    "remove",
                    "missing",
                ],
            ),
            "y\n",
        );
        assert_eq!(ran.status.code(), Some(1), "{}", ran.screen);
        assert!(
            !ran.screen.contains("[y/N]"),
            "no question for nothing:\n{}",
            ran.screen
        );
    }
}
