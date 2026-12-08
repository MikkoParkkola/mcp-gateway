// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the `--dry-run` rows share: one bounded run of the binary, the byte snapshot, the fixtures and the format,
//! redaction and store checks. The including file declares `gateway_bin` beside this module.
#![allow(dead_code, reason = "each dry-run test crate uses part of this helper")]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use super::gateway_bin;

/// A value no output and no file may hold after a dry run.
pub const CANARY: &str = "zq-dry-run-canary-0123456789";

pub const STORE_LINE: &str = "Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.";

/// A command still running after this is killed and fails its row: a dry run that started a watcher never exits.
const RUN_BOUND: Duration = Duration::from_secs(90);

/// Runs the binary with `home` as its home and working folder, `stdin` piped in when given, logging at info: the
/// redaction rows read both streams as an operator sees them by default.
pub fn run(home: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    run_logging(home, args, stdin, "info")
}

/// [`run`] with the log filter `log`.
pub fn run_logging(home: &Path, args: &[&str], stdin: Option<&[u8]>, log: &str) -> Output {
    run_with(home, args, stdin, log, &[])
}

/// [`run`] at info with the variables `env` set for the child (never an isolation variable).
pub fn run_env(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    run_with(home, args, None, "info", env)
}

fn run_with(
    home: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    log: &str,
    env: &[(&str, &str)],
) -> Output {
    let mut command = gateway_bin::command(home, gateway_bin::Inherit::Nothing);
    command
        .current_dir(home)
        .env("MCP_GATEWAY_CONFIG_DIR", home)
        .env("RUST_LOG", log)
        .envs(gateway_bin::checked_env(env.iter().copied()))
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(args);
    let mut child = command.spawn().expect("run mcp-gateway"); // spawn-check: waits for exit: polled to a bound, then killed
    if let Some(bytes) = stdin {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    // Read on their own threads, so a full pipe never stalls the child while it is polled.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let deadline = Instant::now() + RUN_BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?} still ran after {RUN_BOUND:?}; killed it");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: stdout.join().expect("stdout"),
        stderr: stderr.join().expect("stderr"),
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One snapshot entry: kinds never compare equal to each other, so a link and a file holding its target's text differ.
#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    Dir,
    File(Vec<u8>),
    Link(PathBuf),
}

/// Every file, folder and symlink under `root`: a file with its bytes, a link with its target (never followed, so a
/// dangling link or one to a parent is recorded as itself), leaving out only config lock sidecars
/// (`.<name>.yaml.lock`), which a dry run may create. A folder counts, so a store that made its own folder or lock on
/// open shows.
pub fn snapshot(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut found = BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().expect("file type");
            if kind.is_symlink() {
                let target = std::fs::read_link(&path).expect("link target");
                found.insert(path.clone(), Entry::Link(target));
            } else if kind.is_dir() {
                found.insert(path.clone(), Entry::Dir);
                dirs.push(path);
            } else if !(name.starts_with('.') && name.ends_with(".yaml.lock")) {
                found.insert(
                    path.clone(),
                    Entry::File(std::fs::read(&path).expect("bytes")),
                );
            }
        }
    }
    found
}

pub fn write_owner_only(path: &Path, body: &str) {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("dir");
    }
    mcp_gateway::gateway::test_helpers::write_owner_only(path, body).expect("write owner-only");
}

/// A config choosing the files store, so stored values land beside it, with `body` after that line.
pub fn config(home: &Path, body: &str) -> PathBuf {
    let path = home.join("gateway.yaml");
    write_owner_only(&path, &format!("secrets:\n  store: files\n{body}"));
    path
}

/// A Cursor client file under `home` listing `servers` (a JSON object of name to entry).
pub fn cursor_clients(home: &Path, servers: &serde_json::Value) {
    write_owner_only(
        &home.join(".cursor/mcp.json"),
        &serde_json::json!({ "mcpServers": servers }).to_string(),
    );
}

/// No input value in either stream.
pub fn assert_no_canary(out: &Output) {
    assert!(!text(&out.stdout).contains(CANARY), "{}", text(&out.stdout));
    assert!(!text(&out.stderr).contains(CANARY), "{}", text(&out.stderr));
}

/// The lines the secret store's choice logs when a run opens it (info, or warn on a fallback).
pub const STORE_OPENED: [&str; 2] = ["secret store chosen", "secrets go to files"];

/// The run never opened the secret store: neither stream holds the line its choice logs.
pub fn assert_store_unopened(out: &Output) {
    for stream in [text(&out.stdout), text(&out.stderr)] {
        for line in STORE_OPENED {
            assert!(!stream.contains(line), "the store was opened: {stream}");
        }
    }
}

/// The shared format: the first line is the header; a change output ends with the footer, and the one-line no-change
/// output (plus any skip lines) has none.
pub fn assert_shared_format(preview: &str) {
    let lines: Vec<&str> = preview.lines().filter(|l| !l.trim().is_empty()).collect();
    let first = lines.first().unwrap_or_else(|| panic!("no output"));
    assert!(first.starts_with("Dry run: "), "header: {preview}");
    if first.ends_with("would not change.") {
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with("Rerun without --dry-run to ")),
            "a no-change output has no footer: {preview}"
        );
    } else {
        let last = lines.last().expect("a last line");
        assert!(
            last.starts_with("Rerun without --dry-run to "),
            "footer: {preview}"
        );
    }
}

/// The dry run of `args` and then the real run, both refused alike: same exit code, same stderr, and the dry run
/// left every byte where it was. Logging off: log lines carry timestamps, and the real run logs the store it opens
/// while the dry run does not; the refusal itself is the command's own output, compared byte for byte.
pub fn assert_refused_alike(home: &Path, args: &[&str]) {
    let before = snapshot(home);
    let mut dry: Vec<&str> = args.to_vec();
    dry.push("--dry-run");
    let preview = run_logging(home, &dry, None, "off");
    assert_eq!(snapshot(home), before, "the dry run changed a file");
    let real = run_logging(home, args, None, "off");
    assert!(
        !real.status.success(),
        "the fixture must be refused: {}",
        text(&real.stderr)
    );
    assert_eq!(
        preview.status.code(),
        real.status.code(),
        "{}",
        text(&preview.stderr)
    );
    assert_eq!(text(&preview.stderr), text(&real.stderr));
}
