// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `--dry-run` on the config writers, through the real binary (docs/design/dry-run-flags.md, its rows).
//!
//! A dry run prints what would change, by name, and writes nothing: the config, the secret store's files and every
//! client file keep their bytes, and the only path that may appear is the config lock's sidecar. A refusal the real
//! run would hit before writing comes back the same way, with the same exit code. Every child has its own home
//! (`gateway_bin`), and the files store is pinned, so nothing here touches the runner's home or keychain.
#![cfg(all(feature = "webui", feature = "config-export"))]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

/// A value no output and no file may hold after a dry run.
const CANARY: &str = "zq-dry-run-canary-0123456789";

const STORE_LINE: &str = "Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.";

/// Runs the binary with `home` as its home and working folder, `stdin` piped in when given.
fn run(home: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut command = gateway_bin::command(home, gateway_bin::Inherit::Nothing);
    command
        .current_dir(home)
        .env("MCP_GATEWAY_CONFIG_DIR", home)
        // Log lines stay out of stderr: the real run logs the store it opens, which a dry run never opens, and the
        // rows compare what the commands print.
        .env("RUST_LOG", "warn")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(args);
    let mut child = command.spawn().expect("run mcp-gateway"); // spawn-check: waits for exit: each command exits by itself
    if let Some(bytes) = stdin {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Every file under `root` with its bytes, leaving out config lock sidecars (`.<name>.lock`), which a dry run may
/// create.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                dirs.push(path);
            } else if !(name.starts_with('.') && path.extension().is_some_and(|e| e == "lock")) {
                found.insert(path.clone(), std::fs::read(&path).expect("bytes"));
            }
        }
    }
    found
}

fn write_owner_only(path: &Path, body: &str) {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("dir");
    }
    mcp_gateway::gateway::test_helpers::write_owner_only(path, body).expect("write owner-only");
}

/// A config choosing the files store, so stored values land beside it, with `body` after that line.
fn config(home: &Path, body: &str) -> PathBuf {
    let path = home.join("gateway.yaml");
    write_owner_only(&path, &format!("secrets:\n  store: files\n{body}"));
    path
}

/// A Cursor client file under `home` listing `servers` (a JSON object of name to entry).
fn cursor_clients(home: &Path, servers: &serde_json::Value) {
    write_owner_only(
        &home.join(".cursor/mcp.json"),
        &serde_json::json!({ "mcpServers": servers }).to_string(),
    );
}

/// No input value in either stream.
fn assert_no_canary(out: &Output) {
    assert!(!text(&out.stdout).contains(CANARY), "{}", text(&out.stdout));
    assert!(!text(&out.stderr).contains(CANARY), "{}", text(&out.stderr));
}

/// The shared format: the first line is the header; a change output ends with the footer, and the one-line no-change
/// output (plus any skip lines) has none.
fn assert_shared_format(preview: &str) {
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
/// left every byte where it was.
fn assert_refused_alike(home: &Path, args: &[&str]) {
    let before = snapshot(home);
    let mut dry: Vec<&str> = args.to_vec();
    dry.push("--dry-run");
    let preview = run(home, &dry, None);
    assert_eq!(snapshot(home), before, "the dry run changed a file");
    let real = run(home, args, None);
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

/// Rows 1, 2, 5, 7 (`add`): a credential bound for the store is named, never shown; the store line prints once; the
/// config and the store keep their bytes; exit 0; the shared format.
#[test]
fn add_dry_run_names_the_change_and_writes_nothing() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    let before = snapshot(home);
    let body = format!(r#"{{"API_KEY":"{CANARY}"}}"#);
    let out = run(
        home,
        &[
            "-c",
            path.to_str().expect("utf-8"),
            "add",
            "srv",
            "--command",
            "node server.js",
            "--env-file",
            "-",
            "--dry-run",
        ],
        Some(body.as_bytes()),
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "a dry run writes nothing");
    assert!(stdout.contains("  add backend 'srv'"), "{stdout}");
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("API_KEY") && l.ends_with("would go to the secret store")),
        "{stdout}"
    );
    assert_eq!(stdout.matches(STORE_LINE).count(), 1, "{stdout}");
    assert!(!stdout.contains("Added '"), "no result line: {stdout}");
    assert_shared_format(&stdout);
    assert_no_canary(&out);
}

/// Row 5, the other half: with nothing bound for the store, no store line.
#[test]
fn add_dry_run_without_a_stored_value_prints_no_store_line() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    let out = run(
        home,
        &[
            "-c",
            path.to_str().expect("utf-8"),
            "add",
            "plain",
            "--command",
            "node server.js",
            "--dry-run",
        ],
        None,
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert!(stdout.contains("  add backend 'plain'"), "{stdout}");
    assert!(!stdout.contains(STORE_LINE), "{stdout}");
}

/// Rows 1, 2 (`remove`): no question is asked off a terminal, the removal is named, nothing is written; `--yes` is
/// honoured the same way.
#[test]
fn remove_dry_run_names_the_removal_and_asks_nothing() {
    for extra in [&[][..], &["--yes"][..]] {
        let home = tempfile::tempdir().expect("home");
        let home = home.path();
        let path = config(home, "backends:\n  srv:\n    command: echo srv\n");
        let before = snapshot(home);
        let mut args = vec![
            "-c",
            path.to_str().expect("utf-8"),
            "remove",
            "srv",
            "--dry-run",
        ];
        args.extend_from_slice(extra);
        let out = run(home, &args, None);
        let stdout = text(&out.stdout);
        assert!(
            out.status.success(),
            "{extra:?}: {stdout}\n{}",
            text(&out.stderr)
        );
        assert_eq!(
            snapshot(home),
            before,
            "{extra:?}: a dry run writes nothing"
        );
        assert!(stdout.contains("  remove backend 'srv'"), "{stdout}");
        assert!(!stdout.contains("Removed '"), "no result line: {stdout}");
        assert_shared_format(&stdout);
    }
}

/// Row 3 (`add`): a name already configured is refused alike.
#[test]
fn add_dry_run_refuses_as_the_real_run_does() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "backends:\n  srv:\n    command: echo srv\n");
    let path = path.to_str().expect("utf-8").to_owned();
    assert_refused_alike(
        home,
        &["-c", &path, "add", "srv", "--command", "node server.js"],
    );
}

/// Row 3 (`remove`): a backend that is not there is refused alike.
#[test]
fn remove_dry_run_refuses_as_the_real_run_does() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "backends:\n  srv:\n    command: echo srv\n");
    let path = path.to_str().expect("utf-8").to_owned();
    assert_refused_alike(home, &["-c", &path, "remove", "missing", "--yes"]);
}

/// Row 3 (`setup wizard`): a discovered server whose secret reference does not resolve is refused alike.
#[test]
fn wizard_dry_run_refuses_as_the_real_run_does() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(
        home,
        &serde_json::json!({
            "zq-unresolved": {"command": "npx", "env": {"API_KEY": "file:/nonexistent/zq-dry-run/token"}},
        }),
    );
    let path = config(home, "");
    let path = path.to_str().expect("utf-8").to_owned();
    assert_refused_alike(home, &["setup", "wizard", "--yes", "--output", &path]);
}

/// Row 3 (`cap discover`): a target config that does not load is refused alike.
#[test]
fn discover_dry_run_refuses_as_the_real_run_does() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(home, &serde_json::json!({"zq-one": {"command": "npx"}}));
    let target = home.join("target.yaml");
    write_owner_only(&target, "backends: [not, a, mapping\n");
    let target = target.to_str().expect("utf-8").to_owned();
    assert_refused_alike(
        home,
        &[
            "cap",
            "discover",
            "--write-config",
            "--config-path",
            &target,
        ],
    );
}

/// `--dry-run` without `--write-config` is a usage error: alone it would do nothing.
#[test]
fn discover_dry_run_needs_write_config() {
    let home = tempfile::tempdir().expect("home");
    let out = run(home.path(), &["cap", "discover", "--dry-run"], None);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
}

/// Rows 1, 2, 7, 11 (`setup wizard`, existing config): the import is named, the literal never shown, nothing is
/// written, and neither the "Imported" line nor the next-steps block prints.
#[test]
fn wizard_dry_run_names_the_import_and_prints_no_result() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(
        home,
        &serde_json::json!({"zq-alpha": {"command": "npx", "env": {"API_KEY": CANARY}}}),
    );
    let path = config(home, "");
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "setup",
            "wizard",
            "--yes",
            "--dry-run",
            "--output",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "a dry run writes nothing");
    assert!(stdout.contains("'zq-alpha'"), "{stdout}");
    assert!(!stdout.contains("Imported "), "{stdout}");
    assert!(!stdout.contains("Next steps:"), "{stdout}");
    assert!(!stdout.contains("  Added '"), "{stdout}");
    assert_no_canary(&out);
}

/// Row 8 (`setup wizard`, first run): the dry run creates nothing at all, not even a lock file or the missing
/// folder; each path it names as created exists after the real first run, and each backend it names is in the
/// config the real run writes.
#[test]
fn wizard_first_run_dry_run_names_what_the_real_run_creates() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(home, &serde_json::json!({"zq-first": {"command": "npx"}}));
    let target = home.join("fresh").join("gateway.yaml");
    let target_arg = target.to_str().expect("utf-8").to_owned();
    let before = snapshot(home);
    let preview = run(
        home,
        &[
            "setup",
            "wizard",
            "--yes",
            "--dry-run",
            "--output",
            &target_arg,
        ],
        None,
    );
    let stdout = text(&preview.stdout);
    assert!(
        preview.status.success(),
        "{stdout}\n{}",
        text(&preview.stderr)
    );
    assert_eq!(snapshot(home), before, "a first-run dry run writes nothing");
    assert!(
        !home.join("fresh").exists(),
        "the missing folder is not created"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("Dry run: would create ")),
        "{stdout}"
    );
    assert!(
        stdout.contains("auth.bearer_token would go to the secret store"),
        "{stdout}"
    );
    assert_eq!(stdout.matches(STORE_LINE).count(), 1, "{stdout}");
    let created: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("  create "))
        .collect();
    let added: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("  add backend '")?.strip_suffix('\''))
        .collect();
    assert!(added.contains(&"zq-first"), "{stdout}");

    let real = run(
        home,
        &["setup", "wizard", "--yes", "--output", &target_arg],
        None,
    );
    assert!(real.status.success(), "{}", text(&real.stderr));
    for path in &created {
        assert!(
            Path::new(path).exists(),
            "named as created but not created: {path}"
        );
    }
    let written = std::fs::read_to_string(&target).expect("the real run wrote the config");
    for name in &added {
        assert!(
            written.contains(name),
            "named as added but not written: {name}"
        );
    }
}

/// Row 9: `setup wizard --dry-run --configure-client` leaves every client file byte-identical; no stored value
/// appears anywhere in its output, the export rows included; and its planned gateway entry is the one
/// `setup export --dry-run` prints after the real import.
#[test]
fn wizard_dry_run_with_configure_client_leaves_client_files_alone() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(
        home,
        &serde_json::json!({"zq-client": {"command": "npx", "env": {"API_KEY": CANARY}}}),
    );
    let path = config(home, "");
    let path_arg = path.to_str().expect("utf-8").to_owned();
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "setup",
            "wizard",
            "--yes",
            "--configure-client",
            "--dry-run",
            "--output",
            &path_arg,
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}\n{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    assert_eq!(
        snapshot(home),
        before,
        "client files and the config keep their bytes"
    );
    assert_no_canary(&out);

    let real = run(
        home,
        &["setup", "wizard", "--yes", "--output", &path_arg],
        None,
    );
    assert!(real.status.success(), "{}", text(&real.stderr));
    let export = run(
        home,
        &[
            "setup",
            "export",
            "--target",
            "all",
            "--dry-run",
            "--config",
            &path_arg,
        ],
        None,
    );
    assert!(export.status.success(), "{}", text(&export.stderr));
    assert_eq!(
        planned_entry(&text(&out.stdout)),
        planned_entry(&text(&export.stdout)),
        "the wizard's preview exports what setup export would after the real write"
    );
}

/// The "Planned gateway entry" block of an export's output: its heading and the JSON up to the next blank line.
fn planned_entry(stdout: &str) -> String {
    stdout
        .lines()
        .skip_while(|l| !l.starts_with("Planned gateway entry"))
        .take_while(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Grok r3 #1: on a first run the real wizard creates the config with `init`, then the merge refuses. The preview
/// shows `init`'s creations, then gives the merge's refusal with the real run's exit code and stderr.
#[test]
fn wizard_first_run_dry_run_shows_init_then_the_merge_refusal() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(
        home,
        &serde_json::json!({
            "zq-unresolved": {"command": "npx", "env": {"API_KEY": "file:/nonexistent/zq-dry-run/token"}},
        }),
    );
    let target = home.join("gateway.yaml");
    let target = target.to_str().expect("utf-8").to_owned();
    let preview = run(
        home,
        &["setup", "wizard", "--yes", "--dry-run", "--output", &target],
        None,
    );
    assert!(
        text(&preview.stdout).contains("Dry run: would create "),
        "{}",
        text(&preview.stdout)
    );
    assert_refused_alike(home, &["setup", "wizard", "--yes", "--output", &target]);
}

/// Row 10: `cap discover --write-config --dry-run --format json` keeps stdout one JSON document; the preview goes
/// to stderr.
#[test]
fn discover_dry_run_keeps_structured_stdout_one_document() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(
        home,
        &serde_json::json!({"zq-json": {"command": "npx", "env": {"API_KEY": CANARY}}}),
    );
    let path = config(home, "");
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "cap",
            "discover",
            "--write-config",
            "--dry-run",
            "--format",
            "json",
            "--config-path",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "a dry run writes nothing");
    serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON document ({e}): {}",
            text(&out.stdout)
        )
    });
    let stderr = text(&out.stderr);
    assert!(stderr.contains("Dry run: would "), "{stderr}");
    assert!(
        stderr.contains("would adopt 'zq-json'; may be skipped when written: size"),
        "{stderr}"
    );
    assert_no_canary(&out);
}

/// Rows 12, 13 (`setup export`): the shared header and footer, and the export's own body lines kept.
#[test]
fn export_dry_run_uses_the_shared_format_and_keeps_its_body() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "setup",
            "export",
            "--target",
            "cursor",
            "--dry-run",
            "--config",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "a dry run writes nothing");
    assert!(
        stdout.contains("Planned gateway entry (proxy mode):"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("Dry-run mode"),
        "the old header is gone: {stdout}"
    );
    assert_shared_format(&stdout);
}

/// Row 13 (`upgrade`): the shared header, and no `[dry-run] ` prefix left.
#[test]
fn upgrade_dry_run_uses_the_shared_format() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    config(home, "");
    let out = run(home, &["upgrade", "--dry-run"], None);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert!(!stdout.contains("[dry-run] "), "{stdout}");
    assert_shared_format(&stdout);
}
