// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8042: a CLI write to `gateway.yaml` waits for the cross-process config
//! lock (`.gateway.yaml.lock`) instead of writing over another writer.
//!
//! The test holds the lock with `std::fs::File::lock`, the same primitive as
//! the gateway's own lock (`flock` on unix, `LockFileEx` on Windows). The
//! sync point is the CLI's own "Waiting for" line, not a sleep.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

const START: &str = "# kept by hand\nbackends:\n  old:\n    command: x\n";

/// The CLI in `home` with `args`, isolated as the other CLI-write tests run it,
/// with stderr piped so the test can see the CLI start waiting.
fn spawn_cli(home: &Path, args: &[&str]) -> std::process::Child {
    let mut command = gateway_bin::command(home, gateway_bin::Inherit::Nothing);
    command
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("PATH", home.join("no-system-programs"))
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .args(args);
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command.spawn().expect("spawn mcp-gateway")
}

/// `mcp-gateway add` of a backend called local into `config`.
fn add_args(config: &Path) -> [&str; 6] {
    let config = config.to_str().expect("utf-8 path");
    ["add", "--command", "echo hi", "--config", config, "local"]
}

/// Hold the config lock in `home` as another writer would, on an owner-only
/// sidecar as the gateway creates it: on Windows the CLI refuses a sidecar
/// whose ACL lets anyone else in.
fn hold_lock(home: &Path, name: &str) -> std::fs::File {
    let sidecar = home.join(name);
    mcp_gateway::gateway::test_helpers::write_owner_only(&sidecar, "").expect("sidecar");
    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&sidecar)
        .expect("open the lock sidecar");
    lock.lock().expect("the test holds the config lock");
    lock
}

/// Start the CLI with `args` and return once it says it is waiting for the lock, with that line and the rest of
/// its stderr still open (a closed pipe would fail its next line).
fn spawn_waiting(
    home: &Path,
    args: &[&str],
) -> (
    std::process::Child,
    BufReader<std::process::ChildStderr>,
    String,
) {
    let mut child = spawn_cli(home, args);
    let mut stderr = BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut seen = String::new();
    let mut line = String::new();
    while stderr.read_line(&mut line).expect("read stderr") > 0 {
        seen.push_str(&line);
        if line.contains("Waiting for") {
            return (child, stderr, line);
        }
        line.clear();
    }
    // Reap it before failing, so a broken run leaves no stray process.
    let _ = child.kill();
    let _ = child.wait();
    panic!("the CLI did not wait for the lock; stderr={seen:?}");
}

/// R2: while another writer holds the lock, `add` says it is waiting and
/// writes nothing; once the lock is released it completes.
#[test]
fn a_cli_write_waits_for_the_config_lock() {
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, START).expect("write");
    let lock = hold_lock(home.path(), ".gateway.yaml.lock");

    let (mut child, _stderr, _) = spawn_waiting(home.path(), &add_args(&path));
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        START,
        "nothing may be written while another writer holds the lock"
    );

    lock.unlock().expect("release the config lock");
    let status = child.wait().expect("wait for add");
    assert!(status.success(), "add failed after the lock was released");
    let written = std::fs::read_to_string(&path).expect("read");
    assert!(
        written.contains("local") && written.contains("# kept by hand"),
        "{written}"
    );
}

/// A config that stops loading while `add` waits (another writer saved a
/// broken file) is refused once the lock is free, never replaced by the
/// copy `add` loaded before it waited. The broken file has no comments, so
/// the comment check cannot be what refuses it.
#[test]
fn a_config_broken_while_the_cli_waits_is_not_replaced() {
    const BROKEN: &str = "backends: 5\n";
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, START).expect("write");
    let lock = hold_lock(home.path(), ".gateway.yaml.lock");

    let (mut child, mut stderr, _) = spawn_waiting(home.path(), &add_args(&path));
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, BROKEN).expect("break it");
    lock.unlock().expect("release the config lock");

    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).expect("read stderr");
    let status = child.wait().expect("wait for add");
    assert!(
        !status.success() && rest.contains("Failed to load"),
        "add must refuse a config that no longer loads; stderr={rest:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), BROKEN);
}

/// A canonical home for the skills rows, a local SKILL.md for skill `b` in it, and the import arguments for that
/// source into the home's registry. The source exists before anything is spawned, so a correct import gets past its
/// fetch and reaches the lock.
fn skills_home() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("home");
    let home = dir.path().canonicalize().expect("canonical home");
    std::fs::write(
        home.join("SKILL.md"),
        "---\nname: b\ndescription: the row's skill\n---\nbody of b\n",
    )
    .expect("SKILL.md");
    (dir, home)
}

fn import_args(home: &Path) -> [String; 5] {
    let text = |path: std::path::PathBuf| path.to_str().expect("utf-8 path").to_owned();
    [
        "skills".into(),
        "import".into(),
        text(home.join("SKILL.md")),
        "--registry".into(),
        text(home.join("skills.json")),
    ]
}

/// The skill names in the registry file, read from its JSON.
fn skill_names(registry: &Path) -> Vec<String> {
    let bytes = std::fs::read(registry).expect("the registry");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("registry JSON");
    value["skills"]
        .as_object()
        .map(|skills| skills.keys().cloned().collect())
        .unwrap_or_default()
}

/// K14: `skills import` waits while another process holds the registry's lock, says so exactly once in the
/// config writers' words, and then writes on top of what that writer saved meanwhile.
#[test]
fn skills_import_waits_for_the_registry_lock() {
    let (_dir, home) = skills_home();
    let registry = home.join("skills.json");
    let lock = hold_lock(&home, ".skills.json.lock");
    let args = import_args(&home);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let (mut child, mut stderr, waiting) = spawn_waiting(&home, &args);
    assert!(!registry.exists(), "the waiting import has written nothing");
    let mut other = mcp_gateway::skills::SkillRegistry::new();
    other.insert(
        mcp_gateway::skills::parse_skill_md(
            "---\nname: a\ndescription: the other writer's\n---\na\n",
        )
        .expect("skill a"),
    );
    other.save(&registry).expect("the other writer saves");
    lock.unlock().expect("release the registry lock");

    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).expect("read stderr");
    let status = child.wait().expect("wait for the import");
    assert!(
        status.success(),
        "the import completes once released; stderr={rest:?}"
    );
    assert_eq!(
        waiting,
        format!(
            "Waiting for {} (another writer holds {})...\n",
            registry.display(),
            home.join(".skills.json.lock").display()
        ),
        "the whole waiting line"
    );
    assert!(!rest.contains("Waiting for"), "said once; stderr={rest:?}");
    assert_eq!(skill_names(&registry), ["a", "b"], "both writers' skills");
}

/// K14, uncontended: with no lock held the import says nothing about waiting.
#[test]
fn skills_import_with_the_lock_free_says_no_wait() {
    let (_dir, home) = skills_home();
    let args = import_args(&home);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = spawn_cli(&home, &args)
        .wait_with_output()
        .expect("the import");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr={stderr:?}");
    assert!(!stderr.contains("Waiting for"), "stderr={stderr:?}");
    assert_eq!(skill_names(&home.join("skills.json")), ["b"]);
}

/// A registry another writer leaves malformed while `skills import` waits is refused once the
/// lock is free, never replaced: its bytes stay as that writer left them.
#[test]
fn a_registry_broken_while_import_waits_is_not_replaced() {
    const BROKEN: &str = "{ not json";
    let (_dir, home) = skills_home();
    let registry = home.join("skills.json");
    let lock = hold_lock(&home, ".skills.json.lock");
    let args = import_args(&home);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let (mut child, mut stderr, _) = spawn_waiting(&home, &args);
    std::fs::write(&registry, BROKEN).expect("the other writer breaks it");
    lock.unlock().expect("release the registry lock");

    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).expect("read stderr");
    let status = child.wait().expect("wait for the import");
    assert!(
        !status.success() && rest.contains("Failed to load registry"),
        "the import refuses a registry that no longer loads; stderr={rest:?}"
    );
    assert_eq!(std::fs::read_to_string(&registry).expect("read"), BROKEN);
}
