// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview helper through the shipped binary (ADR-027): the helper
//! builds the production run profile from the plan, so every row here runs
//! the text a preview gets. Each denial has its positive control under the
//! same profile.
#![cfg(target_os = "macos")]

#[path = "common/private_home.rs"]
#[macro_use]
mod private_home;
#[path = "preview_sandbox_macos/fetch.rs"]
mod fetch;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "preview_sandbox_macos/launch.rs"]
mod launch;
#[path = "preview_sandbox_macos/node.rs"]
mod node;
#[path = "common/required.rs"]
mod required;
#[path = "preview_sandbox_macos/rows.rs"]
mod rows;
#[path = "../src/test_stub.rs"]
mod test_stub;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

use serde_json::{Value, json};

/// The marker every preview process inherits (`macos::MARK`).
const MARK: &str = "MCP_PREVIEW_MARK";
/// The marker value the rows' plans carry.
const MARK_VALUE: &str = "row-preview";

/// A preview home with fake protected folders inside it and a readable
/// sibling, all canonical: a missing deny then shows as a read that works,
/// never as the default deny.
pub(crate) struct Rig {
    _root: tempfile::TempDir,
    pub(crate) home: PathBuf,
    pub(crate) protected: Vec<PathBuf>,
    pub(crate) public: PathBuf,
}

pub(crate) fn rig() -> Rig {
    let root = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(root.path()).unwrap().join("home");
    let protected: Vec<PathBuf> = ["state", "config", "data"]
        .iter()
        .map(|name| home.join(name))
        .collect();
    let public = home.join("public");
    for dir in protected.iter().chain([&public]) {
        fs::create_dir_all(dir).unwrap();
    }
    Rig {
        _root: root,
        home,
        protected,
        public,
    }
}

/// The plan's process count: the helper's limit, count plus 256, then lands
/// one under the user's limit, which the kernel takes as it is.
pub(crate) fn processes() -> u64 {
    static MAX: OnceLock<u64> = OnceLock::new();
    let max = MAX.get_or_init(|| {
        let out = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.maxprocperuid"])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.trim().parse().unwrap()
    });
    max - 257
}

/// A plan for `target` under `rig`'s profile, with `env` added to `PATH`
/// and `HOME` (the home itself unless `env` names another).
pub(crate) fn plan(rig: &Rig, target: &[&str], env: &[(&str, &str)], cpu: u64) -> Value {
    let home = rig.home.to_str().unwrap();
    let mut vars = vec![("PATH", "/usr/bin:/bin")];
    if !env.iter().any(|(name, _)| *name == "HOME") {
        vars.push(("HOME", home));
    }
    vars.extend_from_slice(env);
    json!({
        "target": target,
        "env": vars,
        "mark": MARK_VALUE,
        "profile": {"home": home, "protected": rig.protected},
        "cpu": cpu,
        "processes": processes(),
    })
}

/// The helper's last step in the product's start, which `then` goes before:
/// the shell becomes the helper.
const BECOME_HELPER: &str = r#"exec "$0" "$@""#;

/// A command for the helper on `plan`, its gateway home `home`, started the
/// way the product starts it (`HELPER_START`: descriptors 0 to 2 alone; macOS
/// CI's `cargo test` hands its children 4, 5 and 9), with `then` (shell
/// text, may be empty) run just before the helper.
pub(crate) fn helper_command(plan: &Value, home: &Path, then: &str) -> std::process::Command {
    helper_given(&plan.to_string(), home, then)
}

/// [`helper_command`] with the helper's plan argument as given: a plan, or
/// `-` for one on standard input.
pub(crate) fn helper_given(arg: &str, home: &Path, then: &str) -> std::process::Command {
    let start = mcp_gateway::preview_sandbox::HELPER_START;
    let closing = start
        .strip_suffix(BECOME_HELPER)
        .expect("the start ends by becoming the helper");
    let script = format!("{closing}{then}{BECOME_HELPER}");
    let inherit = gateway_bin::Inherit::Nothing;
    let mut command = gateway_bin::wrapped(&["/bin/sh", "-c", &script], home, inherit);
    command.arg("__preview-sandbox").arg(arg);
    command
}

/// The helper run on `plan` to its end, `then` run in its shell first.
pub(crate) fn helper(plan: &Value, then: Option<&str>) -> Output {
    let home = tempfile::tempdir().unwrap();
    let mut command = helper_command(plan, home.path(), then.unwrap_or(""));
    command.output().unwrap()
}

/// `target` run inside `rig`'s profile with the default plan.
pub(crate) fn inside(rig: &Rig, target: &[&str]) -> Output {
    helper(&plan(rig, target, &[], 30), None)
}

/// `out`'s stderr, for messages.
pub(crate) fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `path`'s canary is denied inside and readable outside: the row first
/// reads it outside, so a canary that is missing cannot pass as denied.
pub(crate) fn denied_inside(rig: &Rig, path: &Path, bytes: &[u8]) {
    let shown = path.display();
    assert_eq!(fs::read(path).unwrap(), bytes, "outside: {shown}");
    let out = inside(rig, &["/bin/cat", path.to_str().unwrap()]);
    let stderr = err(&out);
    assert!(!out.status.success(), "read inside: {shown}");
    assert!(out.stdout.is_empty(), "{shown}");
    let denied = stderr.contains("Operation not permitted");
    assert!(denied, "{shown}: {stderr}");
}

/// `path` reads back `bytes` inside the profile.
pub(crate) fn readable_inside(rig: &Rig, path: &Path, bytes: &[u8]) {
    let out = inside(rig, &["/bin/cat", path.to_str().unwrap()]);
    assert!(out.status.success(), "{}: {}", path.display(), err(&out));
    assert_eq!(out.stdout, bytes, "{}", path.display());
}

/// Lines of `out`'s stdout.
pub(crate) fn lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

/// The shell every "denied inside" row runs: a start line, the command,
/// then the command's own exit status.
const REPORTING: &str = r#"echo ran-inside; "$@"; echo "exit=$?""#;

/// `command` run inside `rig`'s profile behind a shell that reports it
/// ran, then its status; `Some(stderr)` when the command itself ran and
/// failed. A launch that never reached the command (the helper refusing,
/// `sandbox-exec` not starting) fails the row, so a refusal that stopped
/// the launch can never pass as the command's own denial.
pub(crate) fn failed_inside(rig: &Rig, command: &[&str]) -> String {
    let mut target = vec!["/bin/sh", "-c", REPORTING, "sh"];
    target.extend_from_slice(command);
    let out = inside(rig, &target);
    let (stdout, stderr) = (lines(&out), err(&out));
    let launched = stdout.first().map(String::as_str) == Some("ran-inside");
    assert!(launched, "{command:?} never ran: {stdout:?} {stderr}");
    let status = stdout.last().and_then(|l| l.strip_prefix("exit="));
    assert!(
        status.is_some_and(|s| s != "0"),
        "{command:?} did not fail: {stdout:?}"
    );
    assert!(!stderr.contains("preview-sandbox:"), "{stderr}");
    stderr
}

/// `command` ran inside and failed with its own message, which starts with
/// its tool's name (`tool:`) and names every one of `names` (the pid, path,
/// port or group it tried).
pub(crate) fn denied_with(rig: &Rig, command: &[&str], tool: &str, names: &[&str]) -> String {
    let said = failed_inside(rig, command);
    assert!(
        said.contains(&format!("{tool}:")),
        "not {tool}'s own words: {said}"
    );
    for name in names {
        assert!(
            said.contains(name),
            "{command:?} does not name {name}: {said}"
        );
    }
    said
}
