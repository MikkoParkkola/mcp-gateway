// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! GH475.NOTICE.1 — an automatic upgrade runs quiet, and the quiet flag must not
//! silence the notices the upgrade exists to deliver.
//!
//! The regression this pins: notice application was conditional on `!quiet`, so
//! the startup path — the only path most operators ever take, and the one that
//! always passes `quiet` — applied no migration at all. `quiet` suppresses
//! progress chatter on stdout; the warnings go to stderr and stay there.
//!
//! Driven through the built binary rather than the library because the defect
//! lived in the wiring between the flag and the migration loop, and only an
//! end-to-end run observes both streams the way an operator does.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

/// Runs `mcp-gateway upgrade` over a data directory that is mid-upgrade from a
/// 2.x install with authentication switched off, and returns `(stdout, stderr)`.
fn upgrade_from_2_x(extra_args: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("version.stamp"), "2.0.0").expect("stamp");
    mcp_gateway::gateway::test_helpers::write_owner_only(
        dir.path().join("gateway.yaml"),
        "auth:\n  enabled: false\n",
    )
    .expect("config");

    let out = gateway_bin::command(dir.path(), gateway_bin::Inherit::Environment)
        .arg("upgrade")
        .args(extra_args)
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .expect("the upgrade command runs");

    assert!(out.status.success(), "upgrade exited {:?}", out.status);
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_quiet_upgrade_still_delivers_the_breaking_change_notices() {
    let (stdout, stderr) = upgrade_from_2_x(&["--quiet"]);

    let header = stderr
        .lines()
        .find(|line| line.contains("changes need your attention"))
        .unwrap_or_else(|| {
            panic!("the 4.0.0 notice never reached a quiet operator; stderr was:\n{stderr}")
        });
    assert!(
        header.starts_with("v4.0.0: "),
        "the notice must name the release it is about; header was:\n{header}"
    );
    // The header count is the defect this pins: it was a hand-written word, so
    // appending an item left the header claiming one fewer than it listed.
    let claimed: usize = header
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| {
            panic!("the notice header does not name a count; header was:\n{header}")
        });
    let listed = stderr
        .lines()
        .filter(|line| {
            line.trim_start().starts_with(|c: char| c.is_ascii_digit()) && line.starts_with("    ")
        })
        .count();
    assert_eq!(
        claimed, listed,
        "the notice header claims {claimed} changes and lists {listed}; stderr was:\n{stderr}"
    );
    assert!(
        stderr.contains("auth is disabled on this gateway"),
        "the auth-disabled posture notice never reached a quiet operator; stderr was:\n{stderr}"
    );
    assert!(
        !stdout.contains("Applying:"),
        "--quiet must still suppress progress chatter on stdout; stdout was:\n{stdout}"
    );
}

#[test]
fn a_dry_run_promises_the_notices_without_delivering_them() {
    let (stdout, stderr) = upgrade_from_2_x(&["--dry-run"]);

    assert!(
        stdout.starts_with("Dry run: would upgrade this install:"),
        "a dry run must say what it would do; stdout was:\n{stdout}"
    );
    assert!(
        !stderr.contains("changes need your attention"),
        "a dry run must not fire the one-time notice; stderr was:\n{stderr}"
    );
}

/// MIK-7394.MIGRATE.3 / MIGRATE.4 — from an installed 3.x the 4.0.0 notice is
/// emitted once, the second run is silent (the version stamp is the guard),
/// and the operator's config is never edited.
#[test]
fn a_3_x_upgrade_notifies_once_and_never_edits_the_config() {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("version.stamp"), "3.9.0").expect("stamp");
    let yaml = dir.path().join("gateway.yaml");
    let original = "auth:\n  enabled: true\n  single_user: true\n";
    mcp_gateway::gateway::test_helpers::write_owner_only(&yaml, original).expect("config");

    let run = || {
        let out = gateway_bin::command(dir.path(), gateway_bin::Inherit::Environment)
            .arg("upgrade")
            .arg("--data-dir")
            .arg(dir.path())
            .output()
            .expect("the upgrade command runs");
        assert!(out.status.success(), "upgrade exited {:?}", out.status);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    let first = run();
    assert!(
        first.contains("v4.0.0: ") && first.contains("changes need your attention"),
        "a 3.x install must get the 4.0.0 notice; stderr was:\n{first}"
    );
    let second = run();
    assert!(
        !second.contains("changes need your attention"),
        "the second run must be silent; stderr was:\n{second}"
    );
    assert_eq!(
        std::fs::read_to_string(&yaml).expect("config"),
        original,
        "the upgrade must never edit the operator's config"
    );
}
