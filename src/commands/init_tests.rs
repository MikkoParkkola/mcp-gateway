// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The starter config `init` writes: its admin credential and what it leaves off.

use super::{InitProfile, build_init_config};

/// The starter capabilities are embedded at build time, so a CRLF checkout
/// would ship CRLF bytes in that target's binary. `capabilities/.gitattributes` keeps
/// them LF; this goes red on the Windows job if that rule is lost.
#[test]
fn the_embedded_starter_capabilities_are_lf_only() {
    for (path, body) in super::LOCAL_SAMPLE_CAPABILITIES {
        assert!(!body.contains('\r'), "{path} was embedded with a CR");
    }
}

#[test]
// POSIX mode bits: asserts 0600 owner-only; Windows enforces owner-only through DACLs (win_acl).
#[cfg(unix)]
fn the_generated_config_is_not_readable_by_other_users() {
    // The starter config now carries a generated admin credential. Writing
    // it with `std::fs::write` left it at the umask, so the very file the
    // 0600 work was done for was the one that missed it.
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    let code = super::run_init_command(&path, false, InitProfile::Local);
    assert_eq!(code, std::process::ExitCode::SUCCESS, "init must succeed");

    let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "credential file wrote mode {mode:o}");
}

#[test]
fn ordinary_tool_calls_still_work_without_the_credential() {
    // Enabling authentication gates EVERY path, not just admin ones. A
    // starter config that turns it on without exempting the MCP endpoint
    // breaks the client the operator already configured — a worse
    // regression than the missing dashboard it set out to fix.
    let config = build_init_config(true, InitProfile::Local, "");
    assert!(
        config.contains("/mcp"),
        "the MCP endpoint must stay reachable without a credential: {config}"
    );
    let parsed: crate::yaml::Value =
        crate::yaml::from_str(&config).expect("the starter config must parse");
    let paths = parsed["auth"]["public_paths"]
        .as_sequence()
        .expect("public_paths must be a list");
    let paths: Vec<&str> = paths.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        paths.contains(&"/mcp"),
        "tools open, admin closed: {paths:?}"
    );
    assert!(paths.contains(&"/health"), "probes keep working: {paths:?}");
}

#[test]
fn a_new_install_has_an_admin_credential() {
    // Removing admin from the anonymous identity left a fresh install with
    // no admin path at all: no dashboard, no management tools, and a YAML
    // edit as the only remedy. A generated credential restores it without
    // asking the operator to do anything.
    let config = build_init_config(true, InitProfile::Local, "");
    assert!(config.contains("enabled: true"), "auth must be on");
    assert!(
        config.contains("bearer_token: \"\""),
        "the template must leave credential generation to the writer: {config}"
    );
    assert!(
        config.contains("single_user: true"),
        "a laptop install is one principal; say so rather than making the \
             operator discover the flag"
    );
}

/// `init` writes no `meta_mcp.cache_tools`, which nothing reads.
#[test]
fn init_writes_no_cache_tools() {
    let config = build_init_config(true, InitProfile::Local, "");
    assert!(!config.contains("cache_tools"), "{config}");
}

/// D1-T12. The starter config turns auth on, and D1-a refuses auth
/// without the audit log, so the template must enable the log (D1-e) for
/// a fresh install to load at all.
#[test]
fn init_config_loads_under_d1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    let code = super::run_init_command(&path, false, InitProfile::Local);
    assert_eq!(code, std::process::ExitCode::SUCCESS, "init must succeed");

    let config = mcp_gateway::config::Config::load(Some(&path))
        .expect("a fresh init config must load and validate under D1-a");
    assert!(
        config
            .security
            .transparency_log
            .is_enabled(config.auth.enabled),
        "auth is on in the starter config, so the audit log must be too"
    );
}

/// AUTO.5's risk line: a generated config switches no presence-driven feature on. Fails the day `init` starts
/// writing one of their configuration keys.
#[test]
fn generated_configs_switch_nothing_on() {
    for profile in [InitProfile::Local, InitProfile::Minimal] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gateway.yaml");
        let code = super::run_init_command(&path, false, profile);
        assert_eq!(code, std::process::ExitCode::SUCCESS, "{profile}: init");
        let config = mcp_gateway::config::Config::load(Some(&path)).expect("init's config loads");
        assert!(
            !config.control_plane.export.is_enabled(),
            "{profile}: export is on"
        );
        assert!(!config.events.is_enabled(), "{profile}: events are on");
        assert!(
            !config.playbooks.is_enabled(),
            "{profile}: playbooks are on"
        );
        #[cfg(feature = "cost-governance")]
        assert!(
            !config.cost_governance.is_enabled(),
            "{profile}: cost governance is on"
        );
    }
}
