// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! 4.0.0 item D1-a: with auth on, the audit log is required (D1-T1, T2, T13).
//!
//! MIK-8044 P2c2: with auth on, an unset `security.transparency_log.enabled`
//! now means on, so an authenticated config no longer needs the line. Writing
//! `enabled: false` with auth on still fails the load: D1-a is unchanged.

#[path = "common/yaml.rs"]
mod yaml;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::process::Stdio;
use std::time::Duration;

const AUTH_ON: &str = "auth:\n  enabled: true\n  bearer_token: d1-required-test-token-0123456789\n";
const LOG_OFF: &str = "security:\n  transparency_log:\n    enabled: false\n";

fn write_config(dir: &tempfile::TempDir, body: &str) -> std::path::PathBuf {
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, body).expect("write config");
    path
}

/// D1-T1, as P2c2 left it: auth on with the log turned off does not load.
#[test]
fn auth_enabled_with_the_audit_log_turned_off_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, &format!("{AUTH_ON}{LOG_OFF}"));
    let err = mcp_gateway::config::Config::load(Some(&path))
        .expect_err("auth on with the audit log turned off must not load");
    assert!(
        err.to_string().contains("security.transparency_log"),
        "the error must name the block: {err}"
    );
}

/// P2c2: auth on with no `transparency_log` section loads with the log on.
#[test]
fn auth_enabled_without_an_audit_section_turns_the_log_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, AUTH_ON);
    let config = mcp_gateway::config::Config::load(Some(&path))
        .expect("auth on with no audit section must load");
    assert!(
        config
            .security
            .transparency_log
            .is_enabled(config.auth.enabled),
        "the log is on"
    );
}

/// P2c2: a section that sets only the path also leaves `enabled` unset, so
/// the log is on.
#[test]
fn auth_enabled_with_a_section_that_omits_enabled_turns_the_log_on() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit").join("transparency.jsonl");
    let body = format!(
        "{AUTH_ON}security:\n  transparency_log:\n    path: {}\n",
        log.display()
    );
    let path = write_config(&dir, &body);
    let config = mcp_gateway::config::Config::load(Some(&path)).expect("loads");
    assert!(
        config
            .security
            .transparency_log
            .is_enabled(config.auth.enabled),
        "the log is on"
    );
}

/// P2c2 guard: the default follows auth, so auth off leaves the log off.
#[test]
fn auth_disabled_leaves_the_audit_log_off() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "auth:\n  enabled: false\n");
    let config = mcp_gateway::config::Config::load(Some(&path)).expect("loads");
    assert!(
        !config
            .security
            .transparency_log
            .is_enabled(config.auth.enabled),
        "the log stays off"
    );
}

/// D1-T2, positive control: auth off needs no log.
#[test]
fn auth_disabled_needs_no_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, "auth:\n  enabled: false\n");
    mcp_gateway::config::Config::load(Some(&path)).expect("auth off loads without a log");
}

/// Positive control for T1: the same auth-on config with the log loads.
#[test]
fn auth_enabled_with_audit_log_loads() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit").join("transparency.jsonl");
    let body = format!(
        "{AUTH_ON}security:\n  transparency_log:\n    enabled: true\n    path: {}\n",
        log.display()
    );
    let path = write_config(&dir, &body);
    mcp_gateway::config::Config::load(Some(&path)).expect("auth on with a log loads");
}

/// D1-T13. `serve --stdio` obeys the same rule: it exits non-zero with the
/// D1-a message before reading stdin. Stdin is held open, so a gateway that
/// starts serving never exits and the timeout fails the test.
#[tokio::test]
async fn stdio_serve_obeys_audit_required() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, &format!("{AUTH_ON}{LOG_OFF}"));
    let mut command = tokio::process::Command::from(gateway_bin::command(
        dir.path(),
        gateway_bin::Inherit::Environment,
    ));
    command
        .args(["--config", path.to_str().unwrap(), "serve", "--stdio"])
        .current_dir(dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().expect("spawn shipped binary");
    let _stdin = child.stdin.take();
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("stdio serve must exit before reading stdin, not start serving")
        .expect("reap child");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "must exit non-zero: {stderr}");
    assert!(
        stderr.contains("security.transparency_log"),
        "must name the D1-a rule: {stderr}"
    );
}

/// P2c2: the derived default is not written back. The CLI writers load the
/// file literally and re-serialise the whole config (`plan_config` then
/// `apply` with `CommentLoss::Rewrite`), so a value resolved at load would add an
/// `enabled` line nobody wrote. The edit changes the port so the write
/// cannot be skipped as a no-op.
#[test]
fn a_rewrite_does_not_write_the_derived_audit_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(&dir, AUTH_ON);
    mcp_gateway::config_persistence::plan_config(
        &path,
        mcp_gateway::config_persistence::CommentLoss::Rewrite,
        |config| {
            config.server.port = 39_401;
            Ok(mcp_gateway::cli_support::SecretPlan::none())
        },
    )
    .and_then(mcp_gateway::config_persistence::ConfigPlan::apply)
    .expect("the rewrite succeeds");
    let text = std::fs::read_to_string(&path).expect("read back");
    let written: yaml::Value = yaml::from_str(&text).expect("valid YAML");
    let log = &written["security"]["transparency_log"];
    assert!(
        log.as_mapping()
            .is_none_or(|m| !m.contains_key(yaml::Value::from("enabled"))),
        "the rewrite wrote an `enabled` key (null counts too):\n{text}"
    );
    let reloaded = mcp_gateway::config::Config::load(Some(&path)).expect("the rewrite loads");
    assert_eq!(
        reloaded.server.port, 39_401,
        "the rewrite happened:\n{text}"
    );
    assert_eq!(
        reloaded.security.transparency_log.enabled, None,
        "the reload materialised the switch:\n{text}"
    );
    assert!(
        reloaded
            .security
            .transparency_log
            .is_enabled(reloaded.auth.enabled)
    );
}

/// P2c2: the switch still arrives from the environment, as `Option<bool>`.
/// Routed through `env_files` so no process variable leaks into the tests
/// running beside this one, and loaded with `load_evaluated` so an env file
/// that fails to apply is an error, not a skipped warning.
#[test]
fn the_environment_sets_the_audit_switch_both_ways() {
    let env_var = "MCP_GATEWAY_SECURITY__TRANSPARENCY_LOG__ENABLED";
    let config = |auth: &str, value: &str| {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("audit.env");
        mcp_gateway::gateway::test_helpers::write_owner_only(&env, format!("{env_var}={value}\n"))
            .expect("write env file");
        let body = format!("env_files:\n  - {}\n{auth}", env.display());
        let path = write_config(&dir, &body);
        let loaded = mcp_gateway::config::Config::load_evaluated(Some(&path)).map(|e| e.config);
        (dir, loaded)
    };
    let (_dir, off) = config(AUTH_ON, "false");
    let err = off.expect_err("auth on with the variable set to false must not load");
    assert!(
        err.to_string().contains("security.transparency_log"),
        "{err}"
    );

    let (_dir, on) = config("auth:\n  enabled: false\n", "true");
    let on = on.expect("auth off with the variable set to true loads");
    assert_eq!(on.security.transparency_log.enabled, Some(true));
    assert!(on.security.transparency_log.is_enabled(on.auth.enabled));
}

/// STARTREC.2 where the operator reads it: a `serve` start that meets a pending write it cannot
/// recover exits non-zero, and its stderr, at the default log level, names the journal and the
/// steps to finish by hand. Three causes: the config the recovery would restore does not load (auth
/// on with its log off), it names a reserved writer slot (whose name the line must keep), and its
/// log cannot open (its folder is a regular file).
#[test]
fn a_refused_recovery_tells_the_operator_how_to_finish_on_stderr() {
    use sha2::Digest as _;
    for cause in [
        "the restored config does not load",
        "the restored config names a reserved slot",
        "the restored log cannot open",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-folder");
        std::fs::write(&blocker, "a plain file").unwrap();
        let restored = if cause.ends_with("does not load") {
            format!("{AUTH_ON}{LOG_OFF}")
        } else if cause.ends_with("reserved slot") {
            "backends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\"\n    description: \"env:MCPGW_PENDING_SLOT_X\"\n".to_owned()
        } else {
            let log = blocker.join("audit.jsonl").display().to_string();
            format!("security:\n  transparency_log:\n    enabled: true\n    path: {log:?}\n")
        };
        let config = write_config(&dir, "server:\n  port: 9\n");
        let target = std::fs::canonicalize(&config).unwrap();
        let staged = target.with_file_name(".gateway.yaml.replace-original");
        mcp_gateway::gateway::test_helpers::write_owner_only(&staged, &restored).unwrap();
        let journal = target.with_file_name(".gateway.yaml.replace-journal");
        let pending = serde_json::json!({
            "original_revision": hex::encode(sha2::Sha256::digest(restored.as_bytes())),
            "state": "staged",
            "version": 1,
            "original": staged,
            "target": target,
        });
        mcp_gateway::gateway::test_helpers::write_owner_only(&journal, pending.to_string())
            .unwrap();

        let output = gateway_bin::command(dir.path(), gateway_bin::Inherit::Environment)
            .env_remove("RUST_LOG")
            .current_dir(dir.path())
            .args(["--config", config.to_str().unwrap(), "serve", "--stdio"])
            .stdin(Stdio::null())
            .output()
            .expect("run the shipped binary");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{cause}: refused: {stderr}");
        for told in [
            ".gateway.yaml.replace-journal",
            "original_revision",
            "Nothing was recovered",
        ] {
            assert!(
                stderr.contains(told),
                "{cause}: stderr says {told:?}: {stderr}"
            );
        }
        assert!(
            journal.exists(),
            "{cause}: the journal stays for the hand recovery"
        );
        if cause.ends_with("reserved slot") {
            assert!(
                stderr.contains("MCPGW_PENDING_SLOT_X"),
                "{cause}: the line names the slot: {stderr}"
            );
        }
    }
}
