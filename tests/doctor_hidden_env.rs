// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The built binary's doctor names each hidden gateway variable the process
//! has, by name, and never prints a value. The command starts with a cleared
//! environment (`Inherit::Nothing`), so the names it can see are the row's
//! own variable, the two the helper always sets, and the mutation switch a
//! mutation run passes through.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use serde_json::Value;

const SENTINEL: &str = "sentinel-hidden-variable-value";

/// What `doctor --config <a plain config> <extra>` prints to stdout and stderr
/// with `MCP_GATEWAY_KIND_KEEP` set to the sentinel.
fn doctor(extra: &[&str]) -> (String, String) {
    let home = tempfile::tempdir().expect("a scratch home");
    let path = home.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, "server:\n  port: 18420\n")
        .expect("the config writes owner-only");
    let output = gateway_bin::command(home.path(), gateway_bin::Inherit::Nothing)
        .arg("doctor")
        .arg("--config")
        .arg(&path)
        .args(extra)
        .env("MCP_GATEWAY_KIND_KEEP", SENTINEL)
        .output()
        .expect("the binary runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn doctor_run_names_a_hidden_variable() {
    let (stdout, _) = doctor(&["--format", "json"]);
    let report: Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("JSON ({e}): {stdout}"));
    let rows = report["checks"].as_array().expect("a checks array");
    let row = rows
        .iter()
        .find(|row| row.to_string().contains("Advanced settings"))
        .unwrap_or_else(|| panic!("no Advanced settings row: {rows:?}"))
        .to_string();
    for named in [
        "MCP_GATEWAY_KIND_KEEP",
        "MCP_GATEWAY_SECRETS__STORE",
        "MCP_GATEWAY_TEST_HOME_DIR",
    ] {
        assert!(row.contains(named), "{named} not named: {row}");
    }
    let allowed = [
        "MCP_GATEWAY_KIND_KEEP",
        "MCP_GATEWAY_SECRETS__STORE",
        "MCP_GATEWAY_TEST_HOME_DIR",
        "MCP_GATEWAY_MUTANT",
    ];
    for word in row.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if word.starts_with("MCP_GATEWAY_") {
            assert!(allowed.contains(&word), "{word} is named: {row}");
        }
    }
}

#[test]
fn doctor_never_prints_a_hidden_variable_value() {
    for format in [&[][..], &["--format", "json"][..]] {
        let (stdout, stderr) = doctor(format);
        assert!(
            !stdout.contains(SENTINEL),
            "stdout holds the value: {stdout}"
        );
        assert!(
            !stderr.contains(SENTINEL),
            "stderr holds the value: {stderr}"
        );
    }
}
