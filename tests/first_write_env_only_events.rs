// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The built binary's first write of a missing config, with events on only
//! through `MCP_GATEWAY_EVENTS__STORE_DIR`: the file it creates holds no
//! `events.store_dir`, so events are off once the variable is gone.

#[path = "common/yaml.rs"]
mod yaml;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

#[test]
fn a_first_write_leaves_an_environment_only_store_out_of_the_file() {
    let home = tempfile::tempdir().expect("a scratch home");
    let path = home.path().join("gateway.yaml");
    let store = home.path().join("events");
    let output = gateway_bin::command(home.path(), gateway_bin::Inherit::Nothing)
        .args(["add", "--config"])
        .arg(&path)
        .args(["--command", "echo hi", "local"])
        .env("MCP_GATEWAY_EVENTS__STORE_DIR", &store)
        .current_dir(home.path())
        .output()
        .expect("the binary runs");
    assert!(
        output.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&path).expect("the first write created the file");
    let tree: serde_json::Value = yaml::from_str(&text).expect("the written YAML");
    // The premise: the write saw events on, so it wrote no switch turning them off.
    assert_eq!(
        tree.get("events").and_then(|e| e.get("enabled")),
        None,
        "the first write switched events:\n{text}"
    );
    assert_eq!(
        tree.get("events").and_then(|e| e.get("store_dir")),
        None,
        "the first write put the environment's store in the file:\n{text}"
    );
    // This process never has the variable (the binary got it on its own command).
    let config = mcp_gateway::config::Config::load(Some(&path))
        .unwrap_or_else(|e| panic!("the written file loads: {e}\n{text}"));
    // Off is an explicit false: an unset switch reads as on (EventsConfig::is_enabled).
    assert_eq!(
        config.events.enabled,
        Some(false),
        "events on from the file alone after the variable is gone:\n{text}"
    );
}
