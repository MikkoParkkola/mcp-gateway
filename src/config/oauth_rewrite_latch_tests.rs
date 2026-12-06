// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAUTHLATCH.1: a backend's OAuth block that comes only from the environment
//! is not written into the file by a full rewrite, so it is off once the
//! variable is gone.

use super::Config;
use super::presence_switch_tests::quoted_path;
use crate::cli_support::SecretPlan;
use crate::config_persistence::{CommentLoss, ConfigPlan, plan_config};
use crate::gateway::test_helpers::write_owner_only;

/// Only an in-place edit keeps this line; its absence proves the rewrite ran.
const COMMENT: &str = "# only an in-place edit keeps this line\n";

/// The `remote` backend's OAuth switch as `file` loads, or `None` without a block.
fn remote_oauth(file: &std::path::Path) -> Option<bool> {
    let config = Config::load(Some(file)).unwrap_or_else(|e| panic!("does not load: {e}"));
    config.backends["remote"].oauth.as_ref().map(|o| o.enabled)
}

#[test]
fn an_environment_only_backend_oauth_block_is_not_written_by_a_rewrite() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(&vars, "MCP_GATEWAY_BACKENDS__REMOTE__OAUTH__ENABLED=true\n")
        .expect("the env file");
    let file = scratch.path().join("gateway.yaml");
    let body = format!(
        "{COMMENT}env_files:\n  - '{}'\nbackends:\n  remote:\n    http_url: \"https://mcp.example.invalid/mcp\"\n",
        quoted_path(&vars)
    );
    write_owner_only(&file, &body).expect("the config file");
    assert_eq!(
        remote_oauth(&file),
        Some(true),
        "the variable alone does not turn the block on"
    );

    plan_config(&file, CommentLoss::Rewrite, |config| {
        config.server.port = 18_421;
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("the write");
    let text = std::fs::read_to_string(&file).expect("the written file");
    assert!(
        !text.contains("only an in-place edit"),
        "the row needs the full rewrite, but the file was spliced:\n{text}"
    );
    let tree: serde_json::Value = crate::yaml::from_str(&text).expect("the written YAML");
    // The full rewrite serialises every field, so an absent block is written as `oauth: null`.
    assert!(
        tree.pointer("/backends/remote/oauth")
            .is_none_or(serde_json::Value::is_null),
        "the rewrite wrote the environment's oauth block into the file:\n{text}"
    );

    write_owner_only(&vars, "").expect("the variable is gone");
    assert_eq!(
        remote_oauth(&file),
        None,
        "oauth stays on from the file once the variable is gone:\n{text}"
    );
}
