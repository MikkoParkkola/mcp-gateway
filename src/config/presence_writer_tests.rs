// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The writer rows (W1-W3b, W5, W8-W10, W12): a full rewrite keeps
//! each feature's switch as the file and the environment meant it. Each
//! rewrite row edits a field that is not a backend, so the in-place splice
//! cannot express it and the serialising fallback writes the file; the
//! comment it drops proves which writer ran.

use super::presence_switch_tests::quoted_path;
use crate::config_persistence::{CommentLoss, edit_config};
use crate::gateway::test_helpers::write_owner_only;

use super::Config;

const COMMENT: &str = "# only an in-place edit keeps this line\n";

/// A written file, reloaded through the real loader.
struct After {
    text: String,
    config: Config,
    _scratch: tempfile::TempDir,
}

impl After {
    /// `section`'s `enabled` in the written file, if it spells one; a written
    /// `enabled` that is not a bool (`null` included) fails the row.
    fn written_switch(&self, section: &[&str]) -> Option<bool> {
        let tree: serde_json::Value = crate::yaml::from_str(&self.text).expect("the written YAML");
        let mut node = &tree;
        for key in section {
            node = node.get(*key)?;
        }
        node.get("enabled").map(|value| {
            value
                .as_bool()
                .unwrap_or_else(|| panic!("`enabled` is written as {value}:\n{}", self.text))
        })
    }
}

/// Writes `body` (`{dir}` is the scratch directory) under a comment, runs one
/// `Rewrite`-mode write that applies `edit`, and reloads the file.
fn rewrite(body: &str, edit: impl FnOnce(&mut Config, &str)) -> After {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let dir = scratch.path().display().to_string();
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(
        &file,
        format!(
            "{COMMENT}{}",
            body.replace("{dir}", &quoted_path(scratch.path()))
        ),
    )
    .expect("file");
    edit_config(&file, CommentLoss::Rewrite, |config| {
        edit(config, &dir);
        Ok(())
    })
    .expect("the write");
    let text = std::fs::read_to_string(&file).expect("the written file");
    assert!(
        !text.contains("only an in-place edit"),
        "the row needs the serialising fallback, but the file was spliced:\n{text}"
    );
    let config = Config::load(Some(&file)).unwrap_or_else(|e| panic!("reloads: {e}\n{text}"));
    After {
        text,
        config,
        _scratch: scratch,
    }
}

/// The unrelated change every fallback row makes.
fn new_port(config: &mut Config, _dir: &str) {
    config.server.port = 18_421;
}

/// The four features' effective state, by name.
fn running(config: &Config) -> Vec<(&'static str, bool)> {
    vec![
        ("export", config.control_plane.export.is_enabled()),
        #[cfg(feature = "cost-governance")]
        ("cost_governance", config.cost_governance.is_enabled()),
        ("events", config.events.is_enabled()),
        ("playbooks", config.playbooks.is_enabled()),
    ]
}

#[test]
fn w1_a_full_rewrite_leaves_an_unwritten_switch_on() {
    let bodies = [
        (
            &["control_plane", "export"][..],
            "control_plane:\n  export:\n    sink_path: '{dir}/x.ndjson'\n",
        ),
        #[cfg(feature = "cost-governance")]
        (
            &["cost_governance"][..],
            "cost_governance:\n  budgets:\n    daily: 5.0\n",
        ),
        (&["events"][..], "events:\n  store_dir: '{dir}/events'\n"),
        (
            &["playbooks"][..],
            "playbooks:\n  directories: ['{dir}/books']\n",
        ),
    ];
    for (section, body) in bodies {
        let after = rewrite(body, new_port);
        assert_eq!(
            after.written_switch(section),
            None,
            "{section:?}:\n{}",
            after.text
        );
        let on = running(&after.config);
        let name = section.last().expect("a name");
        assert!(
            on.iter().any(|(n, is)| n == name && *is),
            "{name} off after the rewrite: {on:?}"
        );
    }
}

#[test]
fn w2_an_explicit_false_survives_a_rewrite() {
    let after = rewrite(
        "events:\n  enabled: false\n  store_dir: '{dir}/events'\n",
        new_port,
    );
    assert_eq!(
        after.written_switch(&["events"]),
        Some(false),
        "{}",
        after.text
    );
    assert!(!after.config.events.is_enabled());
}

#[test]
fn w3_a_typed_write_that_adds_a_section_is_written_off() {
    let after = rewrite("server:\n  port: 18420\n", |config, dir| {
        config.events.store_dir = format!("{dir}/events");
    });
    assert_eq!(
        after.written_switch(&["events"]),
        Some(false),
        "{}",
        after.text
    );
    assert!(!after.config.events.is_enabled());
}

#[test]
fn w3b_a_typed_write_that_adds_a_section_switched_on_is_written_on() {
    let after = rewrite("server:\n  port: 18420\n", |config, dir| {
        config.events.store_dir = format!("{dir}/events");
        config.events.enabled = Some(true);
    });
    assert_eq!(
        after.written_switch(&["events"]),
        Some(true),
        "{}",
        after.text
    );
    assert!(after.config.events.is_enabled());
}

#[test]
fn w8_a_full_rewrite_switches_no_unconfigured_feature_on() {
    let after = rewrite("server:\n  port: 18420\n", new_port);
    let on: Vec<_> = running(&after.config)
        .into_iter()
        .filter(|(_, is)| *is)
        .collect();
    assert!(
        on.is_empty(),
        "switched on by a rewrite: {on:?}\n{}",
        after.text
    );
}

#[test]
fn w9_a_section_without_its_key_stays_off_after_a_rewrite() {
    let after = rewrite("events:\n  max_outbox: 10\n", new_port);
    assert!(!after.config.events.is_enabled(), "{}", after.text);
}

#[test]
fn w10_an_environment_only_feature_survives_a_rewrite() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    let store = scratch.path().join("events");
    // Quoted so a Windows path's backslashes are not read as escapes.
    write_owner_only(
        &vars,
        format!("MCP_GATEWAY_EVENTS__STORE_DIR='{}'\n", store.display()),
    )
    .expect("vars");
    let body = format!("env_files:\n  - '{}'\n", quoted_path(&vars));
    let after = rewrite(&body, new_port);
    assert_eq!(after.written_switch(&["events"]), None, "{}", after.text);
    assert!(
        after.config.events.is_enabled(),
        "events off after the rewrite:\n{}",
        after.text
    );
}

/// W14 (red; its design is pending): a feature on only through the environment
/// must not latch on through a full rewrite. Once the variable is gone, the
/// rewritten file alone must leave the feature off.
#[test]
fn w14_an_environment_only_feature_does_not_latch_on_through_a_rewrite() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(&vars, "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n").expect("vars");
    let body = format!("env_files:\n  - '{}'\n", quoted_path(&vars));
    let after = rewrite(&body, new_port);
    assert!(
        after.config.events.is_enabled(),
        "on through the environment before the variable goes:\n{}",
        after.text
    );
    std::fs::remove_file(&vars).expect("the variable is gone");
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(&file, &after.text).expect("the rewritten file");
    let reloaded = Config::load(Some(&file)).expect("reloads");
    assert!(
        !reloaded.events.is_enabled(),
        "latched on by the rewrite:\n{}",
        after.text
    );
}

/// W13: a write that cannot read an env file the config names refuses, as a
/// serve does, rather than decide the switches without it: an
/// environment-configured feature would otherwise be written off, and stay off
/// once the file is fixed. The unquoted `\U` makes the env-file parser refuse
/// the line on every platform.
#[test]
fn w13_an_env_file_that_does_not_read_refuses_the_write() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(
        &vars,
        "MCP_GATEWAY_EVENTS__STORE_DIR=C:\\Users\\x\\events\n",
    )
    .expect("vars");
    let file = scratch.path().join("gateway.yaml");
    let body = format!("{COMMENT}env_files:\n  - '{}'\n", quoted_path(&vars));
    write_owner_only(&file, &body).expect("file");
    let written = edit_config(&file, CommentLoss::Rewrite, |config| {
        new_port(config, "");
        Ok(())
    });
    let error = written.expect_err("a write decided on half the environment");
    assert!(
        error.contains("vars.env"),
        "the refusal names the env file: {error}"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the file"),
        body,
        "the refused write changed the file"
    );
}

/// W13's guard: a read that writes nothing (doctor's literal load) still loads
/// such a config, as before, with the file's own values; only writes refuse it.
#[test]
fn w13_a_read_still_loads_past_an_env_file_that_does_not_read() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(&vars, "MCP_GATEWAY_SERVER__PORT=C:\\Users\\x\n").expect("vars");
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(
        &file,
        format!(
            "env_files:\n  - '{}'\nserver:\n  port: 18420\n",
            quoted_path(&vars)
        ),
    )
    .expect("file");
    let read = Config::load_literal(Some(&file)).expect("a read loads as before");
    assert_eq!(
        read.server.port, 18_420,
        "the file's value, not the env file's"
    );
}

/// W13's splice proof: the text a comment-keeping write proves its edit
/// against decides the switches from the env files it names, so one that does
/// not read refuses the proof as it refuses the write.
#[test]
fn w13_the_splice_proof_refuses_an_env_file_that_does_not_read() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(
        &vars,
        "MCP_GATEWAY_EVENTS__STORE_DIR=C:\\Users\\x\\events\n",
    )
    .expect("vars");
    let text = format!("env_files:\n  - '{}'\n", quoted_path(&vars));
    let error = Config::from_file_text(&text)
        .expect_err("a proof decided on half the environment")
        .to_string();
    assert!(
        error.contains("vars.env"),
        "the refusal names the env file: {error}"
    );
}

#[test]
fn w12_a_first_write_of_a_missing_file_switches_nothing_on() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let file = scratch.path().join("gateway.yaml");
    edit_config(&file, CommentLoss::Rewrite, |config| {
        new_port(config, "");
        Ok(())
    })
    .expect("the first write");
    let config = Config::load(Some(&file)).expect("reloads");
    let on: Vec<_> = running(&config).into_iter().filter(|(_, is)| *is).collect();
    assert!(on.is_empty(), "switched on by a first write: {on:?}");
}

#[test]
fn w5_the_splice_proof_holds_on_a_presence_on_file() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let dir = quoted_path(scratch.path());
    let file = scratch.path().join("gateway.yaml");
    let body = format!(
        "{COMMENT}events:\n  store_dir: '{dir}/events'\nbackends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\"\n"
    );
    write_owner_only(&file, &body).expect("file");
    edit_config(&file, CommentLoss::Refuse, |config| {
        config.backends.get_mut("a").expect("backend a").enabled = false;
        Ok(())
    })
    .expect("a backend edit is written in place");
    let text = std::fs::read_to_string(&file).expect("the written file");
    assert!(
        text.contains("only an in-place edit"),
        "not spliced:\n{text}"
    );
    let config = Config::load(Some(&file)).expect("reloads");
    assert!(config.events.is_enabled(), "{text}");
}
