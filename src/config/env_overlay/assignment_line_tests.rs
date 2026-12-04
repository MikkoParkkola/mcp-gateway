// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The reserved-name refusal names the line where the env parser read the
//! assignment, however the file around it is written.

use crate::config::Config;

const KEY: &str = "MCPGW_PENDING_SLOT_1";

/// `Config::load`'s refusal for a config whose one env file holds `env`.
fn refusal(env: &str) -> String {
    let dir = crate::test_dir_keep::kept_tempdir();
    let env_path = dir.path().join("reserved.env");
    crate::gateway::test_helpers::write_owner_only(&env_path, env).expect("env file");
    let config = dir.path().join("gateway.yaml");
    let yaml = format!("env_files: [{:?}]\n", env_path.display().to_string());
    crate::gateway::test_helpers::write_owner_only(&config, yaml).expect("config");
    match Config::load(Some(&config)) {
        Ok(_) => panic!("a config whose env file assigns {KEY} loaded"),
        Err(error) => error.to_string(),
    }
}

fn names_line(env: &str, line: usize) {
    let said = refusal(env);
    assert!(
        said.contains(&format!("line {line} assigns {KEY}")),
        "want line {line}: {said}"
    );
}

#[test]
fn a_reserved_value_after_a_multi_line_one_is_named_where_it_starts() {
    names_line(
        &format!("A=\"first\n{KEY}=decoy\nlast\"\n{KEY}=\"spans\ntwo lines\"\n"),
        4,
    );
}

#[test]
fn an_export_prefix_with_a_tab_is_named() {
    names_line(&format!("A=1\nexport\t{KEY}=x\n"), 2);
}

#[test]
fn a_reserved_line_before_a_malformed_one_is_still_named() {
    names_line(&format!("{KEY}=x\nnot an assignment\n"), 1);
}

#[test]
fn a_comment_holding_a_quote_does_not_hide_the_next_line() {
    names_line(&format!("A= # \"\n{KEY}=x\n"), 2);
}
