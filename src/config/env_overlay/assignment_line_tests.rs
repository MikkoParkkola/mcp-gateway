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

#[test]
fn skipped_lines_and_a_value_longer_than_a_read_are_counted() {
    let long = "x".repeat(20_000);
    names_line(&format!("\n  # note\n\n{KEY}=\"{long}\nend\""), 4);
}

#[test]
fn crlf_whitespace_lines_and_a_long_value_keep_the_count() {
    let long = "y".repeat(20_000);
    names_line(&format!("A=\"{long}\"\r\n   \r\n\t\r\n{KEY}=x"), 4);
}

#[test]
fn a_crlf_multi_line_value_keeps_the_count() {
    names_line(
        &format!("A=\"one\r\n{KEY}=decoy\r\ntwo\"\r\n{KEY}=x\r\n"),
        4,
    );
}

#[test]
fn the_first_of_two_files_is_named() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let write = |name: &str, body: String| {
        let at = dir.path().join(name);
        crate::gateway::test_helpers::write_owner_only(&at, body).expect("env file");
        format!("{:?}", at.display().to_string())
    };
    let first = write("first.env", format!("A=1\nB=2\n{KEY}=x\n"));
    let second = write("second.env", format!("{KEY}=y\n"));
    let config = dir.path().join("gateway.yaml");
    let yaml = format!("env_files: [{first}, {second}]\n");
    crate::gateway::test_helpers::write_owner_only(&config, yaml).expect("config");
    let said = Config::load(Some(&config))
        .map(drop)
        .expect_err("refused")
        .to_string();
    assert!(
        said.contains("first.env line 3 assigns"),
        "want first.env line 3: {said}"
    );
}

/// Feeds one file to the loader and to the substitution scan. Line 1 opens a
/// quote that line 2 closes, followed by `# don't` as a comment, and line 3
/// is a reserved name. If the two readers cut that file differently, the
/// refusal names the wrong line or the scan misses line 3's reference.
#[test]
fn loader_and_scan_cut_a_quoted_value_with_a_commented_apostrophe_alike() {
    const OTHER: &str = "MCP_GW_TEST_READERS_OTHER";
    let head = "MCP_GW_TEST_READERS_A=\"one\ntwo\" ";
    let tail = format!("{KEY}=${{{OTHER}}}");
    let file = format!("{head}# don't\n{tail}\n");
    let pairs: std::collections::HashMap<_, _> =
        dotenvy::from_read_iter(std::io::Cursor::new(file.as_bytes()))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| panic!("dotenvy rejected {file:?}: {e}"));
    assert_eq!(
        pairs.get("MCP_GW_TEST_READERS_A").map(String::as_str),
        Some("one\ntwo"),
        "fixture premise: dotenvy ends A's value at the closing quote"
    );
    assert!(
        pairs.contains_key(KEY),
        "fixture premise: dotenvy reads {KEY} from line 3"
    );

    assert_eq!(
        super::logical_lines(&file).collect::<Vec<_>>(),
        [head, tail.as_str()],
        "scan entries for {file:?}"
    );
    let defined = [OTHER.to_string()].into_iter().collect();
    assert_eq!(
        crate::config::env_overlay::substitution_naming_defined_key(&file, &defined).as_deref(),
        Some(OTHER),
        "scan verdict for {file:?}"
    );

    let dir = crate::test_dir_keep::kept_tempdir();
    let env_path = dir.path().join("readers.env");
    crate::gateway::test_helpers::write_owner_only(&env_path, &file).expect("env file");
    let config = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&config, "{}\n").expect("config");
    let env_files = crate::config::env_overlay::ResolvedEnvFiles::new(vec![env_path], false);
    let said = Config::load_with_overlay(Some(&config), &env_files)
        .map(drop)
        .expect_err("refused")
        .to_string();
    assert!(
        said.contains(&format!("line 3 assigns {KEY}")),
        "want line 3: {said}"
    );
}
