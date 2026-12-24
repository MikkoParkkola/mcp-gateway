// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `setup wizard --yes` imports the servers a user has in Codex (`config.toml`), through the real binary, each run
//! with a home of its own. A server is imported only when what it runs, who it signs in as and what it may do all
//! carry exactly; otherwise it is skipped with a line naming the fields. A client file that does not parse is named
//! and skipped, never stopping the others; client files are only read; a variable stays a reference; a server its
//! client switched off is not imported.
#![cfg(all(feature = "webui", feature = "config-export"))]

#[path = "common/dry_run.rs"]
mod dry_run;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::Path;
use std::process::Output;

use dry_run::{CANARY, Entry, config, cursor_clients, run_env, snapshot, text, write_owner_only};

/// Runs `setup wizard --yes` into a fresh config under `home`, with `env` set for the child.
fn wizard(home: &Path, env: &[(&str, &str)]) -> (Output, String) {
    let path = config(home, "");
    let out = run_env(
        home,
        &[
            "setup",
            "wizard",
            "--yes",
            "--output",
            path.to_str().expect("utf-8"),
        ],
        env,
    );
    let written = std::fs::read_to_string(&path).expect("config");
    (out, written)
}

/// Both streams, as an operator reads them.
fn both(out: &Output) -> String {
    format!("{}\n{}", text(&out.stdout), text(&out.stderr))
}

fn added(out: &Output, name: &str) -> bool {
    text(&out.stdout).contains(&format!("  Added '{name}'"))
}

/// Whether some output line holds every one of `parts`.
fn line_with(out: &Output, parts: &[&str]) -> bool {
    both(out)
        .lines()
        .any(|line| parts.iter().all(|part| line.contains(part)))
}

/// `value` is in no output, and in no file under `home` other than the secret store and the client files the test
/// wrote as input.
fn assert_nowhere(home: &Path, out: &Output, value: &str) {
    assert!(!both(out).contains(value), "{}", both(out));
    let inputs = ["secrets", ".codex", ".cursor", "alt"].map(|dir| home.join(dir));
    for (path, entry) in snapshot(home) {
        if let Entry::File(bytes) = entry
            && !inputs.iter().any(|dir| path.starts_with(dir))
        {
            assert!(
                !text(&bytes).contains(value),
                "{value} in {}",
                path.display()
            );
        }
    }
}

/// IMPORT.1: a Codex `config.toml` with a server started by command and one reached by URL imports both. The URL
/// server's bearer variable is carried as a reference and its tool list as `allowed_tools`; its timeout is named,
/// and a line names the variable the gateway needs where it runs.
#[test]
fn codex_toml_imports_a_command_and_a_url_server() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        &format!(
            r#"model = "o3"

[mcp_servers.zq-cmd]
command = "npx"
args = ["-y", "zq-server"]

[mcp_servers.zq-cmd.env]
API_KEY = "{CANARY}"

[mcp_servers.zq-url]
url = "https://mcp.example.test/mcp"
bearer_token_env_var = "ZQ_TOKEN"
enabled_tools = ["open"]
startup_timeout_sec = 20
"#
        ),
    );
    let (out, written) = wizard(home, &[("ZQ_TOKEN", "zq-token-value-0123")]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-cmd"), "{}", both(&out));
    assert!(added(&out, "zq-url"), "{}", both(&out));
    assert!(written.contains("Bearer ${ZQ_TOKEN}"), "{written}");
    // Only the URL server has a tool list; its exact value is checked through a load in the next row, which this
    // one cannot do: ZQ_TOKEN is set for the child only.
    assert_eq!(written.matches("allowed_tools").count(), 1, "{written}");
    assert!(written.contains("open"), "{written}");
    assert!(
        line_with(
            &out,
            &["'zq-url'", "bearer_token_env_var", "where the gateway runs"]
        ),
        "{}",
        both(&out)
    );
    // A variable name is a value too (a pasted key can look like one): only the field is named.
    assert!(!both(&out).contains("ZQ_TOKEN"), "{}", both(&out));
    assert!(
        line_with(&out, &["'zq-url'", "startup_timeout_sec"]),
        "{}",
        both(&out)
    );
    assert_nowhere(home, &out, CANARY);
    assert_nowhere(home, &out, "zq-token-value-0123");
}

/// The written `allowed_tools` of backend `name`, through a load of the config at `path`.
fn allowed_tools(path: &Path, name: &str) -> Option<Vec<String>> {
    let config = mcp_gateway::config::Config::load(Some(path)).expect("the written config loads");
    config
        .backends
        .get(name)
        .expect("written")
        .allowed_tools
        .clone()
}

/// The Codex tool lists: both give their difference as `allowed_tools`; a deny list alone has no equal and skips the
/// server; a list that allows nothing, or a name with `*` (a pattern on the gateway's side), skips it too.
#[test]
fn codex_tool_lists_become_allowed_tools() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        r#"[mcp_servers.zq-both]
command = "npx"
enabled_tools = ["open", "screenshot"]
disabled_tools = ["screenshot"]

[mcp_servers.zq-deny]
command = "npx"
disabled_tools = ["delete"]

[mcp_servers.zq-none]
command = "npx"
enabled_tools = ["open"]
disabled_tools = ["open"]

[mcp_servers.zq-empty]
command = "npx"
enabled_tools = []

[mcp_servers.zq-star]
command = "npx"
enabled_tools = ["read*"]

[mcp_servers.zq-empty-deny]
command = "npx"
enabled_tools = ["open"]
disabled_tools = []

[mcp_servers.zq-bad-list]
command = "npx"
enabled_tools = ["open"]
disabled_tools = "screenshot"
"#,
    );
    let (out, _) = wizard(home, &[]);
    let path = home.join("gateway.yaml");
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-both"), "{}", both(&out));
    assert_eq!(
        allowed_tools(&path, "zq-both"),
        Some(vec!["open".to_string()])
    );
    // An empty deny list is no deny list.
    assert!(added(&out, "zq-empty-deny"), "{}", both(&out));
    assert_eq!(
        allowed_tools(&path, "zq-empty-deny"),
        Some(vec!["open".to_string()])
    );
    for (name, why) in [
        ("zq-deny", "needs disabled_tools"),
        ("zq-none", "allows no tools"),
        ("zq-empty", "allows no tools"),
        ("zq-star", "tool name with '*'"),
        // The malformed list is the one named.
        ("zq-bad-list", "needs disabled_tools"),
    ] {
        assert!(!added(&out, name), "{name}: {}", both(&out));
        assert!(
            text(&out.stdout).contains(&format!("Skipped '{name}' ({why})")),
            "{name}: {}",
            both(&out)
        );
    }
}

/// IMPORT.2: a Codex file that does not parse is named by file name, without its text, and the Cursor server
/// still imports.
#[test]
fn a_broken_codex_file_is_named_and_others_import() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        &format!("[mcp_servers.zq-bad\ncommand = \"{CANARY}\"\n"),
    );
    cursor_clients(home, &serde_json::json!({"zq-cursor": {"command": "npx"}}));
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-cursor"), "{}", both(&out));
    assert!(
        line_with(&out, &["config.toml", "did not parse"]),
        "{}",
        both(&out)
    );
    assert_nowhere(home, &out, CANARY);
}

/// IMPORT.2, the same for a client already supported: a broken Cursor file is named, the Codex server imports.
#[test]
fn a_broken_cursor_file_is_named_and_codex_imports() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".cursor/mcp.json"),
        &format!("{{\"mcpServers\": {{\"zq-bad\": \"{CANARY}\""),
    );
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers.zq-codex]\ncommand = \"npx\"\n",
    );
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-codex"), "{}", both(&out));
    assert!(
        line_with(&out, &["mcp.json", "did not parse"]),
        "{}",
        both(&out)
    );
    assert_nowhere(home, &out, CANARY);
}

/// IMPORT.3: the Codex file keeps its bytes. A header or variable Codex takes from the environment is written as a
/// `${NAME:-}` reference, never as the value the child's environment holds, so a variable missing later where the
/// gateway runs empties that value instead of stopping the gateway. One whose variable is unset at import is left
/// out and named, as Codex leaves it out; an unset bearer variable skips the server. A name Codex keeps out of
/// its children is left out too. A literal value the gateway would expand, and a variable name its `${NAME}` cannot
/// hold, skip the server.
#[test]
fn client_files_are_only_read_and_references_stay_references() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        r#"[mcp_servers.zq-ref-http]
url = "https://ref.example.test/mcp"
env_http_headers = { "X-Api-Key" = "ZQ_HEADER", "X-Gone" = "ZQ_HEADER_UNSET" }

[mcp_servers.zq-ref-stdio]
command = "npx"
env_vars = ["ZQ_FORWARD", "ZQ_FORWARD_UNSET", "OPENAI_SPIFFE_ID"]

[mcp_servers.zq-needs]
url = "https://needs.example.test/mcp"
bearer_token_env_var = "ZQ_UNSET"

[mcp_servers.zq-literal]
command = "npx"
env = { "K" = "${ZQ_HEADER}" }

[mcp_servers.zq-badname]
url = "https://bad.example.test/mcp"
bearer_token_env_var = "zq bad name"
"#,
    );
    let before = snapshot(&home.join(".codex"));
    let (out, written) = wizard(
        home,
        &[
            ("ZQ_HEADER", "zq-header-value-0123"),
            ("ZQ_FORWARD", "zq-forward-value-0123"),
            ("OPENAI_SPIFFE_ID", "zq-spiffe-value-0123"),
        ],
    );
    assert!(out.status.success(), "{}", both(&out));
    assert_eq!(
        snapshot(&home.join(".codex")),
        before,
        "a client file changed"
    );
    assert!(added(&out, "zq-ref-http"), "{}", both(&out));
    assert!(added(&out, "zq-ref-stdio"), "{}", both(&out));
    assert!(written.contains("${ZQ_HEADER:-}"), "{written}");
    assert!(written.contains("${ZQ_FORWARD:-}"), "{written}");
    for left_out in ["ZQ_HEADER_UNSET", "ZQ_FORWARD_UNSET", "OPENAI_SPIFFE_ID"] {
        assert!(!written.contains(left_out), "{left_out}: {written}");
    }
    assert!(
        line_with(
            &out,
            &["'zq-ref-http'", "env_http_headers.X-Gone", "not set"]
        ),
        "{}",
        both(&out)
    );
    assert!(
        line_with(&out, &["'zq-ref-stdio'", "env_vars[1]", "not set"]),
        "{}",
        both(&out)
    );
    for value in [
        "zq-header-value-0123",
        "zq-forward-value-0123",
        "zq-spiffe-value-0123",
    ] {
        assert_nowhere(home, &out, value);
    }
    for (name, why) in [
        (
            "zq-needs",
            "the variable named in bearer_token_env_var is not set",
        ),
        ("zq-literal", "needs env.K"),
        (
            "zq-badname",
            "the variable named in bearer_token_env_var is not a valid name",
        ),
    ] {
        assert!(!added(&out, name), "{name}: {}", both(&out));
        assert!(
            text(&out.stdout).contains(&format!("Skipped '{name}' ({why})")),
            "{name}: {}",
            both(&out)
        );
    }
    // A variable name is a value too: no output names one, set or not.
    for name in ["zq bad name", "ZQ_UNSET", "ZQ_HEADER", "ZQ_FORWARD"] {
        assert!(!both(&out).contains(name), "{name}: {}", both(&out));
    }
}

/// Under the test home a test build gives every child, `CODEX_HOME` is followed only inside that home: one a
/// developer or a runner exported for a real folder must not lead a test there. Outside it, the default folder
/// in the home is read instead.
#[test]
fn codex_home_outside_the_test_home_is_not_followed() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let outside = tempfile::tempdir().expect("outside");
    write_owner_only(
        &outside.path().join("config.toml"),
        "[mcp_servers.zq-outside]\ncommand = \"npx\"\n",
    );
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers.zq-inside]\ncommand = \"npx\"\n",
    );
    let (out, _) = wizard(
        home,
        &[("CODEX_HOME", outside.path().to_str().expect("utf-8"))],
    );
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-inside"), "{}", both(&out));
    assert!(!both(&out).contains("zq-outside"), "{}", both(&out));
}

/// `CODEX_HOME` names Codex's folder: its `config.toml` is read and the one in `~/.codex` is not.
#[test]
fn codex_home_replaces_the_default_folder() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers.zq-decoy]\ncommand = \"npx\"\n",
    );
    write_owner_only(
        &home.join("alt/config.toml"),
        "[mcp_servers.zq-alt]\ncommand = \"npx\"\n",
    );
    let alt = home.join("alt");
    let (out, _) = wizard(home, &[("CODEX_HOME", alt.to_str().expect("utf-8"))]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-alt"), "{}", both(&out));
    assert!(!both(&out).contains("zq-decoy"), "{}", both(&out));
}

/// The rule's other skips: what changes sign-in, approval or where the server runs has no exact equal.
#[test]
fn a_server_with_a_field_that_cannot_carry_is_skipped() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        r#"[mcp_servers.zq-oauth]
url = "https://o.example.test/mcp"
scopes = ["read"]

[mcp_servers.zq-helper]
url = "https://h.example.test/mcp"
http_headers_helper = "print-headers"

[mcp_servers.zq-remote]
command = "npx"
environment_id = "devbox"

[mcp_servers.zq-relative]
command = "npx"
cwd = "project"

[mcp_servers.zq-approval]
command = "npx"
default_tools_approval_mode = "prompt"

[mcp_servers.zq-argvar]
command = "npx"
args = ["--token", "${ZQ_ARG}"]
"#,
    );
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    for (name, field) in [
        ("zq-oauth", "scopes"),
        ("zq-helper", "http_headers_helper"),
        ("zq-remote", "environment_id"),
        ("zq-relative", "cwd"),
        ("zq-approval", "default_tools_approval_mode"),
        // The shared conversion marks an argument holding `${` as not carried, so the server is skipped with it named.
        ("zq-argvar", "args[1]"),
    ] {
        assert!(!added(&out, name), "{name}: {}", both(&out));
        assert!(
            text(&out.stdout).contains(&format!("Skipped '{name}' (needs {field})")),
            "{name}: {}",
            both(&out)
        );
    }
}

/// A server its client switched off is not imported, from Codex or from a client already supported, and the
/// wizard says so for each.
#[test]
fn a_switched_off_server_is_not_imported() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers.zq-codex-off]\ncommand = \"npx\"\nenabled = false\n\n[mcp_servers.zq-codex-on]\ncommand = \"npx\"\n",
    );
    cursor_clients(
        home,
        &serde_json::json!({"zq-cursor-off": {"command": "npx", "disabled": true}}),
    );
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-codex-on"), "{}", both(&out));
    for (name, client) in [("zq-codex-off", "Codex"), ("zq-cursor-off", "Cursor")] {
        assert!(!added(&out, name), "{name}: {}", both(&out));
        assert!(
            text(&out.stdout).contains(&format!("Skipped '{name}' (switched off in {client})")),
            "{name}: {}",
            both(&out)
        );
    }
}

/// On Unix environment names keep their case, as the operating system does: `FOO` and `foo` are two variables and
/// both arrive.
#[cfg(unix)]
#[test]
fn env_names_that_differ_in_case_both_arrive_on_unix() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers.zq-case]\ncommand = \"npx\"\nenv = { \"FOO\" = \"upper\", \"foo\" = \"lower\" }\n",
    );
    let (out, written) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-case"), "{}", both(&out));
    // The values go to the secret store; the two keys stay in the config.
    for key in ["FOO:", "foo:"] {
        assert!(
            written.lines().any(|l| l.trim_start().starts_with(key)),
            "{key}: {written}"
        );
    }
}

/// Every field that cannot carry is named in the one skip line, and a field name holding a line break cannot start
/// a line of its own in the output.
#[test]
fn a_skip_names_every_field_and_cannot_forge_a_line() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        r#"[mcp_servers.zq-many]
url = "https://m.example.test/mcp"
scopes = ["read"]
http_headers_helper = "print-headers"
enabled_tools = ["read*"]

[mcp_servers.zq-forge]
command = "npx"
"x\nSkipped 'zq-fake' (switched off in Codex)" = 1
"#,
    );
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(
        line_with(
            &out,
            &[
                "Skipped 'zq-many'",
                "scopes",
                "http_headers_helper",
                "tool name with '*'"
            ]
        ),
        "{}",
        both(&out)
    );
    assert!(!added(&out, "zq-forge"), "{}", both(&out));
    assert!(
        !both(&out)
            .lines()
            .any(|line| line.starts_with("Skipped 'zq-fake'")),
        "{}",
        both(&out)
    );
}

/// An `mcp_servers` that is not a table, and an entry that cannot become a server, are named, not dropped without a
/// word; the file's other servers still import.
#[test]
fn a_malformed_codex_entry_is_named() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    write_owner_only(
        &home.join(".codex/config.toml"),
        "[mcp_servers]\nzq-text = \"npx\"\n\n[mcp_servers.zq-neither]\nargs = [\"x\"]\n\n[mcp_servers.zq-fine]\ncommand = \"npx\"\n",
    );
    let (out, _) = wizard(home, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(added(&out, "zq-fine"), "{}", both(&out));
    for name in ["zq-text", "zq-neither"] {
        assert!(!added(&out, name), "{name}: {}", both(&out));
        assert!(
            line_with(&out, &[name, "not a server"]),
            "{name}: {}",
            both(&out)
        );
    }

    let other = tempfile::tempdir().expect("home");
    let other = other.path();
    write_owner_only(&other.join(".codex/config.toml"), "mcp_servers = \"npx\"\n");
    let (out, _) = wizard(other, &[]);
    assert!(out.status.success(), "{}", both(&out));
    assert!(
        line_with(&out, &["config.toml", "did not parse"]),
        "{}",
        both(&out)
    );
}
