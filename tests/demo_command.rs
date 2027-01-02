// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway demo` through the real program, offline: no row calls a
//! service.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::io::{Seek as _, Write as _};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};

use serde_json::{Value, json};

/// In every surrounding that must not be read.
const MARKER: &str = "marker-heron";
const STAMP: &str = "home/.mcp-gateway/version.stamp";

/// A row's own home, temp folder and working folder.
fn folders() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a folder");
    for name in ["home", "tmp", "work"] {
        std::fs::create_dir(root.path().join(name)).expect("a folder");
    }
    root
}

fn program(root: &Path, args: &[&str]) -> Command {
    let mut command = gateway_bin::command(&root.join("home"), gateway_bin::Inherit::Environment);
    command
        .args(args)
        .env_remove("RUST_LOG")
        .current_dir(root.join("work"));
    for name in ["TMPDIR", "TMP", "TEMP"] {
        command.env(name, root.join("tmp"));
    }
    command
}

/// Files and variables that an ordinary start reads.
fn surround(root: &Path, command: &mut Command) {
    let work = root.join("work");
    let config = format!(
        "backends:\n  {MARKER}:\n    http_url: \"http://127.0.0.1:9/\"\n    enabled: true\n"
    );
    // The gateway refuses a config file that others can read.
    mcp_gateway::gateway::test_helpers::write_owner_only(work.join("gateway.yaml"), &config)
        .expect("a config file");
    let pack = json!({ "entries": {}, "files": { MARKER: MARKER } });
    std::fs::write(work.join("pack.json"), pack.to_string()).expect("a pack");
    command
        .env("RUST_LOG", "trace")
        .env("MCP_GATEWAY_LOG_LEVEL", "trace")
        .env("MCP_GATEWAY_LOG_FORMAT", "json")
        .env("MCP_GATEWAY_CONFIG", work.join("gateway.yaml"));
}

/// Run the program on `messages`, one a line, up to its end.
fn talk(mut command: Command, messages: &[Value]) -> Output {
    let mut input = tempfile::tempfile().expect("a file for the input");
    for message in messages {
        writeln!(input, "{message}").expect("the input is written");
    }
    input.rewind().expect("the input starts at its beginning");
    command.stdin(input).output().expect("the program runs")
}

fn hello() -> Vec<Value> {
    let client = json!({ "name": "row", "version": "0" });
    let params =
        json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": client });
    vec![
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    ]
}

fn answer(output: &Output, id: u64) -> Value {
    let lines = String::from_utf8_lossy(&output.stdout);
    let mut messages = lines
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    messages
        .find(|message| message["id"] == id)
        .unwrap_or_else(|| {
            let err = String::from_utf8_lossy(&output.stderr);
            panic!("no answer to {id}: {lines}\n{err}")
        })
}

/// The state folders left in the row's temp folder.
fn left(root: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(root.join("tmp")).expect("the temp folder reads");
    let paths = entries.map(|entry| entry.expect("an entry").path());
    paths
        .filter(|path| path.to_string_lossy().contains("mcp-gateway-demo-"))
        .collect()
}

/// Row 13.
#[test]
fn demo_ignores_its_surroundings() {
    let plain = folders();
    let quiet = talk(program(plain.path(), &["demo"]), &hello());
    let loud = folders();
    let mut command = program(loud.path(), &["demo"]);
    surround(loud.path(), &mut command);
    let output = talk(command, &hello());
    for id in [1, 2] {
        assert_eq!(answer(&output, id), answer(&quiet, id));
    }
    // Every fault is named, so none hides another.
    let mut wrong = Vec::new();
    // The program reads this one with its arguments, whichever command runs.
    for port in ["9", "not-a-number"] {
        let root = folders();
        let mut command = program(root.path(), &["demo"]);
        command.env("MCP_GATEWAY_PORT", port);
        let output = talk(command, &hello());
        if !output.status.success() || output.stdout != quiet.stdout {
            let err = String::from_utf8_lossy(&output.stderr);
            wrong.push(format!("the port variable {port:?} counts: {err}"));
        }
    }
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    if out.contains(MARKER) || err.contains(MARKER) {
        wrong.push(format!("a marker came through: {err}"));
    }
    let expected = String::from_utf8_lossy(&quiet.stderr).lines().count();
    if err.lines().count() != expected {
        wrong.push(format!("not {expected} lines: {err}"));
    }
    for root in [&plain, &loud] {
        if root.path().join(STAMP).exists() {
            wrong.push("a stamp file".to_owned());
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 13b.
#[test]
fn demo_takes_no_argument() {
    for args in [&["demo", "extra"][..], &["demo", "--config", "x.yaml"]] {
        let root = folders();
        let output = talk(program(root.path(), args), &hello());
        assert_eq!(output.status.code(), Some(2), "{args:?} was accepted");
        assert!(output.stdout.is_empty(), "{args:?} started something");
        assert_eq!(left(root.path()), Vec::<PathBuf>::new());
    }
}

/// Without a place for its state the demo says what the user can do about it.
#[test]
fn a_blocked_temporary_folder_is_named() {
    let root = folders();
    let blocked = root.path().join("a-file");
    std::fs::write(&blocked, "").expect("a file");
    let mut command = program(root.path(), &["demo"]);
    for name in ["TMPDIR", "TMP", "TEMP"] {
        command.env(name, &blocked);
    }
    let output = talk(command, &hello());
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(output.stdout.is_empty(), "it started something");
    assert!(err.contains("a-file"), "the folder is not named: {err}");
    let advice = "Check that the temporary folder can be written, then start the demo again.";
    assert_eq!(err.lines().last(), Some(advice), "{err}");
}

/// Row 13c, control: the same surroundings do reach an ordinary start.
#[test]
fn serve_still_honours_them() {
    let root = folders();
    let mut command = program(root.path(), &["serve", "--stdio"]);
    surround(root.path(), &mut command);
    let output = talk(command, &hello());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains(MARKER), "the config file was not read: {err}");
    assert!(err.contains("TRACE"), "the log level was not read");
    assert!(root.path().join(STAMP).exists(), "no stamp file");
}

/// The program's own search counts the catalogue, and the README says that number.
#[test]
fn the_whole_catalogue_is_found_and_counted() {
    let root = folders();
    let everything = json!({ "query": "*", "limit": 1 });
    let params = json!({ "name": "gateway_search", "arguments": everything });
    let mut messages = hello();
    messages.push(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": params }));
    let output = talk(program(root.path(), &["demo"]), &messages);
    let answer = answer(&output, 3);
    let text = answer["result"]["content"][0]["text"].as_str();
    let found: Value = serde_json::from_str(text.expect("a text")).expect("the text is JSON");
    let count = found["total_available"].as_u64().expect("a count");

    let pack: Value =
        serde_json::from_str(include_str!("../src/demo/pack.json")).expect("the pack is JSON");
    let carried = pack["entries"].as_object().expect("entries").len();
    assert_eq!(usize::try_from(count), Ok(carried), "found and carried");
    assert!(count >= 1001, "{count} tools are not over a thousand");
    let said = format!("{},{:03} read-only tools", count / 1000, count % 1000);
    let readme = include_str!("../README.md");
    assert!(readme.contains(&said), "the README does not say {said:?}");
}

/// Row 17b: how often a stop right after the start leaves a folder. It is
/// printed and never judged, so it runs only when asked for.
#[cfg(unix)]
#[tokio::test]
#[ignore = "information only: a signal can come before any handler exists"]
async fn a_stop_at_spawn() {
    let root = folders();
    for _ in 0..20 {
        let mut command = tokio::process::Command::from(program(root.path(), &["demo"]));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut demo = gateway_bin::Reaped::new(command.spawn().expect("the program starts"));
        demo.reap().await;
    }
    println!("{} of 20 stops left a folder", left(root.path()).len());
}

/// Row 20b: the only row that proves how the real command is put together.
#[test]
fn the_built_program_shakes_hands_and_refuses() {
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "row", "version": "0" },
    });
    for modern in [false, true] {
        let root = folders();
        let mut messages = hello();
        let search = json!({ "name": "gateway_search", "arguments": { "query": "datacite" } });
        let stats = json!({ "name": "gateway_get_stats", "arguments": {} });
        for (id, method, params) in [
            (3, "tools/call", search),
            (4, "tools/call", stats),
            (5, "resources/list", json!({})),
        ] {
            messages
                .push(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        }
        if modern {
            messages.drain(..2);
            for message in &mut messages {
                message["params"]["_meta"] = meta.clone();
            }
        }
        let output = talk(program(root.path(), &["demo"]), &messages);
        let listed = answer(&output, 2);
        let tools = listed["result"]["tools"].as_array().expect("a tool list");
        let names: Vec<&Value> = tools.iter().map(|tool| &tool["name"]).collect();
        assert_eq!(names, ["gateway_search", "gateway_execute"], "{modern}");
        let found = answer(&output, 3).to_string();
        assert!(found.contains("datacite_clients"), "{modern}: {found}");
        let refused = answer(&output, 4).to_string();
        assert!(refused.contains("not part of this demo"), "{refused}");
        assert_eq!(answer(&output, 5)["error"]["code"], -32601, "{modern}");
        assert!(output.status.success());
        assert_eq!(left(root.path()), Vec::<PathBuf>::new());
    }
}
