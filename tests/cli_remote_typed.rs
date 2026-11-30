// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The typed remote commands (backends update, backends revive, discovery
//! adopt) and the documented `api` lines that stand in for the cut ones. Each
//! row runs the real binary against a loopback stand-in.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/remote_cli.rs"]
mod remote_cli;
#[path = "common/stand_in.rs"]
mod stand_in;

use remote_cli::{
    Dest, Home, NOTHING_TO_CHANGE, SEED, SEED_BAD, STDIN_TWICE, body_is, code, nothing_sent,
    one_request, stderr, stdout,
};
use stand_in::StandIn;

/// What a stale adopt tells the operator to do instead of retrying.
const ADOPT_STALE: &str = "the finds changed since that revision: list them again with mcp-gateway api GET /ui/api/discovery and adopt with the revision it prints";

const TYPED: [&[&str]; 3] = [
    &["backends", "update", "b1", "--description", "d"],
    &["backends", "revive", "b1"],
    &["discovery", "adopt", "f-1", "--revision", "r-9"],
];

#[test]
fn typed_commands_refuse_without_a_destination() {
    for args in TYPED {
        for local in [false, true] {
            let home = Home::seeded(SEED_BAD);
            let mut with = args.to_vec();
            if local {
                with.push("--local");
            }
            let out = home.run(&with, &[], None);
            let why = format!("T1 {with:?}");
            assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
            for name in ["--gateway", "MCP_GATEWAY_URL"] {
                assert!(
                    stderr(&out).contains(name),
                    "{why}: no {name}: {}",
                    stderr(&out)
                );
            }
            assert!(
                !stderr(&out).contains("gateway.yaml"),
                "{why}: the local config was opened"
            );
            home.assert_untouched(&why);
        }
    }
}

/// One `backends update b1` with `--gateway`, answered 200: exactly one PATCH
/// with exactly `expected` as its body, exit 0.
fn update_sends(flags: &[&str], stdin: Option<&[u8]>, expected: &str, why: &str) {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(200, "{}");
    let mut args = vec!["backends", "update", "b1"];
    args.extend_from_slice(flags);
    let out = home.remote(&args, Dest::Flag, &stand.url(), stdin);
    let seen = stand.finish();
    body_is(
        one_request(&seen, "PATCH", "/ui/api/backends/b1", why),
        expected,
        why,
    );
    assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
    home.assert_untouched(why);
}

#[test]
fn update_sends_only_the_fields_given() {
    let cases: [(&[&str], Option<&[u8]>, &str); 6] = [
        (
            &["--description", "d", "--stop-when-idle-for-secs", "0"],
            None,
            r#"{"description":"d","stop_when_idle_for_secs":0}"#,
        ),
        (&["--command", "c2"], None, r#"{"command":"c2"}"#),
        (
            &["--url", "http://127.0.0.1:9"],
            None,
            r#"{"url":"http://127.0.0.1:9"}"#,
        ),
        (&["--enabled", "true"], None, r#"{"enabled":true}"#),
        (&["--enabled", "false"], None, r#"{"enabled":false}"#),
        (
            &["--env-file", "-"],
            Some(br#"{"API_TOKEN":"tok-2"}"#),
            r#"{"env":{"API_TOKEN":"tok-2"}}"#,
        ),
    ];
    for (flags, stdin, expected) in cases {
        update_sends(flags, stdin, expected, &format!("A1a {flags:?}"));
    }
}

#[test]
fn update_spells_the_three_allowed_tools_states() {
    let files = tempfile::tempdir().expect("a folder for the tools file");
    let empty = files.path().join("tools.json");
    std::fs::write(&empty, "[]").expect("write the tools file");
    let empty = empty.to_str().expect("utf-8 path");
    update_sends(
        &["--description", "d"],
        None,
        r#"{"description":"d"}"#,
        "A1b no flag",
    );
    update_sends(
        &["--allowed-tools-file", empty],
        None,
        r#"{"allowed_tools":[]}"#,
        "A1b []",
    );
    update_sends(
        &["--clear-allowed-tools"],
        None,
        r#"{"allowed_tools":null}"#,
        "A1b cleared",
    );
}

/// A typed command refused before any request: exit 2, nothing sent.
fn refused(args: &[&str], stdin: Option<&[u8]>, why: &str) -> String {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(200, "{}");
    let out = home.remote(args, Dest::Flag, &stand.url(), stdin);
    nothing_sent(&stand.finish(), why);
    assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
    home.assert_untouched(why);
    stderr(&out)
}

#[test]
fn update_refuses_conflicting_forms_before_any_request() {
    let files = tempfile::tempdir().expect("a folder for the tools file");
    let tools = files.path().join("tools.json");
    std::fs::write(&tools, "[]").expect("write the tools file");
    let tools = tools.to_str().expect("utf-8 path");
    let pairs: [[&str; 4]; 2] = [
        ["--command", "c", "--url", "u"],
        ["--allowed-tools-file", tools, "--clear-allowed-tools", ""],
    ];
    for pair in pairs {
        let flags: Vec<&str> = pair.into_iter().filter(|f| !f.is_empty()).collect();
        let mut args = vec!["backends", "update", "b1"];
        args.extend_from_slice(&flags);
        let err = refused(&args, None, &format!("A1c {flags:?}"));
        for flag in [pair[0], pair[2]] {
            assert!(
                err.contains(flag),
                "A1c {flags:?}: {flag} is not named: {err}"
            );
        }
    }
    let args = [
        "backends",
        "update",
        "b1",
        "--env-file",
        "-",
        "--allowed-tools-file",
        "-",
    ];
    let err = refused(&args, Some(br#"{"API_TOKEN":"tok-2"}"#), "A1c stdin twice");
    assert!(err.contains(STDIN_TWICE), "A1c stdin twice: {err}");
}

#[test]
fn update_with_nothing_to_send_refuses() {
    let err = refused(&["backends", "update", "b1"], None, "A1d");
    assert!(err.contains(NOTHING_TO_CHANGE), "A1d: {err}");
}

#[test]
fn update_env_comes_from_names_and_files_only() {
    update_sends(
        &["-e", "API_TOKEN"],
        None,
        r#"{"env":{"API_TOKEN":"tok-1"}}"#,
        "A1e name",
    );
    let err = refused(
        &["backends", "update", "b1", "-e", "API_TOKEN=secret-x9"],
        None,
        "A1e value",
    );
    assert!(
        err.contains("API_TOKEN") && !err.contains("secret-x9"),
        "A1e value: {err}"
    );
}

#[test]
fn revive_exits_zero_only_when_revived_and_rebuilt() {
    for (answer, exit) in [
        (r#"{"status":"revived","transport_rebuilt":true}"#, 0),
        (r#"{"status":"not_revived","transport_rebuilt":false}"#, 6),
        (r#"{"status":"revived","transport_rebuilt":false}"#, 6),
    ] {
        let home = Home::seeded(SEED);
        let stand = StandIn::answering(200, answer);
        let out = home.remote(
            &["backends", "revive", "b1"],
            Dest::Flag,
            &stand.url(),
            None,
        );
        let why = format!("A2a {answer}");
        one_request(&stand.finish(), "POST", "/ui/api/backends/b1/revive", &why);
        assert_eq!(code(&out), Some(exit), "{why}: {}", stderr(&out));
        assert!(
            stdout(&out).contains(answer),
            "{why}: the body was not printed: {}",
            stdout(&out)
        );
        home.assert_untouched(&why);
    }
}

#[test]
fn adopt_sends_the_find_and_revision_unchanged() {
    let answer = r#"{"adopted":"f-1","enabled":false}"#;
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(200, answer);
    let args = ["discovery", "adopt", "f-1", "--revision", "r-9"];
    let out = home.remote(&args, Dest::Flag, &stand.url(), None);
    let seen = stand.finish();
    let request = one_request(&seen, "POST", "/ui/api/discovery/adopt", "A3a");
    body_is(request, r#"{"find_id":"f-1","revision":"r-9"}"#, "A3a");
    assert_eq!(code(&out), Some(0), "A3a: {}", stderr(&out));
    assert!(
        stdout(&out).contains(answer),
        "A3a: the answer was not printed: {}",
        stdout(&out)
    );
    home.assert_untouched("A3a");
}

#[test]
fn a_stale_adopt_reports_and_never_refreshes() {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(409, r#"{"error":"stale","current":"r-10"}"#);
    let args = ["discovery", "adopt", "f-1", "--revision", "r-9"];
    let out = home.remote(&args, Dest::Flag, &stand.url(), None);
    // One request in all: no listing fetched, no second adopt.
    one_request(&stand.finish(), "POST", "/ui/api/discovery/adopt", "A3b");
    assert_eq!(code(&out), Some(6), "A3b: {}", stderr(&out));
    assert!(
        stderr(&out).contains("r-10"),
        "A3b: the current revision is not named"
    );
    assert!(stderr(&out).contains(ADOPT_STALE), "A3b: {}", stderr(&out));
}

/// The `api` line the CLI page documents for `route`, as arguments for the
/// binary: the backticked `mcp-gateway api ...` command on the line naming it,
/// with URL replaced by `url` and TEXT by a search word.
fn documented_line(route: &str, url: &str) -> Vec<String> {
    let page = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/CLI.md"),
    )
    .expect("read docs/CLI.md");
    let line = page
        .lines()
        .find(|line| line.contains("`mcp-gateway api ") && line.contains(route))
        .unwrap_or_else(|| panic!("docs/CLI.md documents no api line for {route}"));
    let command = line
        .split('`')
        .find(|part| part.starts_with("mcp-gateway api "))
        .expect("the command");
    command
        .split_whitespace()
        .skip(1)
        .map(|word| {
            word.trim_matches('\'')
                .replace("URL", url)
                .replace("TEXT", "probe")
        })
        .collect()
}

#[test]
fn each_documented_api_line_works() {
    for (id, method, route, target) in [
        ("B1", "GET", "/ui/api/config", "/ui/api/config"),
        ("B2", "POST", "/ui/api/reload", "/ui/api/reload"),
        (
            "B3",
            "GET",
            "/ui/api/registry/search",
            "/ui/api/registry/search?q=probe",
        ),
        ("B4", "GET", "/ui/api/discovery", "/ui/api/discovery"),
    ] {
        let answer = format!(r#"{{"answered":"{id}"}}"#);
        let home = Home::seeded(SEED);
        let stand = StandIn::answering(200, &answer);
        let args = documented_line(route, &stand.url());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = home.run(&args, &[], None);
        one_request(&stand.finish(), method, target, id);
        assert_eq!(code(&out), Some(0), "{id} {args:?}: {}", stderr(&out));
        assert!(stdout(&out).contains(&answer), "{id}: {}", stdout(&out));
    }
}

/// What `api` itself says to a stale adopt: its reload-and-save advice for a
/// write, without the revision. The contrast is why adopt is a typed command.
#[test]
fn the_stale_409_through_api_is_what_adopt_improves() {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(409, r#"{"error":"stale","current":"r-10"}"#);
    let url = stand.url();
    let out = home.run(
        &[
            "api",
            "POST",
            "/ui/api/discovery/adopt",
            "--gateway",
            url.as_str(),
        ],
        &[],
        None,
    );
    stand.finish();
    assert_eq!(code(&out), Some(6), "B5: {}", stderr(&out));
    for part in [
        "stale",
        "apply your change to the text it returns",
        "--if-match",
    ] {
        assert!(
            stderr(&out).contains(part),
            "B5: no {part:?}: {}",
            stderr(&out)
        );
    }
    assert!(
        !stderr(&out).contains("r-10"),
        "B5: the revision leaked into api's answer"
    );
}
