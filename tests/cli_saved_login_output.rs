// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Output and scope rows: the destination is named on stderr (one JSON object
//! per diagnostic under `--json`), stdout is the same bytes as a named
//! gateway gives, and the commands that never follow a saved login stay
//! where they were. Through the built binary; Linux only. Rows marked (G)
//! pass on today's code.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dest::{Gw, Home, Reply, SIGNED_IN};

fn registry_gateway() -> Gw {
    Gw::start(|r| {
        if r.path.starts_with("/ui/api/registry") {
            Reply::Json(r#"{"entries":[],"total":0,"query":"x"}"#.to_owned())
        } else {
            Reply::Json(SIGNED_IN.to_owned())
        }
    })
}

/// Row 10: one stderr diagnostic names where the destination came from and
/// the gateway; under `--json` every stderr line is a JSON object; stdout is
/// the bytes the same command prints with the gateway named.
#[test]
fn the_destination_is_named_on_stderr_and_stdout_is_unchanged() {
    let saved = registry_gateway();
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);

    let implicit = home.run(&["registry", "search", "x"], &[]);
    assert!(
        implicit.stderr.contains("saved login"),
        "source named: {}",
        implicit.stderr
    );
    assert!(
        implicit.stderr.contains(&saved.base),
        "gateway named: {}",
        implicit.stderr
    );

    let json = home.run(&["registry", "search", "x", "--json"], &[]);
    let lines: Vec<&str> = json
        .stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(!lines.is_empty(), "a diagnostic is printed");
    for line in &lines {
        let value: serde_json::Value =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("{line:?}: not JSON: {e}"));
        assert!(value.is_object(), "{line:?}: not an object");
    }

    let named = home.run(&["registry", "search", "x", "--gateway", &saved.base], &[]);
    assert_eq!(
        implicit.stdout, named.stdout,
        "stdout is unchanged byte for byte"
    );
    assert_eq!(implicit.code, named.code, "the exit is unchanged");
}

/// Row 10 (source words): a named gateway says `flag`, an exported one says
/// `environment`.
#[test]
fn a_named_gateway_names_its_source() {
    let saved = registry_gateway();
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);
    let by_flag = home.run(&["registry", "search", "x", "--gateway", &saved.base], &[]);
    assert!(
        by_flag.stderr.contains("flag"),
        "flag named: {}",
        by_flag.stderr
    );
    let by_env = home.run(
        &["registry", "search", "x"],
        &[("MCP_GATEWAY_URL", &saved.base)],
    );
    assert!(
        by_env.stderr.contains("environment"),
        "environment named: {}",
        by_env.stderr
    );
}

/// Row 11 (G): `remove`, `get` and `list --available` are not typed remote
/// commands; with a saved login and no destination they stay local and send
/// nothing.
#[test]
fn commands_outside_the_typed_set_never_follow_the_login() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for argv in [
        vec!["list", "--available"],
        vec!["get", "tavily"],
        vec!["remove", "ghost", "--yes"],
    ] {
        home.run(&argv, &[]);
        assert!(
            saved.requests().is_empty(),
            "{argv:?}: the saved gateway was asked"
        );
        assert!(
            listener.requests().is_empty(),
            "{argv:?}: the listener was asked"
        );
    }
}

/// Row 13 (G): `remove` and `backends preview` keep their own `--yes`.
#[test]
fn the_existing_yes_flags_are_still_there() {
    let listener = Gw::ok();
    let home = Home::new(&listener);
    for argv in [
        vec!["remove", "--help"],
        vec!["backends", "preview", "--help"],
    ] {
        let out = home.run(&argv, &[]);
        assert_eq!(out.code, Some(0), "{argv:?}: {}", out.stderr);
        assert!(out.stdout.contains("--yes"), "{argv:?}: --yes in help");
    }
}
