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
    assert!(
        dest::json_diagnostic_names(&json.stderr, &["saved login", &saved.base]),
        "the JSON diagnostic names source and gateway: {}",
        json.stderr
    );

    let named = home.run(&["registry", "search", "x", "--gateway", &saved.base], &[]);
    assert_eq!(
        named.code,
        Some(0),
        "the named form works: {}",
        named.stderr
    );
    assert_eq!(implicit.code, Some(0), "the implicit form works");
    assert!(!named.stdout_raw.is_empty(), "an answer is printed");
    assert_eq!(
        implicit.stdout_raw, named.stdout_raw,
        "stdout is unchanged byte for byte"
    );
    let named_json = home.run(
        &[
            "registry",
            "search",
            "x",
            "--json",
            "--gateway",
            &saved.base,
        ],
        &[],
    );
    assert_eq!(json.code, Some(0), "implicit --json works: {}", json.stderr);
    assert_eq!(
        named_json.code,
        Some(0),
        "named --json works: {}",
        named_json.stderr
    );
    assert!(!named_json.stdout_raw.is_empty(), "JSON is printed");
    assert_eq!(
        json.stdout_raw, named_json.stdout_raw,
        "--json stdout is unchanged byte for byte"
    );
}

/// Row 10 (source words): a named gateway says `flag`, an exported one says
/// `environment`, each with the gateway, in text and under `--json`.
#[test]
fn a_named_gateway_names_its_source() {
    let saved = registry_gateway();
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);
    for json in [false, true] {
        let mut by_flag = vec!["registry", "search", "x", "--gateway", &saved.base];
        let mut by_env = vec!["registry", "search", "x"];
        if json {
            by_flag.push("--json");
            by_env.push("--json");
        }
        let flag = home.run(&by_flag, &[]);
        let env = home.run(&by_env, &[("MCP_GATEWAY_URL", &saved.base)]);
        for (word, out) in [("flag", flag), ("environment", env)] {
            let named = if json {
                dest::json_diagnostic_names(&out.stderr, &[word, &saved.base])
            } else {
                out.stderr.contains(word) && out.stderr.contains(&saved.base)
            };
            assert!(
                named,
                "{word} (json {json}) names source and gateway: {}",
                out.stderr
            );
        }
    }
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
        vec!["list"],
        vec!["list", "--available"],
        vec!["get", "tavily"],
        vec!["add", "tavily"],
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
