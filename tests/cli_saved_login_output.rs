// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Output and scope rows: the destination is named on stderr, stdout is the
//! same bytes as a named gateway gives, and the commands that never follow a
//! saved login stay where they were. The typed remote commands have no
//! `--json` mode, so the diagnostic is one plain line. Through the built
//! binary; Linux only. Rows marked (G) pass on today's code.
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

/// Row 10: one stderr line names where the destination came from and the
/// gateway; stdout is the bytes the same command prints with the gateway
/// named.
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
}

/// Row 10 (source words): a named gateway says `flag`, an exported one says
/// `environment`, each on one line with the gateway.
#[test]
fn a_named_gateway_names_its_source() {
    let saved = registry_gateway();
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);
    let flag = home.run(&["registry", "search", "x", "--gateway", &saved.base], &[]);
    let env = home.run(
        &["registry", "search", "x"],
        &[("MCP_GATEWAY_URL", &saved.base)],
    );
    for (word, out) in [("flag", flag), ("environment", env)] {
        let named = out
            .stderr
            .lines()
            .any(|line| line.contains(word) && line.contains(&saved.base));
        assert!(
            named,
            "{word}: one line names source and gateway: {}",
            out.stderr
        );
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
