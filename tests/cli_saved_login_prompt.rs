// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Prompt rows, on a terminal (Linux only, through tests/common/pty.rs): the
//! question a change to the saved login's gateway asks names the gateway, the
//! command and its target and is shown once; no, an empty line or anything
//! but yes sends nothing; yes sends once. The question is plain text, also
//! under `--json`.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/pty.rs"]
mod pty;

use dest::{Gw, Home, bearer};

fn ask(home: &Home, argv: &[&str], typed: &str) -> pty::Ran {
    pty::run(home.command(argv, &[]), typed)
}

/// Row 5: the question names the saved gateway, the command and the target,
/// and is asked once, whatever the answer.
#[test]
fn the_question_names_gateway_command_and_target() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let ran = ask(&home, &["backends", "revive", "tavily"], "n\n");
    for word in [saved.base.as_str(), "revive", "tavily"] {
        assert!(ran.screen.contains(word), "names {word:?}:\n{}", ran.screen);
    }
    assert_eq!(
        ran.screen.matches("[y/N]").count(),
        1,
        "asked once:\n{}",
        ran.screen
    );
}

/// Row 5 under `--json`: the question is still plain text on the terminal.
#[test]
fn the_question_is_plain_text_under_json() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let ran = ask(&home, &["backends", "revive", "tavily", "--json"], "n\n");
    assert!(
        ran.screen.contains("[y/N]"),
        "the question is shown:\n{}",
        ran.screen
    );
    assert!(
        ran.screen.contains(&saved.base),
        "names the gateway:\n{}",
        ran.screen
    );
}

/// Row 14: no, an empty line or anything but yes sends nothing and exits 7.
#[test]
fn anything_but_yes_sends_nothing() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for typed in ["n\n", "\n", "maybe\n"] {
        let ran = ask(&home, &["config", "reload"], typed);
        assert_eq!(ran.status.code(), Some(7), "{typed:?}:\n{}", ran.screen);
        assert!(
            ran.screen.contains("Nothing was changed."),
            "{typed:?}:\n{}",
            ran.screen
        );
        assert!(
            saved.requests().is_empty(),
            "{typed:?}: the saved gateway was asked"
        );
        assert!(
            listener.requests().is_empty(),
            "{typed:?}: the listener was asked"
        );
    }
}

/// Yes sends the change once, to the saved gateway, with the saved key.
#[test]
fn yes_at_the_question_sends_once() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let ran = ask(&home, &["config", "reload"], "y\n");
    let seen = saved.requests();
    assert_eq!(seen.len(), 1, "one request:\n{}", ran.screen);
    assert_eq!(seen[0].auth, bearer());
    assert!(listener.requests().is_empty(), "the listener was asked");
}

/// A backend preview asks once, not once to describe and once to run.
#[test]
fn a_preview_asks_once() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let ran = ask(
        &home,
        &[
            "backends",
            "preview",
            "tavily",
            "--url",
            "http://127.0.0.1:9/",
        ],
        "n\n",
    );
    assert_eq!(
        ran.screen.matches("[y/N]").count(),
        1,
        "asked once:\n{}",
        ran.screen
    );
    assert!(
        saved.requests().is_empty(),
        "nothing sent before the answer"
    );
}
