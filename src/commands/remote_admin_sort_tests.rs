// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one sort of typed remote commands: exactly five forms are reads and
//! never ask; every other form is a change and asks before it goes to the saved
//! login's gateway. Each carries the words its question names. A form added
//! later is a change until it is shown to be a read, so it must be listed here.

use clap::Parser;

use super::remote_admin::{Route, route};
use crate::cli::Cli;

fn routed(argv: &[&str]) -> (bool, String) {
    let mut full = vec!["mcp-gateway"];
    full.extend_from_slice(argv);
    let cli = Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: does not parse: {e}"));
    let Route::Remote(call, _) = route(cli.command.as_ref()) else {
        panic!("{argv:?}: must go to a gateway");
    };
    (call.change, call.what)
}

#[test]
fn exactly_five_forms_are_reads() {
    for (argv, what) in [
        (vec!["registry", "search", "x"], "registry search"),
        (vec!["config", "show"], "config show"),
        (vec!["cap", "remote", "list"], "cap remote list"),
        (vec!["cap", "remote", "show", "w"], "cap remote show w"),
        (
            vec!["cap", "remote", "validate", "w", "--file", "f.yaml"],
            "cap remote validate w",
        ),
    ] {
        assert_eq!(routed(&argv), (false, what.to_owned()), "{argv:?}");
    }
}

#[test]
fn every_other_form_is_a_change_that_names_its_target() {
    for (argv, what) in [
        (
            vec!["backends", "update", "tavily", "--enabled", "false"],
            "backends update tavily",
        ),
        (
            vec!["backends", "revive", "tavily"],
            "backends revive tavily",
        ),
        (
            vec![
                "backends",
                "preview",
                "tavily",
                "--url",
                "http://u:p@h:9/x?k=v",
            ],
            "backends preview tavily http://h:9",
        ),
        (
            vec!["discovery", "list", "--source", "gateway"],
            "discovery list",
        ),
        (
            vec![
                "discovery",
                "adopt",
                "f1",
                "--source",
                "gateway",
                "--revision",
                "r",
            ],
            "discovery adopt f1",
        ),
        (vec!["config", "reload"], "config reload"),
        (vec!["undo", "run", "--call", "a-1"], "undo run call a-1"),
        (
            vec!["cap", "remote", "create", "w", "--file", "f.yaml"],
            "cap remote create w",
        ),
        (
            vec![
                "cap",
                "remote",
                "update",
                "w",
                "--file",
                "f.yaml",
                "--if-match",
                "r",
            ],
            "cap remote update w",
        ),
        (
            vec!["cap", "remote", "remove", "w", "--if-match", "r"],
            "cap remote remove w",
        ),
        (
            vec!["cap", "import", "http://h:9/s.yaml", "--digest", "ab"],
            "cap import http://h:9",
        ),
        (
            vec!["cap", "import", "http://h:9/s.yaml", "--preview"],
            "cap import --preview http://h:9",
        ),
        (
            vec!["cap", "import", "--file", "s.yaml"],
            "cap import s.yaml",
        ),
    ] {
        assert_eq!(routed(&argv), (true, what.to_owned()), "{argv:?}");
    }
}

#[test]
fn every_change_takes_yes() {
    for argv in [
        vec!["backends", "update", "t", "--yes"],
        vec!["backends", "revive", "t", "--yes"],
        vec!["backends", "preview", "t", "--yes"],
        vec!["discovery", "list", "--source", "gateway", "--yes"],
        vec![
            "discovery",
            "adopt",
            "f",
            "--source",
            "gateway",
            "--revision",
            "r",
            "--yes",
        ],
        vec!["config", "reload", "--yes"],
        vec!["undo", "run", "--mine", "--yes"],
        vec!["cap", "remote", "create", "w", "--file", "f", "--yes"],
        vec![
            "cap",
            "remote",
            "update",
            "w",
            "--file",
            "f",
            "--if-match",
            "r",
            "--yes",
        ],
        vec!["cap", "remote", "remove", "w", "--if-match", "r", "--yes"],
        vec!["cap", "import", "--file", "s", "--yes"],
    ] {
        let mut full = vec!["mcp-gateway"];
        full.extend_from_slice(&argv);
        let cli = Cli::try_parse_from(full)
            .unwrap_or_else(|e| panic!("{argv:?}: --yes does not parse: {e}"));
        let Route::Remote(call, _) = route(cli.command.as_ref()) else {
            panic!("{argv:?}: must go to a gateway");
        };
        assert!(call.yes, "{argv:?}: --yes reaches the call");
    }
}
