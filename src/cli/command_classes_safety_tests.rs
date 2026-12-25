// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The safety family's rows: which leaves confirm, preview, both or neither. Moved unchanged out of
//! `command_classes_tests.rs`, which reached the file-size limit.

use super::*;
use clap::{Arg, ArgAction};

/// The reviewed copies: `skills remove` and `backends preview` confirm; the typed remote changes (`backends revive`
/// and `update`, `cap import`, `cap remote create`, `update` and `remove`, `config reload`, `discovery adopt` and
/// `list`, `undo run`) take a `yes` argument and ask only when the request goes to the saved login's gateway; the config writers
/// that also ask (`remove`, `setup wizard`) confirm
/// and preview; every other leaf with a dry-run flag previews (eight dry-run leaves in all); every other leaf is in
/// NEITHER.
const WANT_CONFIRMS: &[&str] = &["backends preview", "skills remove"];
/// The typed remote changes ask only for the saved login's gateway (see `CONFIRMS_ON_SAVED_LOGIN`).
const WANT_CONFIRMS_ON_SAVED_LOGIN: &[&str] = &[
    "backends revive",
    "backends update",
    "cap import",
    "cap remote create",
    "cap remote remove",
    "cap remote update",
    "config reload",
    "discovery adopt",
    "discovery list",
    "undo run",
];
const WANT_PREVIEWS: &[&str] = &[
    "add",
    "cap discover",
    "cap import-url",
    "setup export",
    "skills generate",
    "upgrade",
];
const WANT_CONFIRMS_AND_PREVIEWS: &[&str] = &["migrate", "remove", "setup wizard"];

/// The dry-run leaves number nine: the six previews and the three that also confirm.
#[test]
fn nine_leaves_take_dry_run() {
    assert_eq!(WANT_PREVIEWS.len() + WANT_CONFIRMS_AND_PREVIEWS.len(), 9);
    let leaves = leaf_paths(&crate::cli::Cli::command());
    let with_dry_run: Vec<&str> = leaves
        .iter()
        .filter(|(_, leaf)| leaf.get_arguments().any(|a| a.get_id() == "dry_run"))
        .map(|(path, _)| path.as_str())
        .collect();
    let mut want: Vec<&str> = WANT_PREVIEWS
        .iter()
        .chain(WANT_CONFIRMS_AND_PREVIEWS)
        .copied()
        .collect();
    want.sort_unstable();
    assert_eq!(with_dry_run, want);
}

/// The mutant: the real tree with `dry_run` dropped from `add` fails the safety check, naming `add`.
#[test]
fn dropping_dry_run_from_add_fails_the_safety_check() {
    let root = crate::cli::Cli::command().mut_subcommand("add", |add| {
        let mut bare = clap::Command::new("add");
        for arg in add.get_arguments().filter(|a| a.get_id() != "dry_run") {
            bare = bare.arg(arg.clone());
        }
        bare
    });
    let defects = check(&root, &families(), FORMAT_RUN_PROVEN).expect_err("the mutant is caught");
    assert!(
        defects.contains(&"PREVIEWS: add has no dry_run argument".to_owned()),
        "{defects:?}"
    );
}

/// T4a: two families; the safety lists hold exactly their reviewed members, NEITHER is every other leaf, the tree passes.
#[test]
fn safety_family_covers_the_real_tree() {
    let found = families();
    assert_eq!(
        found.iter().map(|f| f.name).collect::<Vec<_>>(),
        vec!["classes", "safety"],
        "two families"
    );
    let safety = found
        .iter()
        .find(|f| f.name == "safety")
        .expect("a safety family");
    let lists: Vec<(&str, Vec<String>)> =
        safety.lists.iter().map(|(n, m)| (*n, sorted(m))).collect();
    let mut neither: Vec<&str> = LEAVES.to_vec();
    neither.retain(|l| {
        !WANT_CONFIRMS.contains(l)
            && !WANT_CONFIRMS_ON_SAVED_LOGIN.contains(l)
            && !WANT_PREVIEWS.contains(l)
            && !WANT_CONFIRMS_AND_PREVIEWS.contains(l)
    });
    assert_eq!(
        lists,
        vec![
            ("CONFIRMS", sorted(WANT_CONFIRMS)),
            (
                "CONFIRMS_ON_SAVED_LOGIN",
                sorted(WANT_CONFIRMS_ON_SAVED_LOGIN)
            ),
            ("PREVIEWS", sorted(WANT_PREVIEWS)),
            ("CONFIRMS_AND_PREVIEWS", sorted(WANT_CONFIRMS_AND_PREVIEWS)),
            ("NEITHER", sorted(&neither)),
        ]
    );
    assert_eq!(
        check(&crate::cli::Cli::command(), &families(), FORMAT_RUN_PROVEN),
        Ok(())
    );
}

fn yes_flag() -> Arg {
    Arg::new("yes").long("yes").action(ArgAction::SetTrue)
}

fn dry_run_flag() -> Arg {
    Arg::new("dry_run")
        .long("dry-run")
        .action(ArgAction::SetTrue)
}

/// The safety family alone, with `a` in `list_of_a` and `b` in NEITHER.
fn check_safety(root: &clap::Command, list_of_a: &str) -> Result<(), Vec<String>> {
    let lists: Vec<(&str, Vec<&str>)> = [
        "CONFIRMS",
        "CONFIRMS_ON_SAVED_LOGIN",
        "PREVIEWS",
        "CONFIRMS_AND_PREVIEWS",
        "NEITHER",
    ]
    .into_iter()
    .map(|name| {
        let mut members = Vec::new();
        if name == list_of_a {
            members.push("a");
        }
        if name == "NEITHER" {
            members.push("b");
        }
        (name, members)
    })
    .collect();
    let borrowed: Vec<(&str, &[&str])> = lists.iter().map(|(n, m)| (*n, m.as_slice())).collect();
    check(
        root,
        &[Family {
            name: "safety",
            lists: &borrowed,
        }],
        &[],
    )
}

/// T4b: each safety defect, staged alone on a synthetic tree, is named; a clean tree passes.
#[test]
fn safety_checker_names_each_defect() {
    assert_eq!(
        check_safety(&tree(vec![]), "CONFIRMS"),
        refused("CONFIRMS: a has no yes argument")
    );
    assert_eq!(
        check_safety(&tree(vec![yes_flag()]), "NEITHER"),
        refused("NEITHER: a has a yes argument")
    );
    assert_eq!(
        check_safety(&tree(vec![]), "PREVIEWS"),
        refused("PREVIEWS: a has no dry_run argument")
    );
    assert_eq!(
        check_safety(&tree(vec![dry_run_flag()]), "NEITHER"),
        refused("NEITHER: a has a dry_run argument")
    );
    assert_eq!(
        check_safety(&tree(vec![yes_flag()]), "CONFIRMS_AND_PREVIEWS"),
        refused("CONFIRMS_AND_PREVIEWS: a has no dry_run argument")
    );
    assert_eq!(
        check_safety(&tree(vec![dry_run_flag()]), "CONFIRMS_AND_PREVIEWS"),
        refused("CONFIRMS_AND_PREVIEWS: a has no yes argument")
    );
    assert_eq!(
        check_safety(
            &tree(vec![yes_flag(), dry_run_flag()]),
            "CONFIRMS_AND_PREVIEWS"
        ),
        Ok(())
    );
    assert_eq!(check_safety(&tree(vec![yes_flag()]), "CONFIRMS"), Ok(()));
    assert_eq!(
        check_safety(&tree(vec![dry_run_flag()]), "PREVIEWS"),
        Ok(())
    );
}
