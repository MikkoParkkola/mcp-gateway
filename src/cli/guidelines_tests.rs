// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the CLI's help, naming, man page and version (MIK-9681.CLIUX.18-.20; test plan r3, frozen). Gated on the
//! features that add CLI commands, so CI's `--all-features` lib run walks every command.

use clap::CommandFactory;
// The man page rows name the renderer as `super::man_page_render`, from one level down.
use super::man_page_render;

const SURFACE: &str = include_str!("../../docs/design/surface-4.0.md");

/// The real tree, built, so generated parts and bin names exist.
fn built() -> clap::Command {
    let mut root = crate::cli::Cli::command();
    root.build();
    root
}

/// Every command with its path below the root (`""` for the root), hidden ones included, clap's generated `help`
/// subcommands left out.
fn walk(cmd: &clap::Command, path: &mut Vec<String>, out: &mut Vec<(String, clap::Command)>) {
    out.push((path.join(" "), cmd.clone()));
    for sub in cmd.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        path.push(sub.get_name().to_owned());
        walk(sub, path, out);
        path.pop();
    }
}

/// As [`walk`], without hidden commands or anything under them: N1 judges the flags a user can see (lead ruling
/// 2026-11-19).
fn walk_visible(
    cmd: &clap::Command,
    path: &mut Vec<String>,
    out: &mut Vec<(String, clap::Command)>,
) {
    out.push((path.join(" "), cmd.clone()));
    for sub in cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
    {
        path.push(sub.get_name().to_owned());
        walk_visible(sub, path, out);
        path.pop();
    }
}

fn all_commands() -> Vec<(String, clap::Command)> {
    let mut out = Vec::new();
    walk(&built(), &mut Vec::new(), &mut out);
    out
}

/// The command paths `## Surface: cli` lists (rows naming only words), clap's `help` rows left out, plus the root.
fn surface_paths() -> std::collections::BTreeSet<String> {
    let section = SURFACE
        .split("\n## Surface: cli")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("the surface doc has a `## Surface: cli` section");
    let mut paths: std::collections::BTreeSet<String> = section
        .lines()
        .filter_map(|line| line.strip_prefix("| `mcp-gateway "))
        .filter_map(|rest| rest.split_once('`').map(|(entry, _)| entry))
        .filter(|entry| {
            entry.split(' ').all(|word| {
                !word.is_empty()
                    && !word.starts_with('-')
                    && word
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            })
        })
        .filter(|entry| entry.split(' ').next_back() != Some("help"))
        .map(str::to_owned)
        .collect();
    paths.insert(String::new());
    paths
}

#[path = "guidelines_help_tests.rs"]
mod help;
#[path = "guidelines_naming_tests.rs"]
mod naming;
#[path = "guidelines_version_tests.rs"]
mod version;
