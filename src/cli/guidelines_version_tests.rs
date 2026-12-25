// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! M1: the man page renderer's rows (CLIUX.20).

use super::*;

// ── M1: the man page renderer (CLIUX.20) ──────────────────────────────────────

/// The 33 visible top-level commands, written here (the row also checks the tree agrees).
const TOP_LEVEL: [&str; 33] = [
    "accounts",
    "add",
    "api",
    "audit",
    "auth",
    "backends",
    "cap",
    "config",
    "dashboard-link",
    "discovery",
    "doctor",
    "events",
    "get",
    "hash-key",
    "help",
    "identity",
    "import",
    "init",
    "list",
    "login",
    "logout",
    "migrate",
    "provenance",
    "registry",
    "remove",
    "serve",
    "setup",
    "skills",
    "stats",
    "tls",
    "tool",
    "upgrade",
    "validate",
];

/// M1: the page's `.TH` line names the package version (read from Cargo.toml), it has NAME and SYNOPSIS, and its
/// SUBCOMMANDS entries are exactly the visible top-level commands; hidden commands are checked only as entries.
#[test]
fn the_man_page_lists_the_top_level_commands() {
    let version = include_str!("../../Cargo.toml")
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|r| r.strip_suffix('"'))
        .expect("package version");
    let visible: std::collections::BTreeSet<String> = built()
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(|c| c.get_name().to_owned())
        .collect();
    let listed: std::collections::BTreeSet<String> =
        TOP_LEVEL.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        visible, listed,
        "the written list and the tree's visible top-level commands differ"
    );
    let page = super::man_page_render::render(crate::cli::Cli::command());
    // clap_mangen ends the `.TH` line with a space (an empty trailing field).
    assert!(
        page.lines()
            .any(|l| l.trim_end() == format!(".TH mcp-gateway 1  \"mcp-gateway {version}\"")),
        "{page}"
    );
    assert!(
        page.lines().any(|l| l == ".SH NAME") && page.lines().any(|l| l == ".SH SYNOPSIS"),
        "{page}"
    );
    let lines: Vec<&str> = page.lines().collect();
    let entries: std::collections::BTreeSet<String> = lines
        .windows(2)
        .filter(|w| w[0] == ".TP")
        .filter_map(|w| {
            w[1].replace("\\-", "-")
                .strip_prefix("mcp-gateway ")
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(entries, listed, "{page}");
    // Only the root page ships: no entry points at a per-command page.
    assert!(!page.replace("\\-", "-").contains("mcp-gateway-"), "{page}");
}
