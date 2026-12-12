// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The man page renderer, shared by the cargo example the release build runs and by the row that checks it, so the
//! row checks what ships.

/// The man page for `cmd`: one page for the root command, listing its visible top-level subcommands.
/// The page's `.TH` line names the bare package version: the CLI's own version string adds the UI API version, which
/// is not part of the page's title. `clap_mangen` names each subcommand as its own page (`mcp-gateway-tool(1)`); only
/// this page ships, so each entry names the command as typed (`mcp-gateway tool`).
pub(crate) fn render(cmd: clap::Command) -> String {
    // Built first, so clap's own `help` subcommand is among the names renamed below.
    let mut cmd = cmd.version(env!("CARGO_PKG_VERSION"));
    cmd.build();
    let root = cmd.get_name().replace('-', "\\-");
    let subs: Vec<String> = cmd
        .get_subcommands()
        .map(|sub| sub.get_name().replace('-', "\\-"))
        .collect();
    let mut out = Vec::new();
    clap_mangen::Man::new(cmd)
        .render(&mut out)
        .expect("rendering into memory cannot fail");
    let page = String::from_utf8(out).expect("clap_mangen writes UTF-8");
    subs.iter().fold(page, |page, sub| {
        page.replace(&format!("{root}\\-{sub}(1)"), &format!("{root} {sub}"))
    })
}
