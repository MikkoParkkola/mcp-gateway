// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The class table decides a passthrough leaf's stderr: a gateway leaf's
//! route marks its call `After::Passthrough` exactly when the leaf is in
//! `PASSTHROUGH`, so a class change without the route, or the reverse, fails.

use clap::Parser as _;

use super::PASSTHROUGH;
use crate::cli::Cli;
use crate::commands::remote_admin::{After, Route, route};

#[test]
fn passthrough_routes_match_the_class_table() {
    let mut marked = Vec::new();
    for (leaf, args) in [
        ("cap remote list", &[][..]),
        ("cap remote show", &["w"][..]),
        ("cap remote create", &["w", "--file", "-"][..]),
        (
            "cap remote update",
            &["w", "--file", "-", "--if-match", "r"][..],
        ),
        ("cap remote remove", &["w", "--if-match", "r"][..]),
        ("cap remote validate", &["w", "--file", "-"][..]),
        ("config reload", &[][..]),
        ("config show", &[][..]),
    ] {
        let mut argv = vec!["mcp-gateway"];
        argv.extend(leaf.split(' '));
        argv.extend_from_slice(args);
        argv.extend_from_slice(&["--gateway", "http://127.0.0.1:9"]);
        let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{leaf}: {e}"));
        let Route::Remote(call, _) = route(cli.command.as_ref()) else {
            panic!("{leaf}: must go to the gateway");
        };
        if call.after == After::Passthrough {
            marked.push(leaf);
        }
    }
    let mut want = PASSTHROUGH.to_vec();
    want.sort_unstable();
    marked.sort_unstable();
    assert_eq!(marked, want, "the leaves whose route marks Passthrough");
}
