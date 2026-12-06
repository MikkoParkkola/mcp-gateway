// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! With a gateway destination, `add` and `remove` leave the local config
//! file byte for byte as it was: dispatch never reaches the local writer.

use clap::Parser;

use super::dispatch;
use crate::cli::Cli;

const CONFIG: &str = "# kept comment\nbackends:\n  kept:\n    command: echo kept\n";

#[tokio::test]
async fn a_remote_add_or_remove_writes_nothing_locally() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    std::fs::write(&path, CONFIG).expect("write config");
    let config = path.to_str().expect("utf-8 path");
    for argv in [
        vec!["add", "fresh", "--gateway", "http://127.0.0.1:9", "--", "echo", "x"],
        vec!["remove", "kept", "--yes", "--gateway", "http://127.0.0.1:9"],
    ] {
        let mut full = vec!["mcp-gateway", "--config", config];
        full.extend_from_slice(&argv);
        let cli = Cli::try_parse_from(full).expect("parses");
        let code = dispatch(cli, crate::retire::RetireCell::default()).await;
        // The remote path's own exits: 3 with no MCP_GATEWAY_TOKEN (refused
        // before any request), 5 with one (nothing listens on port 9). A
        // local run would exit 0 and write, or 1. Both are allowed because
        // dispatch reads the token from the process environment, as api does,
        // with no credential seam; adding one would thread a test-only source
        // through production dispatch, and a parallel test must not set env.
        assert!(
            code == std::process::ExitCode::from(3) || code == std::process::ExitCode::from(5),
            "{argv:?}: must leave by the remote path, got {code:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read config"),
            CONFIG,
            "{argv:?}: the local config is unchanged"
        );
    }
}
