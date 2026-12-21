// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! With a gateway destination, `add` and `remove` leave the local config
//! file byte for byte as it was: dispatch never reaches the local writer.

use clap::Parser;

use super::dispatch;
use crate::cli::Cli;

const CONFIG: &str = "# kept comment\nbackends:\n  kept:\n    command: echo kept\n";

/// Every variable a parse or a send reads from the runner's shell.
const SHELL: &[&str] = &[
    "MCP_GATEWAY_URL",
    "MCP_GATEWAY_TOKEN",
    "MCP_GATEWAY_CLIENT_CERT",
    "MCP_GATEWAY_CLIENT_KEY",
    "MCP_GATEWAY_CA_CERT",
];

/// Run in a child process with no credential in its environment, so the
/// remote path refuses with exit 3 before any request: no credential can
/// leave, and a local run (exit 0 with a write, or 1) cannot pass.
#[tokio::test]
async fn a_remote_add_or_remove_writes_nothing_locally() {
    if crate::test_home::isolate(
        "cli::entry::remote_tests::a_remote_add_or_remove_writes_nothing_locally",
        SHELL,
        &[],
    )
    .is_some()
    {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    std::fs::write(&path, CONFIG).expect("write config");
    let config = path.to_str().expect("utf-8 path");
    for argv in [
        vec![
            "add",
            "fresh",
            "--gateway",
            "http://127.0.0.1:9",
            "--",
            "echo",
            "x",
        ],
        vec!["remove", "kept", "--yes", "--gateway", "http://127.0.0.1:9"],
    ] {
        let mut full = vec!["mcp-gateway", "--config", config];
        full.extend_from_slice(&argv);
        let cli = Cli::try_parse_from(full).expect("parses");
        let code = dispatch(cli, crate::retire::RetireCell::default()).await;
        assert_eq!(
            code,
            std::process::ExitCode::from(3),
            "{argv:?}: refused for its missing credential, on the remote path"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read config"),
            CONFIG,
            "{argv:?}: the local config is unchanged"
        );
    }
}
