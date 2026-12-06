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
        assert_ne!(
            code,
            std::process::ExitCode::SUCCESS,
            "{argv:?}: no gateway answered, so it cannot succeed"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read config"),
            CONFIG,
            "{argv:?}: the local config is unchanged"
        );
    }
}
