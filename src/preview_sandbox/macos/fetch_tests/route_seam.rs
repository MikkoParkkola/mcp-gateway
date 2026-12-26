// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the web UI's route rows start on a Mac: the real launch and fetch,
//! with a registry on this machine. The Linux sandbox has its own twin.

use super::*;
use crate::preview_sandbox::fetch_registry::{Registry, script_package};

/// The one package that registry has.
const PACKAGE: &str = "mcp-cold";

/// What has to last until the route has answered: the registry, the bundle
/// that holds its CA, and this row's turn at the disk-image tool.
pub(crate) struct Cold {
    _registry: Registry,
    _bundle: tempfile::TempDir,
    _turn: std::sync::MutexGuard<'static, ()>,
}

/// The command as the user types it.
pub(crate) fn target() -> Target {
    Target {
        program: "npx".into(),
        args: vec![PACKAGE.into()],
    }
}

/// A preview of [`PACKAGE`], whose bin is `script`, fetched cold; `None`
/// where a Mac without the rows' parts may skip them.
#[expect(
    clippy::await_holding_lock,
    reason = "one real image at a time; the row's runtime runs nothing else"
)]
pub(crate) async fn start(script: &[u8]) -> Option<(Cold, Started)> {
    let gateway = given("PREVIEW_SANDBOX_GATEWAY_BIN")?;
    let user = given("MCP_GATEWAY_TEST_HOME_DIR")?;
    let npx = npxs().into_iter().next()?;
    let turn = real_tool_rows();
    let rig = Rig::new(gateway, &user).await;
    let registry = Registry::start(vec![script_package(PACKAGE, script)], "Mac route CA").await;
    let folder = tempfile::tempdir().expect("a folder");
    let bundle = folder.path().join("bundle.pem");
    std::fs::write(&bundle, &registry.ca_pem).expect("the bundle");
    let bundle = Some(bundle.into_os_string());
    let started = rig
        .start(&npx, &[PACKAGE], registry.port, bundle, host_scan)
        .await
        .unwrap_or_else(|e| panic!("{}: {e}", npx.display()));
    let cold = Cold {
        _registry: registry,
        _bundle: folder,
        _turn: turn,
    };
    Some((cold, started))
}
