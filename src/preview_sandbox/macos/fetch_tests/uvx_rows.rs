// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! FETCH.5 for `uvx`: a cold fetch, then an offline run, like the rows of
//! `npm_rows.rs`. Every uvx command is refused today (`UV_NOT_ENABLED`), so
//! the rows are ignored: they are the check to run when that refusal goes.
//!
//! `PREVIEW_ROWS_UVX` names the `uvx` file to use.

use super::npm_rows::server_info;
use super::*;
use crate::preview_sandbox::fetch_pypi;

/// An MCP server of one module. Its answer to `initialize` says whether it
/// could connect to the port in its first argument.
const SERVER: &str = r#"
import errno, json, socket, sys

def main():
    ask = json.loads(sys.stdin.readline())
    failed = socket.socket().connect_ex(("127.0.0.1", int(sys.argv[1])))
    network = errno.errorcode[failed] if failed else "open"
    info = {"name": "fake", "version": "1", "network": network}
    result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": info}
    print(json.dumps({"jsonrpc": "2.0", "id": ask["id"], "result": result}), flush=True)
    sys.stdin.read()
"#;

/// FETCH.5. Kills "the run keeps a way out": the server cannot connect even
/// to the proxy's own open port.
#[test]
#[ignore = "uvx previews are not enabled in this build; run when they are"]
fn a_cold_uvx_fetch_then_an_offline_run_answers() {
    let Some(uvx) = given("PREVIEW_ROWS_UVX") else {
        return;
    };
    on_rig(|rig| async move {
        let server = fetch_pypi::wheel(
            "mcp-fake",
            "mcp-fake",
            "mcp_fake",
            &[("mcp_fake/__init__.py", SERVER)],
            &[("mcp-fake", "mcp_fake:main")],
            &[],
        );
        let index = fetch_pypi::Index::start(vec![server], "macOS uvx rows CA").await;
        let folder = tempfile::tempdir().expect("a folder");
        let bundle = folder.path().join("bundle.pem");
        std::fs::write(&bundle, &index.ca_pem).expect("the bundle");
        let port = rig.front.port().to_string();
        let args = ["mcp-fake", port.as_str()];
        let bundle = Some(bundle.into_os_string());
        let started = rig.start(&uvx, &args, index.port, bundle, host_scan).await;
        let mut started = started.unwrap_or_else(|e| panic!("{e}; {:?}", index.requests()));
        let network = &started.isolation.network;
        let fetch = network.fetch.as_deref().unwrap_or_default();
        assert!(fetch.contains("pypi.org:443"), "{fetch}");
        assert_eq!(network.run, "none");
        let server = server_info(&mut started).await;
        assert_eq!(server["network"], "EPERM", "{server}");
        clean(started.preview).await;
    });
}

/// The same with nothing of the test's in it: a published MCP server from the
/// public index, through the product's own start.
#[test]
#[ignore = "uvx previews are not enabled in this build, and it reaches the public PyPI"]
fn a_published_uvx_server_is_fetched_and_answers_offline() {
    let Some(uvx) = given("PREVIEW_ROWS_UVX") else {
        return;
    };
    on_rig(|rig| async move {
        let target = Target {
            program: uvx,
            args: vec!["mcp-server-time".into(), "--local-timezone=UTC".into()],
        };
        let order = Order::new(Instant::now() + DEADLINE, None);
        let started = start(rig.gateway.clone(), target, Vec::new(), order).await;
        let mut started = started.unwrap_or_else(|failed| panic!("{}", failed.refusal));
        let server = server_info(&mut started).await;
        assert!(server["name"].is_string(), "{server}");
        clean(started.preview).await;
    });
}
