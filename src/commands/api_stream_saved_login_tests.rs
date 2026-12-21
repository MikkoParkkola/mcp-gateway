// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The saved login on `api`'s streamed path: the saved key is sent to the
//! gateway it was saved for, and neither the streamed output nor stderr
//! prints it, whether the gateway accepts or refuses it.

use std::io::Write;
use std::sync::{Arc, Mutex};

use mcp_gateway::cli::api::{ApiArgs, ApiMethod};
use mcp_gateway::cli::dashboard_link::DashboardLinkTls;

use super::super::super::cli_exit::saved_login::Installed;
use super::super::super::cli_exit::saved_login::fixture::{
    MARKER, echoing, files_profile, private_dir,
};
use super::super::super::dashboard_link::LinkTls;
use super::{Deadlines, run_streamed_with, send};
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::wiped_bytes::WipedBytes;

const SAVED: &str = "saved-profile-secret-7f3a";

/// The profile here is on files; a keychain read is a failure of the row.
struct NoKeys;

impl KeychainRead for NoKeys {
    fn read(&self, _name: &str) -> Result<WipedBytes, KeychainError> {
        panic!("a files profile read the keychain")
    }
}

/// What the streamed path printed.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn r8_stream_profile_secret_never_printed() {
    for status in [200, 401] {
        let (base, seen, server) = echoing(status).await;
        let dir = private_dir();
        files_profile(dir.path(), &base, SAVED.as_bytes());
        let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
        let printed = Printed::default();
        let args = ApiArgs {
            method: ApiMethod::Get,
            path: "/ui/api/stream".to_owned(),
            data: None,
            if_match: None,
            // The event stream refuses to start without a bound.
            limit: Some(1),
            json: false,
            gateway: mcp_gateway::cli::dashboard_link::GatewayArg::default(),
            tls: DashboardLinkTls::default(),
        };
        let out = run_streamed_with(
            &args,
            &base,
            &LinkTls::default(),
            |_| None,
            printed.clone(),
            &Deadlines::default(),
            send,
        )
        .await;
        server.abort();
        assert_eq!(*seen.lock().unwrap(), [SAVED], "{status}: {}", out.stderr());
        let streamed = String::from_utf8_lossy(&printed.0.lock().unwrap()).into_owned();
        assert!(!streamed.contains(SAVED), "{status} streamed: {streamed}");
        if status == 200 {
            // The record was streamed, with the saved key in it redacted.
            assert!(streamed.contains(MARKER), "nothing streamed: {streamed}");
        }
        let stdout = String::from_utf8_lossy(out.stdout()).into_owned();
        assert!(!stdout.contains(SAVED), "{status} stdout: {stdout}");
        assert!(
            !out.stderr().contains(SAVED),
            "{status} stderr: {}",
            out.stderr()
        );
    }
}

/// The printed error of a streamed `api GET` the gateway refuses with 401,
/// run with a saved login for that gateway and `env` as the token variable.
async fn refused_stream(env: Option<&str>) -> (String, String) {
    let (base, _seen, server) = echoing(401).await;
    let dir = private_dir();
    files_profile(dir.path(), &base, SAVED.as_bytes());
    let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
    let args = ApiArgs {
        tls: DashboardLinkTls::default(),
        gateway: mcp_gateway::cli::dashboard_link::GatewayArg::default(),
        json: false,
        limit: Some(1),
        if_match: None,
        data: None,
        path: "/ui/api/stream".to_owned(),
        method: ApiMethod::Get,
    };
    let out = run_streamed_with(
        &args,
        &base,
        &LinkTls::default(),
        |name| {
            (name == super::super::super::dashboard_link::TOKEN_ENV)
                .then(|| env.map(str::to_owned))
                .flatten()
        },
        std::io::sink(),
        &Deadlines::default(),
        send,
    )
    .await;
    server.abort();
    assert_eq!(out.exit().code(), 3, "{}", out.stderr());
    (base, out.stderr().to_owned())
}

#[tokio::test]
async fn a_rejected_saved_key_on_the_stream_names_login() {
    let (base, shown) = refused_stream(None).await;
    let fix = format!(
        "The saved key may be revoked or expired. Run `mcp-gateway login --with-token --gateway '{base}' < key.txt` with a new key, then retry."
    );
    assert!(shown.lines().any(|line| line == fix), "{shown}");
    assert!(!shown.contains("MCP_GATEWAY_TOKEN"), "{shown}");
}

#[tokio::test]
async fn a_rejected_env_token_on_the_stream_keeps_naming_the_variable() {
    let (base, shown) = refused_stream(Some("environment-key-04bb7c")).await;
    let fix = format!("Set MCP_GATEWAY_TOKEN to a valid token for {base}, then retry.");
    assert!(shown.lines().any(|line| line == fix), "{shown}");
    assert!(!shown.contains("mcp-gateway login"), "{shown}");
}
