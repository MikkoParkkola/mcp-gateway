// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A 401 names the fix that matches where the credential came from: a saved
//! login the gateway rejects names `mcp-gateway login --gateway <url>`, and a
//! `MCP_GATEWAY_TOKEN` it rejects keeps naming the variable. Each row checks
//! the exact remedy line.

use std::sync::Arc;

use clap::Parser as _;
use mcp_gateway::cli::{
    Cli, Command,
    api::{ApiArgs, ApiMethod},
    dashboard_link::{DashboardLinkTls, GatewayArg},
};

use super::CliOutcome;
use super::saved_login::Installed;
use super::saved_login::fixture::{echoing, files_profile, private_dir};
use crate::commands::api::{ApiRequest, run_api_with};
use crate::commands::dashboard_link::{AdminResponse, LinkTls, TOKEN_ENV, TokenError};
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::wiped_bytes::WipedBytes;

/// Nothing listens here: the api rows answer from a closure.
const BASE: &str = "http://127.0.0.1:1";
const OTHER: &str = "http://127.0.0.1:2";
/// The key a login saved, and the one the environment holds.
const LOGIN_KEY: &str = "login-key-5d1e0a";
const ENV_KEY: &str = "environment-key-04bb7c";
const EXPIRED: &str = r#"{"message":"token expired"}"#;

/// A keychain no row may touch: every saved key here sits in files.
struct Untouched;

impl KeychainRead for Untouched {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        panic!("unexpected keychain read of {name}")
    }
}

/// The remedy for a saved key the gateway rejected, at `base`.
fn login_line(base: &str) -> String {
    format!(
        "The saved key may be revoked or expired. Run `mcp-gateway login --with-token --gateway '{base}' < key.txt` with a new key, then retry."
    )
}

/// The remedy for a token that came from the environment, at `base`.
fn env_line(base: &str) -> String {
    format!("Set MCP_GATEWAY_TOKEN to a valid token for {base}, then retry.")
}

/// Whether `line` is a whole line of the printed error.
fn prints(out: &CliOutcome, line: &str) -> bool {
    out.stderr().lines().any(|printed| printed == line)
}

/// `api GET /ui/api/status` at `base` with `env` as the token variable, the
/// gateway answering 401 with `body`.
async fn api(base: &str, env: Option<&str>, body: &str) -> CliOutcome {
    let args = ApiArgs {
        tls: DashboardLinkTls::default(),
        gateway: GatewayArg::default(),
        json: false,
        limit: None,
        if_match: None,
        data: None,
        path: "/ui/api/status".to_owned(),
        method: ApiMethod::Get,
    };
    let body = body.as_bytes().to_vec();
    let variables = move |name: &str| {
        if name == TOKEN_ENV {
            env.map(str::to_owned)
        } else {
            None
        }
    };
    let answer = |_: ApiRequest| async move {
        Ok(AdminResponse {
            status: reqwest::StatusCode::UNAUTHORIZED,
            headers: reqwest::header::HeaderMap::new(),
            body,
        })
    };
    run_api_with(
        &args,
        base,
        &LinkTls::default(),
        variables,
        || Ok(Vec::new()),
        answer,
    )
    .await
}

/// A saved login for `origin`, installed until both returned values drop.
fn saved_for(origin: &str) -> (impl Sized, Installed) {
    let dir = private_dir();
    files_profile(dir.path(), origin, LOGIN_KEY.as_bytes());
    let installed = Installed::new(dir.path().to_path_buf(), Arc::new(Untouched));
    (dir, installed)
}

/// A shell reads `[` in an IPv6 origin as a glob, so the command names it quoted.
#[test]
fn the_login_hint_quotes_an_ipv6_origin() {
    let hint = super::token_remedy("http://[::1]:8080", super::CredentialSource::Saved);
    assert!(
        hint.contains("--with-token --gateway 'http://[::1]:8080' < key.txt`"),
        "{hint}"
    );
}

#[tokio::test]
async fn a_rejected_saved_key_names_login() {
    let _saved = saved_for(BASE);
    for body in ["{}", EXPIRED] {
        let out = api(BASE, None, body).await;
        let shown = out.stderr();
        assert_eq!(out.exit().code(), 3, "{body}: {shown}");
        assert!(prints(&out, &login_line(BASE)), "{body}: {shown}");
        assert!(!shown.contains("MCP_GATEWAY_TOKEN"), "{body}: {shown}");
        assert!(!shown.contains(LOGIN_KEY), "{body}: {shown}");
    }
}

#[tokio::test]
async fn a_rejected_env_token_keeps_naming_the_variable() {
    let _saved = saved_for(OTHER);
    for body in ["{}", EXPIRED] {
        let out = api(BASE, Some(ENV_KEY), body).await;
        let shown = out.stderr();
        assert_eq!(out.exit().code(), 3, "{body}: {shown}");
        assert!(prints(&out, &env_line(BASE)), "{body}: {shown}");
        assert!(!shown.contains("mcp-gateway login"), "{body}: {shown}");
    }
}

/// A set token wins over a saved login for the same gateway, so the remedy is the variable's.
#[tokio::test]
async fn a_set_token_over_a_saved_login_still_names_the_variable() {
    let _saved = saved_for(BASE);
    let out = api(BASE, Some(ENV_KEY), "{}").await;
    let shown = out.stderr();
    assert_eq!(out.exit().code(), 3, "{shown}");
    assert!(prints(&out, &env_line(BASE)), "{shown}");
    assert!(!shown.contains("mcp-gateway login"), "{shown}");
}

/// `dashboard-link --gateway <base>` with `token`.
async fn link(base: &str, token: Result<String, TokenError>) -> CliOutcome {
    let Some(Command::DashboardLink(args)) =
        Cli::try_parse_from(["mcp-gateway", "dashboard-link", "--gateway", base])
            .expect("the arguments parse")
            .command
    else {
        panic!("not dashboard-link")
    };
    crate::commands::dashboard_link::dashboard_link_outcome(
        args,
        || Ok(mcp_gateway::config::Config::default()),
        None,
        None,
        token,
    )
    .await
}

#[tokio::test]
async fn dashboard_link_names_login_for_a_rejected_saved_key() {
    let (base, _seen, server) = echoing(401).await;
    let _saved = saved_for(&base);
    let out = link(&base, Err(TokenError::Missing)).await;
    server.abort();
    let shown = out.stderr();
    assert_eq!(out.exit().code(), 3, "{shown}");
    assert!(prints(&out, &login_line(&base)), "{shown}");
    assert!(!shown.contains(LOGIN_KEY), "{shown}");
}

#[tokio::test]
async fn dashboard_link_keeps_the_variable_for_a_rejected_env_token() {
    let (base, _seen, server) = echoing(401).await;
    let _saved = saved_for(OTHER);
    let out = link(&base, Ok(ENV_KEY.to_owned())).await;
    server.abort();
    let shown = out.stderr();
    assert_eq!(out.exit().code(), 3, "{shown}");
    assert!(prints(&out, &env_line(&base)), "{shown}");
}
