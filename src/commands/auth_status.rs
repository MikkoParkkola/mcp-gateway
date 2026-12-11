// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway auth status`: ask the gateway whether it accepts the key this CLI would send.
//!
//! Stub for the failing rows; the implementation follows in its own commit.

use std::process::ExitCode;

use mcp_gateway::cli::auth::AuthStatusArgs;

use super::cli_exit::{CliError, CliExit, CliOutcome, PipeClose, emit_to};
use super::dashboard_link::TokenError;

/// `mcp-gateway auth status`.
pub async fn run_auth_status_command(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
) -> ExitCode {
    let token = Err(TokenError::Missing);
    let exit = print_auth_status(
        args,
        load,
        port_override,
        host_override,
        token,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
    .await;
    ExitCode::from(exit.code())
}

/// `auth status` once its token is read, printed through the shared emitter.
pub(crate) async fn print_auth_status(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
    token: Result<String, TokenError>,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> CliExit {
    let secret = token.as_deref().unwrap_or_default().to_owned();
    let json = args.json;
    let out = status_outcome(args, load, port_override, host_override, token).await;
    emit_to(&out, json, &[&secret], PipeClose::ExitOk, stdout, stderr)
}

/// What `auth status` prints and exits with for `token`.
pub(crate) async fn status_outcome(
    args: AuthStatusArgs,
    _load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    _port_override: Option<u16>,
    _host_override: Option<&str>,
    _token: Result<String, TokenError>,
) -> CliOutcome {
    CliError::new(CliExit::LocalFailure, "not built yet", "Wait.").outcome(args.json, &[])
}
