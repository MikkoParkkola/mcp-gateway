// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of `mcp-gateway login`: the key itself never comes from here.

use super::dashboard_link::{DashboardLinkTls, GatewayArg};

/// Arguments of `mcp-gateway login`.
#[derive(clap::Args, Debug, Clone)]
pub struct LoginArgs {
    /// The gateway the key is for: `--gateway` or `MCP_GATEWAY_URL`, never the address in the config.
    #[command(flatten)]
    pub gateway: GatewayArg,
    /// Read the key from standard input (required)
    ///
    /// The key is read from a pipe or a redirected file, never from an argument.
    #[arg(long)]
    pub with_token: bool,
    /// TLS material to present and trust.
    #[command(flatten)]
    pub tls: DashboardLinkTls,
}
