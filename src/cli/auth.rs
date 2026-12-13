// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of `mcp-gateway auth`.

use super::dashboard_link::{DashboardLinkTls, GatewayArg};

/// What `mcp-gateway auth` does.
#[derive(clap::Subcommand, Debug, Clone)]
pub enum AuthCommand {
    /// Ask the gateway whether it accepts the key this CLI would send; reads `MCP_GATEWAY_TOKEN`.
    #[command(after_help = "Examples:\n  mcp-gateway auth status\n")]
    Status(AuthStatusArgs),
}

/// Arguments of `mcp-gateway auth status`: the flags of `dashboard-link`.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct AuthStatusArgs {
    /// Where to send the request.
    #[command(flatten)]
    pub gateway: GatewayArg,
    /// TLS material to present and trust.
    #[command(flatten)]
    pub tls: DashboardLinkTls,
    /// Print one JSON document on stdout
    ///
    /// The document holds the verdict; an error before the probe is the shared JSON error on stderr.
    #[arg(long)]
    pub json: bool,
}
