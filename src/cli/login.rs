// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of `mcp-gateway login`: the key itself never comes from here.

use super::dashboard_link::DashboardLinkTls;

/// Arguments of `mcp-gateway login`.
#[derive(clap::Args, Debug, Clone)]
pub struct LoginArgs {
    /// The gateway the key is for, as an origin (scheme, host and port).
    #[arg(long, value_name = "ORIGIN")]
    pub url: String,
    /// Read the key from standard input (required)
    ///
    /// The key is read from a pipe or a redirected file, never from an argument.
    #[arg(long)]
    pub with_token: bool,
    /// TLS material to present and trust.
    #[command(flatten)]
    pub tls: DashboardLinkTls,
}
