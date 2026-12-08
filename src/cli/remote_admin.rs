// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of the administration commands that send the web UI's own
//! request to a running gateway: `backends`, `registry`, `discovery` and
//! `config`, and the remote form of `add`, `remove` and `list --available`.

use clap::Subcommand;

use super::dashboard_link::DashboardLinkTls;

/// Where an administration command sends its request.
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct RemoteArgs {
    /// The gateway to send to, as a base URL.
    ///
    /// Also `MCP_GATEWAY_URL`; the credential is `MCP_GATEWAY_TOKEN`. On
    /// `add`, `remove` and `list --available` it switches from the local
    /// config file to the gateway.
    // No `--url` alias, unlike the older remote commands: on `add` and
    // `backends update`, `--url` is the backend's own URL.
    #[arg(long = "gateway", env = "MCP_GATEWAY_URL", value_name = "URL")]
    pub(crate) gateway: Option<String>,
    /// TLS material to present and trust.
    #[command(flatten)]
    pub(crate) tls: DashboardLinkTls,
}

/// A field `backends update` can clear (send as `null`).
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnsetField {
    /// `allowed_tools`: the backend offers every tool again.
    AllowedTools,
}

/// Where `discovery` reads finds from.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoverySource {
    /// The servers the gateway's own host has in other MCP clients' configs.
    Gateway,
}

/// `mcp-gateway backends ...`
#[derive(Subcommand, Debug)]
pub(crate) enum BackendsCommand {
    /// Change a backend on a running gateway; only the fields given are sent
    #[command(after_help = "Examples:\n  mcp-gateway backends update tavily --enabled false\n")]
    Update {
        /// Backend name
        name: String,
        /// Replace the backend's stdio command
        #[arg(long)]
        command: Option<String>,
        /// HTTP URL for the server (streamable HTTP / SSE transport)
        #[arg(long)]
        url: Option<String>,
        /// Replace the backend's description
        #[arg(long)]
        description: Option<String>,
        /// Turn the backend on (`true`) or off (`false`)
        #[arg(long, value_name = "BOOL")]
        enabled: Option<bool>,
        /// Seconds of idleness after which the gateway stops it; `0` never stops it
        #[arg(long, value_name = "SECONDS")]
        stop_when_idle_for_secs: Option<u64>,
        /// The only tools the backend offers, comma-separated
        #[arg(
            long,
            value_delimiter = ',',
            value_name = "TOOL",
            conflicts_with = "unset"
        )]
        allowed_tools: Option<Vec<String>>,
        /// Clear this field; may be repeated
        #[arg(long, value_enum, value_name = "FIELD")]
        unset: Vec<UnsetField>,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Reset a backend's breaker and rebuild its transport on a running gateway
    #[command(after_help = "Examples:\n  mcp-gateway backends revive tavily\n")]
    Revive {
        /// Backend name
        name: String,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// `mcp-gateway registry ...`
#[derive(Subcommand, Debug)]
pub(crate) enum RegistryCommand {
    /// Search a running gateway's built-in server library
    #[command(after_help = "Examples:\n  mcp-gateway registry search search\n")]
    Search {
        /// Keyword matched against name, description and category
        query: Option<String>,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// `mcp-gateway discovery ...`
#[derive(Subcommand, Debug)]
pub(crate) enum DiscoveryCommand {
    /// List the servers a running gateway found in other MCP clients' configs
    #[command(after_help = "Examples:\n  mcp-gateway discovery list --source gateway\n")]
    List {
        /// Where the finds come from
        #[arg(long, value_enum)]
        source: DiscoverySource,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Make one find a disabled backend, against the revision it was listed at
    #[command(
        after_help = "Examples:\n  mcp-gateway discovery adopt FIND_ID --source gateway --revision REVISION\n"
    )]
    Adopt {
        /// The find's id, as `discovery list` printed it
        find_id: String,
        /// Where the finds come from
        #[arg(long, value_enum)]
        source: DiscoverySource,
        /// The revision `discovery list` printed, unchanged
        #[arg(long)]
        revision: String,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// `mcp-gateway config ...`
#[derive(Subcommand, Debug)]
pub(crate) enum ConfigCommand {
    /// Print a running gateway's sanitized config snapshot (not gateway.yaml text)
    #[command(after_help = "Examples:\n  mcp-gateway config show\n")]
    Show {
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Reload a running gateway's config from its file
    #[command(after_help = "Examples:\n  mcp-gateway config reload\n")]
    Reload {
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}
