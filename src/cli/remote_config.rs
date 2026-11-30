// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of the config commands' remote form: the destination add,
//! remove, list and get take, and the typed commands that exist only against a
//! running gateway (`backends update`, `backends revive`, `discovery adopt`).

use std::path::PathBuf;

/// Where a config command goes instead of the local file. Unlike the remote
/// commands' destination it has no `--url` or `-u` spelling: `add` and
/// `backends update` have their own `--url`, the backend's address.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct ConfigDestination {
    /// The gateway to change, as a base URL. Without it (and without
    /// `MCP_GATEWAY_URL`) the command works on the local config file.
    #[arg(
        id = "config_gateway",
        long = "gateway",
        env = "MCP_GATEWAY_URL",
        value_name = "URL"
    )]
    pub gateway: Option<String>,
    /// Work on the local config file even when `MCP_GATEWAY_URL` is set.
    #[arg(long, hide = true)]
    pub local: bool,
}

/// `mcp-gateway backends ...`: one backend on a running gateway.
#[derive(clap::Subcommand, Debug, Clone)]
pub enum BackendsCommand {
    /// Change one backend on a running gateway; only the fields given are sent
    Update {
        /// The backend to change
        name: String,
        /// A new stdio command
        #[arg(long, conflicts_with = "url")]
        command: Option<String>,
        /// A new HTTP address
        #[arg(long)]
        url: Option<String>,
        /// A new description
        #[arg(long)]
        description: Option<String>,
        /// An environment variable to set, by NAME (its value is read from this
        /// shell); merged with the backend's current ones. May be repeated
        #[arg(short = 'e', long = "env", value_name = "NAME")]
        env_vars: Vec<String>,
        /// A JSON object of variable names to values, from FILE or `-` for stdin
        #[arg(long = "env-file", value_name = "FILE")]
        env_file: Option<PathBuf>,
        /// Turn the backend on or off
        #[arg(long, value_name = "true|false", value_parser = clap::value_parser!(bool))]
        enabled: Option<bool>,
        /// Stop the backend after this many idle seconds; 0 means never stop
        #[arg(long, value_name = "SECONDS")]
        stop_when_idle_for_secs: Option<u64>,
        /// The tools agents may call, as a JSON array from FILE or `-`
        #[arg(long, value_name = "FILE", conflicts_with = "clear_allowed_tools")]
        allowed_tools_file: Option<PathBuf>,
        /// Allow every tool again (removes the list)
        #[arg(long)]
        clear_allowed_tools: bool,
        /// Where to send the change
        #[command(flatten)]
        destination: ConfigDestination,
    },
    /// Restart one backend's transport on a running gateway
    Revive {
        /// The backend to revive
        name: String,
        /// Where to send the request
        #[command(flatten)]
        destination: ConfigDestination,
    },
}

/// `mcp-gateway discovery ...`: servers a running gateway found.
#[derive(clap::Subcommand, Debug, Clone)]
pub enum DiscoveryCommand {
    /// Add one found server to the gateway's config, switched off
    Adopt {
        /// The find's id, as the discovery listing gives it
        find_id: String,
        /// The listing's revision the id came from
        #[arg(long)]
        revision: String,
        /// Where to send the request
        #[command(flatten)]
        destination: ConfigDestination,
    },
}
