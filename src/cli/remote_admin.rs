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
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Start a server once on a running gateway to list its tools, before adding it
    #[command(
        after_help = "Examples:\n  mcp-gateway backends preview tavily --url https://mcp.example.com/\n"
    )]
    Preview {
        /// Backend name
        name: String,
        /// Stdio command to start (run only inside the gateway's preview sandbox)
        #[arg(long)]
        command: Option<String>,
        /// HTTP URL of the server
        #[arg(long)]
        url: Option<String>,
        /// Description of the backend
        #[arg(long)]
        description: Option<String>,
        /// Run the preview without asking, after the gateway describes it
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Reset a backend's breaker and rebuild its transport on a running gateway
    #[command(after_help = "Examples:\n  mcp-gateway backends revive tavily\n")]
    Revive {
        /// Backend name
        name: String,
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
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
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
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
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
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
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// `mcp-gateway cap remote ...`: a running gateway's capabilities, edited as
/// the web UI edits them.
#[derive(Subcommand, Debug)]
pub(crate) enum CapRemoteCommand {
    /// List a running gateway's capabilities
    #[command(after_help = "Examples:\n  mcp-gateway cap remote list\n")]
    List {
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Print one capability's YAML and its revision
    #[command(after_help = "Examples:\n  mcp-gateway cap remote show weather\n")]
    Show {
        /// Capability name
        name: String,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Create a capability from YAML
    #[command(
        after_help = "The YAML is sent as written; this is not a secret import. Name credentials by reference, not by value.\n\nExamples:\n  mcp-gateway cap remote create weather --file weather.yaml\n"
    )]
    Create {
        /// Capability name
        name: String,
        /// Capability YAML to send; `-` reads standard input
        #[arg(long, value_name = "FILE")]
        file: String,
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Replace a capability's YAML, against the revision `cap remote show` printed
    #[command(
        after_help = "The YAML is sent as written; this is not a secret import. Name credentials by reference, not by value.\n\nExamples:\n  mcp-gateway cap remote update weather --file weather.yaml --if-match REVISION\n"
    )]
    Update {
        /// Capability name
        name: String,
        /// Capability YAML to send; `-` reads standard input
        #[arg(long, value_name = "FILE")]
        file: String,
        /// The revision `cap remote show` printed, unchanged
        #[arg(long, value_name = "REVISION")]
        if_match: String,
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Remove a capability, against the revision `cap remote show` printed
    #[command(
        after_help = "Examples:\n  mcp-gateway cap remote remove weather --if-match REVISION\n"
    )]
    Remove {
        /// Capability name
        name: String,
        /// The revision `cap remote show` printed, unchanged
        #[arg(long, value_name = "REVISION")]
        if_match: String,
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Check capability YAML on a running gateway without saving it
    #[command(
        after_help = "Examples:\n  mcp-gateway cap remote validate weather --file weather.yaml\n"
    )]
    Validate {
        /// Capability name
        name: String,
        /// Capability YAML to send; `-` reads standard input
        #[arg(long, value_name = "FILE")]
        file: String,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// `mcp-gateway undo ...`
#[derive(Subcommand, Debug)]
pub(crate) enum UndoCommand {
    /// List the writes a running gateway still keeps, and whether each can be undone
    #[command(after_help = "Examples:\n  mcp-gateway undo list\n")]
    List {
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Check an undo against the products and change nothing
    #[command(after_help = "Examples:\n  mcp-gateway undo plan --session s-0123456789ab\n")]
    Plan {
        /// What to undo.
        #[command(flatten)]
        what: UndoWhat,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Undo one call, one session, or everything one agent did
    #[command(
        after_help = "One write that cannot be undone means none is, unless --leave-rest is given.\n\nExamples:\n  mcp-gateway undo run --call 1a2b3c4d-7\n  mcp-gateway undo run --agent research-bot --leave-rest\n"
    )]
    Run {
        /// What to undo.
        #[command(flatten)]
        what: UndoWhat,
        /// Undo what can be undone and leave the rest as it is
        #[arg(long)]
        leave_rest: bool,
        /// Send to the saved login's gateway without asking
        #[arg(long)]
        yes: bool,
        /// Where to send the request.
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

/// The writes an undo is about: exactly one of the four.
#[derive(clap::Args, Debug, Clone)]
pub(crate) struct UndoWhat {
    /// One write, by the id `undo list` shows
    #[arg(long, value_name = "ID", required_unless_present_any = ["session", "agent", "mine"])]
    pub(crate) call: Option<String>,
    /// Every write of one session, by the name `undo list` shows
    #[arg(long, value_name = "NAME", conflicts_with = "call")]
    pub(crate) session: Option<String>,
    /// Every write of one caller or agent, by name
    #[arg(long, value_name = "NAME", conflicts_with_all = ["call", "session"])]
    pub(crate) agent: Option<String>,
    /// Every write made with the credential that asks
    #[arg(long, conflicts_with_all = ["call", "session", "agent"])]
    pub(crate) mine: bool,
    /// Also try a way back that has never been tried
    #[arg(long)]
    pub(crate) try_unproven: bool,
}

/// `cap remote --help`'s examples, one per common read and check.
pub(super) const CAP_REMOTE_EXAMPLES: &str = "Examples:\n  mcp-gateway cap remote list\n  \
     mcp-gateway cap remote show weather\n  \
     mcp-gateway cap remote validate weather --file weather.yaml\n";
