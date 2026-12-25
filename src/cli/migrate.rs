// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Arguments of `mcp-gateway migrate`.

use std::path::PathBuf;

use super::output::OutputFormat;

/// The gateways a move can start from, as typed.
const FROM: [&str; 8] = [
    "docker",
    "metamcp",
    "contextforge",
    "litellm",
    "agentgateway",
    "obot",
    "kong",
    "portkey",
];

/// Arguments of `mcp-gateway migrate`.
#[derive(clap::Args, Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a switch a person types"
)]
pub struct MigrateArgs {
    /// The gateway to move from
    #[arg(value_parser = clap::builder::PossibleValuesParser::new(FROM), required_unless_present = "undo")]
    pub from: Option<String>,

    /// Its files, or folders that hold them (.yaml, .yml, .json, .sql); only read, never changed
    #[arg(required_unless_present = "undo", value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// A file of NAME=value lines the old gateway reads
    ///
    /// Servers and keys that need these variables can then be switched on: the file is named under `env_files` in
    /// the config, and its values are neither shown nor copied.
    #[arg(long = "dotenv", value_name = "FILE")]
    pub env_file: Option<PathBuf>,

    /// Address of the identity provider people sign in with
    ///
    /// For people the old files know only by address or group.
    #[arg(long, requires = "audience", value_name = "URL")]
    pub issuer: Option<String>,

    /// The audience its tokens are made for
    #[arg(long, requires = "issuer")]
    pub audience: Option<String>,

    /// Let keys that already reach every server here reach the moved ones too
    #[arg(long)]
    pub existing_keys_too: bool,

    /// Show what would change without writing anything
    #[arg(long, conflicts_with = "undo")]
    pub dry_run: bool,

    /// Write without asking; needed when stdin is not a terminal
    #[arg(long)]
    pub yes: bool,

    /// Take back the last move: the config gets its earlier bytes again
    #[arg(long, conflicts_with_all = ["from", "paths", "env_file", "issuer", "existing_keys_too", "compare"])]
    pub undo: bool,

    /// Ask the old gateway at this address and this one the same questions, and write nothing
    ///
    /// Compares the tools each person named with --as is offered, and the answers of tools both call read-only
    /// that need no arguments. No other tool is called.
    #[arg(long, value_name = "URL", conflicts_with_all = ["dry_run", "yes"])]
    pub compare: Option<String>,

    /// With --compare: the address of this gateway
    #[arg(
        long,
        value_name = "URL",
        requires = "compare",
        default_value = "http://127.0.0.1:39400/mcp"
    )]
    pub with: String,

    /// With --compare: whom to ask as, and the variable that holds their key
    ///
    /// `NAME=VARIABLE`, or `NAME=OLD_VARIABLE,NEW_VARIABLE` when their key here is another one. Repeat for each person.
    #[arg(long = "as", value_name = "NAME=VARIABLE", requires = "compare")]
    pub people: Vec<String>,

    /// Output format
    #[arg(short, long, default_value = "table", value_enum)]
    pub format: OutputFormat,
}
