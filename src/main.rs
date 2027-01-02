// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MCP Gateway - Universal Model Context Protocol Gateway

mod allocator;
mod main_stack;
mod parse_errors;

use std::{ffi::OsString, process::ExitCode};

use clap::{CommandFactory as _, FromArgMatches as _, Parser as _};
use mcp_gateway::cli::{self, Cli};

use main_stack::on_main_stack;

fn main() -> ExitCode {
    // The preview sandbox's helpers run before the CLI parser, the main-stack
    // thread and any runtime: they change their own privileges, which must
    // happen while the process has one thread (ADR-027).
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    #[cfg(feature = "webui")]
    if let Some(code) = mcp_gateway::preview_sandbox::dispatch_helper(&args) {
        return code;
    }
    on_main_stack(move || {
        // Parsing needs the main stack, especially on Windows debug builds.
        let cli = parsed(&args).unwrap_or_else(|error| {
            let error = parse_errors::without_hidden_suggestions(&args, error);
            parse_errors::quiet_for_secret_commands(&args, error).exit()
        });
        cli::run(cli)
    })
}

/// The command line. The demo's surroundings change nothing, so for exactly
/// `demo` no argument takes its value from a variable.
fn parsed(args: &[OsString]) -> Result<Cli, clap::Error> {
    if !matches!(args, [_, command] if command == "demo") {
        return Cli::try_parse_from(args);
    }
    let command = Cli::command().mut_args(|arg| arg.env(None::<&'static str>));
    Cli::from_arg_matches(&command.try_get_matches_from(args)?)
}

#[cfg(test)]
#[path = "main_stack_tests.rs"]
mod main_stack_tests;
