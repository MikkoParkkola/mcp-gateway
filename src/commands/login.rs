// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway login --with-token`: read a key from standard input, probe the
//! gateway once with exactly that key, and store it only when accepted.
//!
//! RED STUB: the rows compile against this and fail on their assertions.

use std::io::Read;
use std::path::Path;

use mcp_gateway::cli::login::LoginArgs;

use super::cli_exit::{CliError, CliExit, CliOutcome};
use crate::cli::credential::{Backend, PreviousKey};

/// Said when standard input is a terminal.
pub(crate) const TERMINAL_REFUSAL: &str =
    "Standard input is a terminal. Redirect the key from a file, or pipe it from a password manager.";

/// Said when the previous key could not be removed after a re-login.
pub(crate) const PREVIOUS_KEY_WARNING: &str =
    "The old stored key could not be removed; the next login or logout removes it.";

/// The login, given its input and where profiles live.
pub(crate) async fn run_login_with(
    _args: LoginArgs,
    _stdin: &mut dyn Read,
    _is_terminal: bool,
    _root: &Path,
    _keychain: Option<Backend<'_>>,
) -> CliOutcome {
    CliError::new(CliExit::LocalFailure, "login is not built yet.", "").outcome(false, &[])
}

/// `mcp-gateway login`.
pub(crate) async fn run_login_command(_args: LoginArgs) -> std::process::ExitCode {
    std::process::ExitCode::from(CliExit::LocalFailure.code())
}

/// What an accepted login prints and exits with.
pub(crate) fn accepted_outcome(_origin: &str, _key: &str, _previous: PreviousKey) -> CliOutcome {
    CliError::new(CliExit::LocalFailure, "login is not built yet.", "").outcome(false, &[])
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "login_warning_tests.rs"]
mod warning_tests;

#[cfg(tp2)]
#[cfg(test)]
#[path = "login_input_tests.rs"]
mod input_tests;

#[cfg(tp2)]
#[cfg(test)]
#[path = "login_probe_tests.rs"]
mod probe_tests;
