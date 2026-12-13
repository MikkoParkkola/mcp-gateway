// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway logout`: remove the saved login from this machine. It sends no request to any gateway.

use std::path::Path;
use std::process::ExitCode;

use super::cli_exit::{CliError, CliExit};
use crate::cli::credential::Backend;

/// Said after a logout that removed a profile.
pub(crate) const KEY_STILL_ON_GATEWAY: &str =
    "The key still exists on the gateway; an admin revokes it there.";

/// Said when `MCP_GATEWAY_TOKEN` is set.
pub(crate) const ONLY_STORED_PROFILE: &str =
    "MCP_GATEWAY_TOKEN is set; logout touched only the stored profile.";

/// Said when no profile is stored.
pub(crate) const NO_STORED_PROFILE: &str = "There is no stored login to remove.";

/// The lines logout prints, after removing the stored profile under `root`.
pub(crate) fn logout_lines(
    root: &Path,
    keychain: Option<Backend<'_>>,
    env_selected: bool,
) -> Result<Vec<&'static str>, CliError> {
    let _ = (root, keychain, env_selected);
    Err(CliError::new(
        CliExit::LocalFailure,
        "logout is not built yet.",
        "Use a build that has it.",
    ))
}

/// Whether `MCP_GATEWAY_TOKEN`, as set, selects the credential: a blank value
/// selects nothing, and never blocks a logout.
pub(crate) fn env_token_selected(value: Option<&str>) -> bool {
    let _ = value;
    false
}

/// `mcp-gateway logout`.
pub(crate) fn run_logout_command() -> ExitCode {
    super::fail(
        CliExit::LocalFailure,
        "logout is not built yet.",
        "Use a build that has it.",
    )
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "logout_tests.rs"]
mod tests;
