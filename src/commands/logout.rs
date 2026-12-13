// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway logout`: remove the saved login from this machine. It sends no request to any gateway.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use super::cli_exit::saved_login::{PROFILE, profile_root, reason};
use super::cli_exit::{CliError, CliExit, CliOutcome, StdoutRule, emit};
use crate::cli::credential::{Backend, CredentialError, Logged, logout};
use crate::secret_store::StoreError;

/// Said after a logout that removed a profile.
pub(crate) const KEY_STILL_ON_GATEWAY: &str =
    "The key still exists on the gateway; an admin revokes it there.";

/// Said when `MCP_GATEWAY_TOKEN` is set.
pub(crate) const ONLY_STORED_PROFILE: &str =
    "MCP_GATEWAY_TOKEN is set; logout touched only the stored profile.";

/// Said when no profile is stored.
pub(crate) const NO_STORED_PROFILE: &str = "There is no stored login to remove.";

/// How long a logout waits for the profile's lock.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// The lines logout prints, after removing the stored profile under `root`.
pub(crate) fn logout_lines(
    root: &Path,
    keychain: Option<Backend<'_>>,
    env_selected: bool,
) -> Result<Vec<&'static str>, CliError> {
    match logout(root, keychain, PROFILE, Instant::now() + LOCK_WAIT) {
        Ok(Logged::Removed) if env_selected => Ok(vec![KEY_STILL_ON_GATEWAY, ONLY_STORED_PROFILE]),
        Ok(Logged::Removed) => Ok(vec![KEY_STILL_ON_GATEWAY]),
        Ok(Logged::NoProfile) => Ok(vec![NO_STORED_PROFILE]),
        Err(error) => {
            let unavailable = matches!(error, CredentialError::Store(StoreError::Unavailable(_)));
            Err(CliError::new(
                if unavailable {
                    CliExit::UncertainOutcome
                } else {
                    CliExit::LocalFailure
                },
                format!("The saved login could not be removed: {}.", reason(&error)),
                "Run logout again to finish removing the saved login.",
            ))
        }
    }
}

/// Whether `MCP_GATEWAY_TOKEN`, as set, selects the credential: a blank value
/// selects nothing, and never blocks a logout.
pub(crate) fn env_token_selected(value: Option<&str>) -> bool {
    value.is_some_and(|token| !token.trim().is_empty())
}

/// `mcp-gateway logout`.
pub(crate) fn run_logout_command() -> ExitCode {
    let store = crate::config::keychain::os_secret_store();
    let reader = crate::config::keychain::KeychainReader::default();
    let keychain = store.as_deref().map(|store| Backend::Keychain {
        store,
        read: reader.get(),
    });
    let env = std::env::var(super::dashboard_link::TOKEN_ENV).ok();
    let lines = match profile_root() {
        Some(root) => logout_lines(&root, keychain, env_token_selected(env.as_deref())),
        None => Ok(vec![NO_STORED_PROFILE]),
    };
    // An error text may name a path; the token is never printed, even there.
    let secrets: Vec<&str> = env
        .as_deref()
        .filter(|token| env_token_selected(Some(token)))
        .into_iter()
        .collect();
    let outcome = match lines {
        Ok(lines) => {
            let stdout = lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>();
            CliOutcome::success(
                stdout.into_bytes(),
                "",
                false,
                &secrets,
                StdoutRule::RefuseToken,
            )
        }
        Err(error) => error.outcome(false, &secrets),
    };
    emit(&outcome, false, &secrets)
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "logout_tests.rs"]
mod tests;
