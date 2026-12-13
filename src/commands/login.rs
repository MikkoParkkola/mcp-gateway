// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway login --with-token`: read a key from standard input, probe the
//! gateway once with exactly that key, and store it only when accepted.
//!
//! The key comes from standard input alone, and the probe sends that key and
//! nothing else, so no other credential source takes part in a login.

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mcp_gateway::cli::login::LoginArgs;

use super::auth_status::{Probed, mask, probe_key};
use super::cli_exit::saved_login::{PROFILE, profile_root, reason};
use super::cli_exit::{CliError, CliExit, CliOutcome, StdoutRule, emit};
use super::dashboard_link::{dashboard_link_base, origin_only};
use crate::cli::credential::{Backend, CredentialError, PreviousKey, login, read_profile, resolve_backend};
use crate::config::SecretStoreChoice;
use crate::secret_store::{StoreError, StoreKind};
use crate::wiped_bytes::{ReadFault, WipedBytes};

/// Said when standard input is a terminal.
pub(crate) const TERMINAL_REFUSAL: &str =
    "Standard input is a terminal. Redirect the key from a file, or pipe it from a password manager.";

/// Said when the previous key could not be removed after a re-login.
pub(crate) const PREVIOUS_KEY_WARNING: &str =
    "The old stored key could not be removed; the next login or logout removes it.";

/// The longest key taken, in bytes; the store's own bound.
const MAX_KEY: usize = crate::cli::credential::MAX_BYTES;

/// How long a login waits for the profile's lock.
const LOCK_WAIT: Duration = Duration::from_secs(10);

fn usage(what: &str, how: &str) -> CliError {
    CliError::new(CliExit::Usage, what, how)
}

/// The key on `stdin`: at most [`MAX_KEY`] bytes, one trailing line end
/// removed and nothing else, refused when blank or holding a control character.
/// Nothing is read from a terminal, and no more than one byte past the bound.
fn read_key(stdin: &mut dyn Read, is_terminal: bool) -> Result<WipedBytes, CliError> {
    if is_terminal {
        return Err(usage(TERMINAL_REFUSAL, "Then run login again."));
    }
    // At most one byte past the bound is read, and every buffer is wiped when it is left.
    let raw = match WipedBytes::read(stdin, None, Some(MAX_KEY as u64)) {
        Ok(raw) => raw,
        Err(ReadFault::OverLimit(_)) => {
            return Err(usage("The key is longer than 4096 bytes.", "Check that the right file or pipe is connected."));
        }
        Err(ReadFault::Io(_)) => {
            return Err(usage("The key could not be read from standard input.", "Check the file or pipe, then retry."));
        }
    };
    let bytes = raw.expose_bytes();
    let bytes = bytes.strip_suffix(b"\n").map_or(bytes, |rest| rest.strip_suffix(b"\r").unwrap_or(rest));
    let key = match std::str::from_utf8(bytes) {
        Ok(key) if !key.trim().is_empty() && !key.chars().any(char::is_control) => key,
        _ => {
            return Err(usage(
                "The key is empty, or holds a line break or another control character.",
                "Supply one key and nothing else on standard input.",
            ));
        }
    };
    Ok(WipedBytes::new(key.as_bytes().to_vec()))
}

/// The store a login saves to: the one a saved profile already names, else the
/// keychain when it answers, else files. A keychain profile with no keychain is
/// unavailable, never a reason to fall back to files.
fn choose_backend<'a>(
    root: &'a Path,
    keychain: Option<Backend<'a>>,
) -> Result<Backend<'a>, CredentialError> {
    let pinned = read_profile(root, PROFILE)?.map(|profile| profile.backend);
    let os = match keychain {
        Some(Backend::Keychain { store, .. }) => Some(store),
        _ => None,
    };
    let resolved = resolve_backend(SecretStoreChoice::Auto, pinned, os).map_err(CredentialError::Store)?;
    match (resolved.kind, keychain) {
        (StoreKind::Keychain, Some(chain)) => Ok(chain),
        (StoreKind::Keychain, None) => Err(CredentialError::Store(StoreError::Unavailable(
            "no keychain is available to save the key in".to_owned(),
        ))),
        (StoreKind::Files, _) => Ok(Backend::Files { root }),
    }
}

/// What an accepted login prints and exits with: the profile, the gateway and
/// the masked key on stdout, and the warning on stderr when the previous key
/// could not be deleted.
pub(crate) fn accepted_outcome(origin: &str, key: &str, previous: PreviousKey) -> CliOutcome {
    let stdout = format!("Saved login {PROFILE} for {origin}: key {}.\n", mask(key));
    let note = if previous == PreviousKey::Left { PREVIOUS_KEY_WARNING } else { "" };
    CliOutcome::success(stdout.into_bytes(), note, false, &[key], StdoutRule::RefuseToken)
}

/// A store failure as the error to print: an unavailable keychain is an
/// uncertain outcome (nothing changed, try again), anything else a local failure.
fn store_failure(error: &CredentialError) -> CliError {
    let unavailable = matches!(error, CredentialError::Store(StoreError::Unavailable(_)));
    let kind = if unavailable { CliExit::UncertainOutcome } else { CliExit::LocalFailure };
    CliError::new(
        kind,
        format!("The login could not be saved: {}.", reason(error)),
        "Run login again.",
    )
}

/// The login, step by step; an error is the refusal to print.
async fn attempt(
    args: LoginArgs,
    stdin: &mut dyn Read,
    is_terminal: bool,
    root: &Path,
    keychain: Option<Backend<'_>>,
) -> Result<CliOutcome, CliError> {
    if !args.with_token {
        return Err(usage(
            "login needs --with-token.",
            "Run: mcp-gateway login --with-token --url <origin> < key.txt",
        ));
    }
    let key = read_key(stdin, is_terminal)?;
    let key_text = std::str::from_utf8(key.expose_bytes()).unwrap_or_default();
    // The gateway is named by --url alone: no configuration is read, so a
    // guessed address never receives a key.
    let (base, tls) = dashboard_link_base(
        Some(args.url),
        args.tls,
        || Err("login reads no configuration".to_owned()),
        None,
        None,
    )
    .map_err(|message| usage(&message, "Check the --url value, then retry."))?;
    let origin = origin_only(&base)?.origin().ascii_serialization();
    match probe_key(&origin, &tls, key_text).await? {
        Probed::Accepted => {}
        Probed::Rejected(why) => {
            return Err(CliError::new(
                CliExit::AuthRefused,
                format!("The key was not saved: {why}."),
                "Check the key, then retry.",
            ));
        }
        Probed::Unchecked(why) => {
            return Err(CliError::new(
                CliExit::UncertainOutcome,
                format!("The key was not saved: it could not be checked ({why})."),
                "Retry when the gateway answers.",
            ));
        }
    }
    let backend = choose_backend(root, keychain).map_err(|error| store_failure(&error))?;
    let deadline = Instant::now() + LOCK_WAIT;
    let (_, previous) = login(root, backend, PROFILE, &origin, key.expose_bytes(), deadline)
        .map_err(|error| store_failure(&error))?;
    Ok(accepted_outcome(&origin, key_text, previous))
}

/// The login with its input and where profiles live, as an outcome to print.
pub(crate) async fn run_login_with(
    args: LoginArgs,
    stdin: &mut dyn Read,
    is_terminal: bool,
    root: &Path,
    keychain: Option<Backend<'_>>,
) -> CliOutcome {
    match attempt(args, stdin, is_terminal, root, keychain).await {
        Ok(outcome) => outcome,
        Err(error) => error.outcome(false, &[]),
    }
}

/// `mcp-gateway login`.
pub(crate) async fn run_login_command(args: LoginArgs) -> ExitCode {
    let store = crate::config::keychain::os_secret_store();
    let reader = crate::config::keychain::KeychainReader::default();
    let keychain = store.as_deref().map(|store| Backend::Keychain {
        store,
        read: reader.get(),
    });
    let mut stdin = std::io::stdin();
    let is_terminal = std::io::IsTerminal::is_terminal(&stdin);
    let outcome = match profile_root() {
        Some(root) => run_login_with(args, &mut stdin, is_terminal, &root, keychain).await,
        None => CliError::new(
            CliExit::LocalFailure,
            "No home folder was found to save the login in.",
            "Set HOME, then retry.",
        )
        .outcome(false, &[]),
    };
    emit(&outcome, false, &[])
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
