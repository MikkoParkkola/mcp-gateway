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
use super::cli_exit::saved_login::{PROFILE, profile_root, reason, stored_key_ok};
use super::cli_exit::{CliError, CliExit, CliOutcome, StdoutRule, emit};
use super::dashboard_link::{dashboard_link_base, origin_only};
use crate::cli::credential::{Backend, CredentialError, PreviousKey, login, select_backend};
use crate::secret_store::StoreError;
use crate::wiped_bytes::{ReadFault, WipedBytes};

/// Said when standard input is a terminal.
pub(crate) const TERMINAL_REFUSAL: &str = "Standard input is a terminal. Redirect the key from a file, or pipe it from a password manager.";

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

fn too_long() -> CliError {
    usage(
        "The key is longer than 4096 bytes.",
        "Check that the right file or pipe is connected.",
    )
}

/// The key on `stdin`: at most [`MAX_KEY`] bytes, one trailing line end
/// removed and nothing else, refused when blank or holding a control character.
/// Nothing is read from a terminal. At most [`MAX_KEY`] plus two bytes (room
/// for a CRLF) plus one overflow byte are read, never more.
fn read_key(stdin: &mut dyn Read, is_terminal: bool) -> Result<WipedBytes, CliError> {
    if is_terminal {
        return Err(usage(TERMINAL_REFUSAL, "Then run login again."));
    }
    // At most MAX_KEY bytes of key and a CRLF are read, and one byte past that to
    // see an overflow; every buffer is wiped when it is left.
    let raw = match WipedBytes::read(stdin, None, Some(MAX_KEY as u64 + 2)) {
        Ok(raw) => raw,
        Err(ReadFault::OverLimit(_)) => return Err(too_long()),
        Err(ReadFault::Io(_)) => {
            return Err(CliError::new(
                CliExit::LocalFailure,
                "The key could not be read from standard input.",
                "Check the file or pipe, then retry.",
            ));
        }
    };
    let bytes = raw.expose_bytes();
    let bytes = bytes
        .strip_suffix(b"\n")
        .map_or(bytes, |rest| rest.strip_suffix(b"\r").unwrap_or(rest));
    if bytes.len() > MAX_KEY {
        return Err(too_long());
    }
    let Ok(key) = std::str::from_utf8(bytes) else {
        return Err(usage(
            "The key is not valid UTF-8 text.",
            "Supply the key as text, one key and nothing else on standard input.",
        ));
    };
    // The saved-login reader's own check: a key it would refuse is never saved.
    if !stored_key_ok(key) {
        return Err(usage(
            "The key is empty, starts or ends with a space, or holds a control character.",
            "Supply one key and nothing else on standard input.",
        ));
    }
    Ok(WipedBytes::new(key.as_bytes().to_vec()))
}

/// What an accepted login prints and exits with: the profile, the gateway and
/// the masked key on stdout, and the warning on stderr when the previous key
/// could not be deleted.
pub(crate) fn accepted_outcome(origin: &str, key: &str, previous: PreviousKey) -> CliOutcome {
    let stdout = format!("Saved login {PROFILE} for {origin}: key {}.\n", mask(key));
    let note = if previous == PreviousKey::Left {
        PREVIOUS_KEY_WARNING
    } else {
        ""
    };
    CliOutcome::success(
        stdout.into_bytes(),
        note,
        false,
        &[key],
        StdoutRule::RefuseToken,
    )
}

/// A store failure as the error to print: an unavailable keychain is an
/// uncertain outcome (nothing changed, try again), anything else a local failure.
fn store_failure(error: &CredentialError) -> CliError {
    let unavailable = matches!(error, CredentialError::Store(StoreError::Unavailable(_)));
    let kind = if unavailable {
        CliExit::UncertainOutcome
    } else {
        CliExit::LocalFailure
    };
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
) -> Result<(CliOutcome, WipedBytes), CliError> {
    if !args.with_token {
        return Err(usage(
            "login needs --with-token.",
            "Run: mcp-gateway login --with-token --gateway <url> < key.txt",
        ));
    }
    // The gateway is named by --gateway or MCP_GATEWAY_URL alone: the config's
    // address is never used, so a guessed address never receives a key. It is
    // judged before the key is read, so a wrong value can be fixed without
    // asking the pipe for the key again.
    let Some(url) = args.gateway.url else {
        return Err(usage(
            "login needs the gateway: --gateway <url> or MCP_GATEWAY_URL.",
            "Name the gateway the key is for, then retry.",
        ));
    };
    let (base, tls) = dashboard_link_base(
        Some(url),
        args.tls,
        || Err("login reads no configuration".to_owned()),
        None,
        None,
    )
    .map_err(|message| usage(&message, "Check the --gateway value, then retry."))?;
    let origin = origin_only(&base)?.origin().ascii_serialization();
    let key = read_key(stdin, is_terminal)?;
    let key_text = std::str::from_utf8(key.expose_bytes()).unwrap_or_default();
    // From here the key is in scope, so every refusal is printed redacted against it.
    let outcome = save(&origin, &tls, key_text, root, keychain)
        .await
        .unwrap_or_else(|error| error.outcome(false, &[key_text]));
    Ok((outcome, key))
}

/// The probe and the save of `key_text` for `origin`; an error is the refusal to print.
async fn save(
    origin: &str,
    tls: &super::dashboard_link::LinkTls,
    key_text: &str,
    root: &Path,
    keychain: Option<Backend<'_>>,
) -> Result<CliOutcome, CliError> {
    match probe_key(origin, tls, key_text).await? {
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
    let backend = select_backend(root, PROFILE, keychain).map_err(|error| store_failure(&error))?;
    // Before the login writes its first record, so a refusal leaves nothing.
    if let Backend::Keychain { store, .. } = &backend {
        let limit = store.limit();
        if key_text.len() > limit {
            return Err(usage(
                &format!("The key was not saved: the keychain keeps keys of up to {limit} bytes."),
                "Ask for a shorter key, then run login again.",
            ));
        }
    }
    let deadline = Instant::now() + LOCK_WAIT;
    let (_, previous) = login(
        root,
        backend,
        PROFILE,
        origin,
        key_text.as_bytes(),
        deadline,
    )
    .map_err(|error| store_failure(&error))?;
    Ok(accepted_outcome(origin, key_text, previous))
}

/// The login with its input and where profiles live, as an outcome to print,
/// and the key it read (kept so the final print is gated on it too).
async fn run_keeping_key(
    args: LoginArgs,
    stdin: &mut dyn Read,
    is_terminal: bool,
    root: &Path,
    keychain: Option<Backend<'_>>,
) -> (CliOutcome, Option<WipedBytes>) {
    match attempt(args, stdin, is_terminal, root, keychain).await {
        Ok((outcome, key)) => (outcome, Some(key)),
        Err(error) => (error.outcome(false, &[]), None),
    }
}

/// The login with its input and where profiles live, as an outcome to print.
/// Rows only: the command enters through `run_keeping_key`.
#[cfg(test)]
pub(crate) async fn run_login_with(
    args: LoginArgs,
    stdin: &mut dyn Read,
    is_terminal: bool,
    root: &Path,
    keychain: Option<Backend<'_>>,
) -> CliOutcome {
    run_keeping_key(args, stdin, is_terminal, root, keychain)
        .await
        .0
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
    let (outcome, key) = match profile_root() {
        Some(root) => run_keeping_key(args, &mut stdin, is_terminal, &root, keychain).await,
        None => (
            CliError::new(
                CliExit::LocalFailure,
                "No home folder was found to save the login in.",
                "Set HOME, then retry.",
            )
            .outcome(false, &[]),
            None,
        ),
    };
    // The key stays alive through the print, so a write failure's own report is redacted against it.
    let secret = key
        .as_ref()
        .and_then(|key| std::str::from_utf8(key.expose_bytes()).ok())
        .unwrap_or_default();
    emit(&outcome, false, &[secret])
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
