// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The credential a remote command sends when `MCP_GATEWAY_TOKEN` is unset:
//! the saved login (profile `default`), and only to the origin it was saved
//! for. A set token always wins; a blank or unreadable one always refuses.

use std::ffi::OsString;
use std::path::PathBuf;

use super::super::dashboard_link::TOKEN_ENV;
use super::{CliError, CliExit, CredentialSource, token_remedy};
use crate::cli::credential::{CredentialError, Saved, read_profile, saved_secret};

/// The one profile a command reads; a login writes the same name.
pub(crate) const PROFILE: &str = "default";

/// Where saved logins live: `<home>/.config/mcp-gateway` for an absolute
/// `home`, else none (a relative home would resolve against the working dir).
pub(crate) fn profile_root_from(home: Option<PathBuf>) -> Option<PathBuf> {
    home.filter(|home| home.is_absolute())
        .map(|home| home.join(".config").join("mcp-gateway"))
}

/// [`profile_root_from`] the user's home; the reader and the login share it.
pub(crate) fn profile_root() -> Option<PathBuf> {
    profile_root_from(crate::home_dir::home_dir())
}

/// `MCP_GATEWAY_TOKEN` through `lookup`: unset is `None`; a value that is not
/// Unicode refuses, never counts as unset.
///
/// # Errors
///
/// The refusal for a value that is not Unicode.
pub(crate) fn env_token_from(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<String>, CliError> {
    lookup(TOKEN_ENV)
        .map(|value| {
            value.into_string().map_err(|_| {
                CliError::new(
                    CliExit::LocalFailure,
                    "MCP_GATEWAY_TOKEN is not valid Unicode.",
                    "Unset or replace MCP_GATEWAY_TOKEN, then retry.",
                )
            })
        })
        .transpose()
}

/// The process's `MCP_GATEWAY_TOKEN`, read once by every remote command.
///
/// # Errors
///
/// The refusal for a value that is not Unicode.
#[allow(
    clippy::redundant_closure,
    reason = "var_os as a path binds one key lifetime; the bound needs any"
)]
pub(crate) fn env_token() -> Result<Option<String>, CliError> {
    env_token_from(|name| std::env::var_os(name))
}

/// Whether `key` can be a saved login's key: not empty, no space or tab at
/// either end, no control character. The one rule the reader below and the
/// login's own input check share, so a key the login accepts is a key every
/// remote command will send.
pub(crate) fn stored_key_ok(key: &str) -> bool {
    !key.is_empty() && key.trim() == key && !key.chars().any(char::is_control)
}

/// The saved login's key for a request to `origin` (as
/// `url::Origin::ascii_serialization` writes it), when `MCP_GATEWAY_TOKEN` is
/// unset: `None` when there is no saved login to use; a refusal, before any
/// request, for a login saved for another origin or one that cannot be read
/// or sent.
///
/// # Errors
///
/// The refusal to print; it never holds the key.
pub(crate) fn credential_for(origin: &str) -> Result<Option<String>, CliError> {
    let Some(aimed) = url::Url::parse(origin)
        .ok()
        .map(|url| url.origin())
        .filter(url::Origin::is_tuple)
    else {
        return Ok(None);
    };
    let (root, keychain) = source();
    let Some(root) = root else {
        return Ok(None);
    };
    // No credential was sent, so the environment variable is the way to supply one.
    let refused = |kind, message: String| {
        Err(CliError::new(
            kind,
            message,
            token_remedy(origin, CredentialSource::Env),
        ))
    };
    match saved_secret(&root, PROFILE, &aimed, keychain.get()) {
        Ok(Saved::None) => Ok(None),
        Ok(Saved::NotAnOrigin) => refused(
            CliExit::LocalFailure,
            "The saved login does not name a gateway origin.".to_owned(),
        ),
        Ok(Saved::OtherOrigin(saved)) => refused(
            CliExit::AuthRefused,
            format!("The saved login is for {saved}, not {origin}."),
        ),
        Ok(Saved::Secret(bytes)) => match std::str::from_utf8(bytes.expose_bytes()) {
            // Never trimmed: a key compares byte for byte. One with whitespace at
            // either end is refused instead, since the wire may strip it and an
            // echo of the stripped bearer would slip past redaction.
            Ok(key) if stored_key_ok(key) => Ok(Some(key.to_owned())),
            _ => refused(
                CliExit::LocalFailure,
                "The saved login's key is empty, starts or ends with a space, or is not printable text."
                    .to_owned(),
            ),
        },
        Err(error) => refused(
            CliExit::LocalFailure,
            format!("The saved login could not be read: {}.", reason(&error)),
        ),
    }
}

/// The gateway the saved login (profile `default`) is for, when no destination
/// was named: `None` when there is no saved login (the config listener is then
/// the destination, as before). A profile that is present but cannot be read,
/// or does not name a gateway origin, is a refusal before any request: a
/// broken login never falls back to another gateway. The key is not read here;
/// the send reads it for exactly this origin ([`credential_for`]).
///
/// # Errors
///
/// The refusal to print; it never holds the key.
pub(crate) fn login_destination() -> Result<Option<String>, CliError> {
    let (root, _) = source();
    let Some(root) = root else {
        return Ok(None);
    };
    let refused = |message: String| {
        CliError::new(
            CliExit::LocalFailure,
            message,
            "Run `mcp-gateway login --gateway URL` again, or name a gateway with --gateway.",
        )
    };
    match read_profile(&root, PROFILE) {
        Ok(None) => Ok(None),
        Ok(Some(profile)) => match url::Url::parse(&profile.origin)
            .ok()
            .map(|url| url.origin())
            .filter(url::Origin::is_tuple)
        {
            Some(origin) => Ok(Some(origin.ascii_serialization())),
            None => Err(refused(
                "The saved login does not name a gateway origin.".to_owned(),
            )),
        },
        Err(error) => Err(refused(format!(
            "The saved login could not be read: {}.",
            reason(&error)
        ))),
    }
}

/// Why the store failed, in words; never a key.
pub(crate) fn reason(error: &CredentialError) -> String {
    match error {
        CredentialError::Missing => "its key is missing".to_owned(),
        CredentialError::Store(error) => error.reason(),
        CredentialError::Keychain(error) => error.reason(),
        CredentialError::Refused(why) => (*why).to_owned(),
        #[cfg(unix)]
        CredentialError::Ancestry { path, why } => format!("{}: {why}", path.display()),
        CredentialError::NameTooLong { .. } => "the profile name is too long".to_owned(),
        CredentialError::Failed(why) => why.clone(),
    }
}

/// The root and keychain the saved login is read from: a row's fixture when
/// one is installed, else the user's root and the OS keychain.
fn source() -> (Option<PathBuf>, crate::config::keychain::KeychainReader) {
    #[cfg(test)]
    if let Some((root, keychain)) = FIXTURE.with(|slot| slot.borrow().clone()) {
        return (
            Some(root),
            crate::config::keychain::KeychainReader::new(keychain),
        );
    }
    (
        profile_root(),
        crate::config::keychain::KeychainReader::default(),
    )
}

#[cfg(test)]
thread_local! {
    /// The root and keychain a row's saved login is read from.
    static FIXTURE: std::cell::RefCell<Option<Fixture>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
type Fixture = (
    PathBuf,
    std::sync::Arc<dyn crate::config::keychain::KeychainRead>,
);

/// Test-only: while held, commands on this thread read their saved login from
/// `root` and `keychain`. Rows run on a current-thread runtime, so the
/// command's await points stay on this thread.
#[cfg(test)]
pub(crate) struct Installed(Option<Fixture>);

#[cfg(test)]
impl Installed {
    pub(crate) fn new(
        root: PathBuf,
        keychain: std::sync::Arc<dyn crate::config::keychain::KeychainRead>,
    ) -> Self {
        Self(FIXTURE.with(|slot| slot.borrow_mut().replace((root, keychain))))
    }
}

#[cfg(test)]
impl Drop for Installed {
    fn drop(&mut self) {
        let previous = self.0.take();
        FIXTURE.with(|slot| *slot.borrow_mut() = previous);
    }
}

/// Test-only fixtures the saved-login rows share (the api stream rows live in
/// the stream module, which cannot reach the other rows' file).
#[cfg(test)]
#[path = "saved_login_fixture_tests.rs"]
pub(crate) mod fixture;
