// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The credential a remote command sends when `MCP_GATEWAY_TOKEN` is unset:
//! the saved login (profile `default`), and only to the origin it was saved
//! for. A set token always wins; a blank or unreadable one always refuses.

use std::ffi::OsString;
use std::path::PathBuf;

use super::super::dashboard_link::TOKEN_ENV;
use super::{CliError, CliExit, token_remedy};
use crate::cli::credential::{CredentialError, Saved, saved_secret};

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
    let refused = |kind, message: String| Err(CliError::new(kind, message, token_remedy(origin)));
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
            Ok(key)
                if !key.is_empty() && key.trim() == key && !key.chars().any(char::is_control) =>
            {
                Ok(Some(key.to_owned()))
            }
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

/// Why the store failed, in words; never a key.
fn reason(error: &CredentialError) -> String {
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
pub(crate) mod fixture {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use crate::cli::credential::{Backend, Profile, write_profile, write_secret};
    use crate::secret_store::StoreKind;

    /// An owner-only folder: the store refuses a root others can write, and
    /// `/tmp` is sticky, which its ancestry rule accepts.
    pub(crate) fn private_dir() -> tempfile::TempDir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .expect("private tempdir")
        }
        #[cfg(not(unix))]
        tempfile::tempdir().expect("tempdir")
    }

    /// Saves profile `default` for `origin` with `secret` in the files store.
    pub(crate) fn files_profile(root: &Path, origin: &str, secret: &[u8]) {
        let entry = "default.row";
        write_secret(Backend::Files { root }, entry, secret).expect("key file");
        let profile = Profile {
            origin: origin.to_owned(),
            entry: entry.to_owned(),
            backend: StoreKind::Files,
        };
        write_profile(root, super::PROFILE, &profile).expect("profile");
    }

    /// The bearers a gateway was sent, in order.
    pub(crate) type Seen = Arc<Mutex<Vec<String>>>;

    /// The marker a success body carries beside the bearer, so a row can prove
    /// the answer was printed (and not only that the bearer was not).
    pub(crate) const MARKER: &str = "printed-marker-5c1e";

    /// What the gateway answers `path` with at `status`, the bearer echoed in a
    /// field the command prints: on a 200, a valid audit lookup page or one
    /// event-stream record where those routes are asked; otherwise one JSON
    /// object holding the bearer in every field a refusal is read from.
    fn answer(status: u16, path: &str, bearer: &str) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        let status = axum::http::StatusCode::from_u16(status).expect("status");
        match (status.is_success(), path) {
            (true, "/ui/api/key-server/audit/lookup-email") => {
                let page = serde_json::json!({
                    "rows": [{
                        "timestamp": null, "token_jti": null, "subject": bearer,
                        "issuer": MARKER, "backends": null, "tools": null, "segment": 0
                    }],
                    "next_cursor": null, "scan_exhausted": true, "cursor_reset": false,
                    "unreadable": 0, "scope": "all"
                });
                (status, axum::Json(page)).into_response()
            }
            (true, "/ui/api/stream") => {
                let record = serde_json::json!({"echo": bearer, "marker": MARKER});
                (
                    status,
                    [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                    format!("data: {record}\n\n"),
                )
                    .into_response()
            }
            _ => {
                let body = serde_json::json!({"message": bearer, "link": bearer, "echo": bearer});
                (status, axum::Json(body)).into_response()
            }
        }
    }

    /// A gateway answering `status` with the bearer it was sent in every field
    /// a command prints, its base URL, what it saw, and its task.
    pub(crate) async fn echoing(status: u16) -> (String, Seen, tokio::task::JoinHandle<()>) {
        let (base, seen, _, server) = echoing_paths(status).await;
        (base, seen, server)
    }

    /// [`echoing`], also logging the path of every request it received.
    pub(crate) async fn echoing_paths(
        status: u16,
    ) -> (String, Seen, Seen, tokio::task::JoinHandle<()>) {
        let seen: Seen = Arc::default();
        let paths: Seen = Arc::default();
        let (log, path_log) = (seen.clone(), paths.clone());
        let app = axum::Router::new().fallback(
            move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
                let (log, path_log) = (log.clone(), path_log.clone());
                async move {
                    let bearer = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .trim_start_matches("Bearer ")
                        .to_owned();
                    log.lock().unwrap().push(bearer.clone());
                    path_log.lock().unwrap().push(uri.path().to_owned());
                    answer(status, uri.path(), &bearer)
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        (base, seen, paths, server)
    }

    /// A command's config load in a row: none is read.
    pub(crate) fn no_config() -> Result<mcp_gateway::config::Config, String> {
        Err("rows read no config".to_owned())
    }
}
