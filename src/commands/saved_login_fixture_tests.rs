// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The saved-login rows' shared fixtures, declared as `saved_login::fixture`.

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
