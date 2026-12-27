// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Removing a server: the config write, then the end of its sign-in.

use std::path::PathBuf;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;

use super::super::backend_ops::remove_backend;
use super::super::guard::Guard;
use super::super::refusals::WriteTicket;
use super::write::write_backend;
use crate::backend::{Backend, google_account_configured, google_server};
use crate::config::Config;
use crate::config_reload::BackendOp;
use crate::gateway::router::AppState;
use crate::personal_accounts::GoogleElsewhere;

/// Said beside the answer about the saved sign-in, which says nothing of the
/// tokens an open one may have bought.
const STILL_OPEN: &str = "A sign-in to this server was still open when the server was removed. If \
     someone had already approved it at the provider, that access may still be active. To end it, \
     open the security settings of your account at the provider and remove this app there.";

/// Whether an account, or a server other than `server`, may use Google.
pub(super) async fn google_elsewhere(state: &AppState, server: &str) -> GoogleElsewhere {
    let config = state.live_config.get();
    // Without custody nothing can say what the store holds, so the config is
    // asked which providers it could be.
    let account = match state.meta_mcp.google_account_held().await {
        Some(held) => held,
        None => google_account_configured(&config),
    };
    if account {
        return GoogleElsewhere::Possible;
    }
    google_server(&config, &state.backends, Some(server))
}

/// The server as it was: the running one, or one built, but not started, from
/// its config entry when it was disabled.
fn as_it_was(state: &AppState, name: &str) -> Option<Arc<Backend>> {
    #[allow(
        clippy::disallowed_methods,
        reason = "Admin: the operator dashboard behind admin auth; not a tenant read"
    )]
    if let Some(live) = state.backends.get(name) {
        return Some(live);
    }
    let config = state.live_config.get();
    Backend::unstarted(&config, name)
}

/// Remove `name` from the config at `path` and, once that is written, end its
/// sign-in. What the person should know, one part per line of the answer.
///
/// # Errors
///
/// The answer to send when the config was not changed; the sign-in is then
/// left alone too.
pub(super) async fn remove(
    state: Arc<AppState>,
    guard: Guard,
    path: PathBuf,
    name: String,
) -> Result<Vec<String>, Box<Response>> {
    let server = as_it_was(&state, &name);
    // Read before the write, whose reload cancels an open sign-in.
    let gate = server.as_ref().map(|server| Arc::clone(&server.login_gate));
    let seen = gate.map(|gate| (gate.in_flight(), gate.cohort(), gate));
    // Worked out inside the edit, which runs under the config lock, from the
    // text this removal splices: never another writer's change. The write
    // runs detached, so the note comes back as its value.
    let removed = name.clone();
    let ticket = WriteTicket::new(&state);
    let in_lock = ticket.clone();
    let edit = move |config: &mut Config| {
        remove_backend(config, &removed).map_err(|_| {
            (
                StatusCode::NOT_FOUND,
                format!("Backend '{removed}' not found"),
            )
        })?;
        // Gone: once the write commits, its earlier add and edit
        // refusals no longer apply.
        in_lock.reserve();
        Ok::<Vec<String>, (StatusCode, String)>(crate::config_persistence::comments_a_write_drops(
            &path, config,
        ))
    };
    let gone = write_backend(&state, BackendOp::Remove, &name, None, &guard, edit)
        .await?
        .value;
    ticket.committed(&name);

    // The reload removed it; listeners hear of it if it had tools they could
    // see, through the change drain.
    let mut notes = Vec::new();
    if let Some(server) = server {
        let google = google_elsewhere(&state, &name).await;
        if let Some(end) = server.end_sign_in(google).await {
            notes.push(end.user_note().to_owned());
        }
    }
    // A cohort is replaced when a login ends without a token, so a new one
    // means a sign-in began after the first look and was cancelled.
    let still_open = seen.is_some_and(|(open, cohort, gate)| {
        open || gate.in_flight() || !Arc::ptr_eq(&cohort, &gate.cohort())
    });
    if still_open {
        notes.push(STILL_OPEN.to_owned());
    }
    // A removed entry takes its own comments with it: name the
    // lines, never their text (a `#` inside a quoted value can be a secret).
    if !gone.is_empty() {
        let lines = gone.join("; ");
        notes.push(format!(
            "Comments inside the removed entry went with it: {lines}"
        ));
    }
    Ok(notes)
}
