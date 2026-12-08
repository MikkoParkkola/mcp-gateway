// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The key-write path the key routes share: the audited write, the check that a
//! new key is live, the fixed answers, the writer-error mapping, the exact
//! file-and-live selection, and the test seams. Moved here unchanged from the
//! create and revoke routes, so no route reaches into another.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::errors::{flat_error, gate_refusal, nothing_attempted, stale};
use super::guard::Guard;
use crate::config_reload::{
    AuditPosture, GatewayAuth, Generation, IntentKind, RELOAD_LOCK_WAIT, Replace, ReplaceError,
    ReplaceOutcome, replace_audited,
};
use crate::gateway::auth::{digest_tag_of, presented_digest};
use crate::gateway::router::AppState;

/// Under test, a request may carry the secret the route hands out, so a row
/// knows it and its digest.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct KnownSecret(pub(super) String);

/// Under test, a request may carry a hook that runs after the route's checks
/// and just before it asks the writer for the config lock.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct BeforeLock(pub(super) Arc<dyn Fn() + Send + Sync>);

/// Under test, a request may carry the writer's answer, standing in for the
/// writer so a row reaches every `ReplaceError` variant.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct InjectWriter(
    pub(super) Arc<dyn Fn() -> Result<ReplaceOutcome, ReplaceError> + Send + Sync>,
);

/// Under test, a request may carry a hook the route runs on the line where it
/// generates the value it will hand out, so a row counts the values its own
/// request made.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct OnGenerate(
    #[expect(
        dead_code,
        reason = "read by the rotate route, which this stub base does not have yet"
    )]
    pub(super) Arc<dyn Fn() + Send + Sync>,
);

pub(super) fn fixed(status: StatusCode, message: &'static str) -> Response {
    flat_error(status, message).into_response()
}

/// A write whose outcome the gateway could not observe: the key may or may
/// not be in gateway.yaml. Its secret was never returned, so the way out is
/// to re-read the list, never to retry blindly.
pub(super) fn state_uncertain() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "error": "state_uncertain",
            "recovery": "the key may or may not have been written: read GET /ui/api/keys before creating it again; a key listed there was never handed out and cannot be used, so remove it from gateway.yaml and reload first",
        })),
    )
        .into_response()
}

fn audit_unavailable() -> Response {
    fixed(StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable")
}

/// Writes `replace` under the key write's audit: its intent names the caller
/// and the key. No audit log is no write, whatever the auth posture.
pub(super) async fn write_audited(
    state: &AppState,
    guard: &Guard,
    (name, context): (&str, Arc<crate::config_reload::ReloadContext>),
    replace: Replace,
) -> Result<ReplaceOutcome, ReplaceError> {
    let log = state
        .transparency_log
        .clone()
        // No log is the gateway's posture, and nothing was started: the
        // posture refusal, answered 409 like every route's.
        .ok_or(ReplaceError::NoAuditLog)?;
    let auth = GatewayAuth::of(state.live_config.running().auth.enabled);
    let who = super::admin_audit::caller_who(state, guard.client.as_ref(), guard.identity.as_ref());
    let account = who.account.clone();
    let audit = AuditPosture::of(Some(log), auth).key_write(IntentKind::KeyCreate, who, name)?;
    replace_audited(
        context,
        replace,
        audit,
        crate::config_reload::history::Source::Ui { who: account },
        RELOAD_LOCK_WAIT,
    )
    .await
}

/// Whether the live generation holds `name` under `digest` (a spec): the
/// reload's own restart flag says nothing about a key list.
pub(super) fn landed(state: &AppState, name: &str, digest: &str) -> bool {
    let Some(wanted) = crate::config::parse_api_key_digest(digest) else {
        return false;
    };
    let generation = state.live_config.generation();
    let keys = generation.auth().api_keys();
    keys.iter().any(|k| k.name == name && k.digest == wanted)
}

/// The hand steps when keyedit cannot edit in place.
pub(super) fn not_written(state: &AppState) -> Response {
    let path = state
        .config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "not_written",
            "message": format!(
                "{path} cannot be edited in place; nothing was written. Run \
                 `mcp-gateway hash-key` on the new key, add an entry to auth.api_keys \
                 with the key_sha256 it prints, then reload."
            ),
        })),
    )
        .into_response()
}

/// The variant's name, for the log: never its payload.
pub(super) fn variant_of(error: &ReplaceError) -> &'static str {
    match error {
        ReplaceError::Busy => "busy",
        ReplaceError::Gated(_) => "gated",
        ReplaceError::Stale { .. } => "stale",
        ReplaceError::Refused(_) => "refused",
        ReplaceError::AuditRefused(_) => "audit_refused",
        ReplaceError::NoAuditLog => "no_audit_log",
        ReplaceError::Unsupported(_) => "unsupported",
        ReplaceError::Stage(_) => "stage",
        ReplaceError::Write(_) => "write",
        ReplaceError::WriterRefused { .. } => "writer_refused",
        ReplaceError::ReloadRefused { .. } => "reload_refused",
        ReplaceError::RollbackFailed { .. } => "rollback_failed",
        ReplaceError::Unconfirmed { .. } => "unconfirmed",
        ReplaceError::Failed(_) => "failed",
        ReplaceError::Secrets(_) => "secrets",
        ReplaceError::NoConfigFile => "no_config_file",
        ReplaceError::ConfigRefused(_) => "config_refused",
        ReplaceError::EntryPending { .. } => "entry_pending",
    }
}

/// The writer's refusal of a key create, as fixed text: a refusal that
/// attempted nothing is 409, with `Retry-After` when it clears by itself.
pub(super) fn refused_by_writer(error: ReplaceError) -> Response {
    let class = nothing_attempted(&error);
    let answer = match error {
        ReplaceError::Stale { current } => stale(&current).into_response(),
        ReplaceError::Busy => fixed(StatusCode::CONFLICT, "the config is being written; retry"),
        ReplaceError::Gated(refusal) => gate_refusal(refusal),
        ReplaceError::ReloadRefused { .. } => fixed(StatusCode::CONFLICT, "reload_refused"),
        // No log is the posture (nothing started, 409); a refused append was
        // started (503). One body for both.
        ReplaceError::NoAuditLog => fixed(StatusCode::CONFLICT, "audit_unavailable"),
        ReplaceError::AuditRefused(_) => audit_unavailable(),
        // The writer's own read check: nothing was written, so these are the
        // preconditions' answers, never the guard's text.
        ReplaceError::NoConfigFile => fixed(StatusCode::CONFLICT, "no_config_file"),
        ReplaceError::EntryPending { class } => super::errors::entry_pending(class).into_response(),
        ReplaceError::ConfigRefused(_) => fixed(
            StatusCode::CONFLICT,
            "reload is off or gateway.yaml could not be loaded",
        ),
        // The writer refused before the target changed and left no scratch.
        ReplaceError::WriterRefused { .. } => {
            fixed(StatusCode::CONFLICT, "the key was not created")
        }
        ReplaceError::Refused(_)
        | ReplaceError::Unsupported(_)
        | ReplaceError::Stage(_)
        | ReplaceError::Write(_)
        | ReplaceError::Secrets(_) => {
            fixed(StatusCode::INTERNAL_SERVER_ERROR, "the key was not created")
        }
        ReplaceError::RollbackFailed { .. }
        | ReplaceError::Unconfirmed { .. }
        | ReplaceError::Failed(_) => state_uncertain(),
    };
    super::errors::classed(class, answer)
}

/// Resolve the exact file and live identities, both at admission and under locks.
pub(super) fn select_config(
    config: &crate::config::Config,
    overlay: &crate::config::EnvOverlay,
    generation: &Generation,
    name: &str,
    expected: Option<&str>,
) -> Result<BTreeSet<String>, String> {
    let file = config
        .auth
        .api_keys
        .iter()
        .map(|key| {
            Ok(KeyIdentity {
                name: key.name.as_str(),
                current: key.resolve_digest(overlay)?,
                previous: key.resolve_previous_digest(overlay)?,
            })
        })
        .collect::<crate::Result<Vec<_>>>();
    let file = file.map_err(|_| "config_refused".to_owned())?;
    let running = generation.auth().api_keys();
    let live: Vec<_> = running
        .iter()
        .map(|key| {
            let (current, previous) = key.accepted_digests();
            KeyIdentity {
                name: key.name.as_str(),
                current: *current,
                previous: previous.copied(),
            }
        })
        .collect();
    select_target(
        &file,
        &live,
        name,
        expected,
        generation.auth().bearer_token.as_deref(),
    )
}

/// Digest-only inputs keep selection independent of secret-reference I/O.
struct KeyIdentity<'a> {
    name: &'a str,
    current: [u8; 32],
    previous: Option<[u8; 32]>,
}

impl KeyIdentity<'_> {
    fn tags(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(&self.current)
            .chain(self.previous.iter())
            .map(digest_tag_of)
    }
}

/// Pure A52 selection, repeated under the writer locks before editing.
/// Duplicate names refuse with the name rather than picking an arbitrary row.
/// Different file/live current digests or a binding missing from either
/// selected record refuse as `target_changed`: neither may retarget a replacement.
/// An absent unbound name refuses as `target_binding_required`; a bound absent
/// name still contributes its tag to S for reconciliation.
/// Any S tag in another name's current/previous slot or the running static
/// bearer refuses as `identity_in_use`, regardless of expiry or caller identity.
#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_revoke_select_tests.rs"]
mod select_tests;

fn select_target(
    file: &[KeyIdentity<'_>],
    live: &[KeyIdentity<'_>],
    name: &str,
    expected: Option<&str>,
    bearer: Option<&str>,
) -> Result<BTreeSet<String>, String> {
    let mut selected = Vec::new();
    for keys in [file, live] {
        let mut matches = keys.iter().filter(|key| key.name == name);
        let first = matches.next();
        if matches.next().is_some() {
            return Err(format!("duplicate target name: {name}"));
        }
        selected.extend(first);
    }
    if selected.len() == 2 && selected[0].current != selected[1].current {
        return Err("target_changed".into());
    }
    if let Some(tag) = expected {
        if selected
            .iter()
            .any(|key| !key.tags().any(|current| current == tag))
        {
            return Err("target_changed".into());
        }
    } else if selected.is_empty() {
        return Err("target_binding_required".into());
    }
    let mut tags: BTreeSet<_> = selected.iter().flat_map(|key| key.tags()).collect();
    tags.extend(expected.map(str::to_owned));
    let bearer_tag = bearer.map(|token| digest_tag_of(&presented_digest(token)));
    if bearer_tag.as_ref().is_some_and(|tag| tags.contains(tag))
        || file
            .iter()
            .chain(live)
            .filter(|key| key.name != name)
            .any(|key| key.tags().any(|tag| tags.contains(&tag)))
    {
        return Err("identity_in_use".into());
    }
    Ok(tags)
}
