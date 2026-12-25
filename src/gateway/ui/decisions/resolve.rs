// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `POST /ui/api/decisions/{id}/resolve`: an administrator resolves one open
//! access request. The permission comes first, the body is strict, one
//! resolve runs at a time, and the request is judged from one snapshot
//! against the scope digest the administrator was shown. A deny records one
//! governance audit event and folds it into the set at once.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path as RoutePath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::control_plane::mutations::admitted_actor;
use super::super::guard::Guard;
use super::unavailable;
use crate::config_reload::Generation;
use crate::control_plane::{
    ControlPlaneAction, ControlPlaneAuditEvent, ControlPlaneRbac, ControlPlaneRollbackPlan,
};
use crate::decisions::{
    CapabilityHit, Lookup, OpenRequest, Outcome, OutcomeKind, Shared, decision_record,
    decisions_of, event_id,
};
use crate::gateway::router::AppState;

/// What a resolve may ask of an open decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResolveAction {
    Accept,
    Deny,
}

/// The resolve body: strict, so a field this route does not know is refused
/// and never read as something it is not.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolveRequest {
    action: ResolveAction,
    pub(super) reason: String,
    pub(super) scope_digest: String,
    ttl_seconds: Option<u64>,
    #[serde(default)]
    permanent: bool,
    /// The snapshot the caller reviewed, for a lock-state item's accept.
    pub(super) snapshot_digest: Option<String>,
    /// The files to put into the lock, for a lock-state item's accept.
    pub(super) files: Option<Vec<FileChoice>>,
}

/// One file an accept of a lock-state item chooses.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileChoice {
    pub(super) root: String,
    pub(super) path: String,
    /// What the caller was shown for this file: the write refuses a file that
    /// is no longer that.
    pub(super) digest: String,
}

/// The longest reason a resolve takes, in characters.
const REASON_MAX: usize = 500;
/// The longest grant an accept may ask for: one year.
const TTL_MAX_SECONDS: u64 = 365 * 24 * 60 * 60;

/// One refusal answer: a status, a code a client branches on, and a fixed
/// sentence. Nothing the caller sent is echoed back.
pub(super) fn resolve_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"error": code, "message": message}))).into_response()
}

/// The body's own rules, apart from the open item it names.
fn check_resolve(request: &ResolveRequest) -> Result<(), &'static str> {
    if request.action == ResolveAction::Deny && names_files(request) {
        return Err("a deny takes no files and no snapshot_digest");
    }
    // Control characters are refused anywhere, a trailing newline too:
    // the check reads the reason as sent, before any trim.
    if request.reason.chars().any(char::is_control) {
        return Err("the reason must not contain control characters");
    }
    let reason = request.reason.trim();
    if reason.is_empty() || reason.chars().count() > REASON_MAX {
        return Err("the reason must be 1 to 500 characters");
    }
    // Lowercase only, as the listing writes it: an uppercase copy would
    // otherwise pass here and then read as a changed request.
    let digest = request.scope_digest.as_str();
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("scope_digest must be the 64 hex characters the listing gave");
    }
    match (request.action, request.ttl_seconds, request.permanent) {
        // An accept's terms belong to what it grants: `check_grant_terms`,
        // once the item is known to be an access request.
        (ResolveAction::Accept, ..) | (ResolveAction::Deny, None, false) => Ok(()),
        (ResolveAction::Deny, ..) => Err("a deny takes no ttl_seconds and no permanent"),
    }
}

/// An access request's accept: a ttl in range, or permanent, not both.
/// Whether the body names files or a snapshot: only a lock migration's accept
/// does.
fn names_files(request: &ResolveRequest) -> bool {
    request.files.is_some() || request.snapshot_digest.is_some()
}

/// The answer to a body that names files where no file is to be chosen.
const NO_FILES: &str = "this decision takes no files and no snapshot_digest";

fn check_grant_terms(request: &ResolveRequest) -> Result<(), &'static str> {
    match (request.ttl_seconds, request.permanent) {
        (Some(ttl), false) if (1..=TTL_MAX_SECONDS).contains(&ttl) => Ok(()),
        (None, true) => Ok(()),
        _ => Err("an accept needs ttl_seconds (1 second to 1 year) or permanent: true, not both"),
    }
}

/// `POST /ui/api/decisions/{id}/resolve`: resolve one open access request.
///
/// This slice is the frame: the strict body, one status per state, the
/// permission, the resolve mutex and the scope check against one snapshot.
/// Neither action has an effect yet; the siblings add accept and deny.
pub(super) async fn resolve_decision(
    State(state): State<Arc<AppState>>,
    Extension(generation): Extension<Arc<Generation>>,
    guard: Guard,
    RoutePath(id): RoutePath<String>,
    body: Bytes,
) -> Response {
    // The permission first: a caller holding neither the grant action (the
    // route's row) nor the approval action learns nothing and writes nothing,
    // whatever the body says. A caller holding either is admitted, and the
    // kind of the open decision then decides which one it needs.
    // The role the request's pinned generation maps must allow it.
    let (actor, action) = match admitted_actor(&generation, &guard) {
        Ok(admitted) => admitted,
        Err(refused) => return *refused,
    };
    let held = Held {
        grant: ControlPlaneRbac::authorize(&actor, action).allowed,
        approve: ControlPlaneRbac::authorize(&actor, ControlPlaneAction::ApproveServer).allowed,
    };
    resolve_held(&state, &actor, held, &id, &body).await
}

/// What a caller may do with an open decision: each kind needs its own
/// permission, so a capability needs approval and an access request a grant.
#[derive(Debug, Clone, Copy)]
pub(super) struct Held {
    /// May resolve access requests: the route's row, the grant action.
    pub(super) grant: bool,
    /// May approve capabilities.
    pub(super) approve: bool,
}

/// [`resolve_decision`] for an actor whose permissions are known. A caller
/// holding neither is refused before anything is read. One holding either is
/// admitted, and the open decision's kind then decides which permission it
/// needs; the route's row (the grant action) is no longer the whole rule.
pub(super) async fn resolve_held(
    state: &Arc<AppState>,
    actor: &crate::control_plane::ControlPlaneActor,
    held: Held,
    id: &str,
    body: &[u8],
) -> Response {
    if !held.grant && !held.approve {
        return resolve_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this caller may not resolve decisions",
        );
    }
    let request: ResolveRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return resolve_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_body",
                "the body is not a valid resolve request",
            );
        }
    };
    if let Err(message) = check_resolve(&request) {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", message);
    }
    let Some(decisions) = state.meta_mcp.decisions() else {
        return unavailable(&[]);
    };
    // One resolve at a time: the item is read, judged and written under this
    // mutex, so a second resolve of an id sees what the first one did.
    let _resolving = decisions.resolving().await;
    let looked = decisions.request(id);
    // Each kind of open decision needs its own permission: a capability
    // approval, an access request the grant action. The list shows every item
    // to anyone with admin standing, so this does not hide that an item
    // exists; it only keeps a caller from acting on a kind it may not
    // resolve. Other kinds are answered as before to any admitted caller; an
    // id with nothing open is judged in `answer_gone`, which refuses a
    // caller without the grant action once an outcome was recorded for it.
    let refused = match &looked {
        Ok(Some(Lookup::Capability(_))) => !held.approve,
        Ok(Some(Lookup::Access(_))) => !held.grant,
        Ok(Some(Lookup::Other) | None) | Err(_) => false,
    };
    if refused {
        return resolve_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this caller may not resolve this kind of decision",
        );
    }
    let open = match looked {
        Err(sources) => return unavailable(&sources),
        // Gone: resolved here before (a retry gets what was recorded), or
        // never open.
        Ok(None) => return answer_gone(decisions, id, &request, held),
        // A kind this route cannot resolve (an adopt, a client file): any
        // admitted caller gets this, as a grant holder did before capability
        // kinds existed.
        Ok(Some(Lookup::Other)) => {
            return resolve_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_resolvable",
                "this kind of decision cannot be resolved through this route",
            );
        }
        Ok(Some(Lookup::Capability(hit))) => {
            return resolve_capability(state, decisions, actor, id, &hit, &request).await;
        }
        Ok(Some(Lookup::Access(open))) => open,
    };
    if request.action == ResolveAction::Accept
        && let Err(message) = check_grant_terms(&request)
    {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", message);
    }
    if names_files(&request) {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", NO_FILES);
    }
    // A later refusal reopens a denied request under the same id with a new
    // digest: a retry naming the old digest gets the old outcome, and the
    // reopened request can be denied afresh.
    if let Some(done) = decisions.outcome(id, &request.scope_digest) {
        return answer_again(&done, &request);
    }
    if let Some(changed) = check_scope(&open, &request.scope_digest) {
        return changed;
    }
    match request.action {
        ResolveAction::Deny => deny(state, decisions, actor, id, &open, &request),
        ResolveAction::Accept => resolve_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_available_yet",
            "accepting an access request is not available yet",
        ),
    }
}

/// The answer for an id with no open decision: what was recorded for a
/// resolve of it here (a retry of one), else not found. An accept of an
/// access request already resolved is judged by an access request's terms
/// first, as it was when it was open.
///
/// A recorded outcome has a kind, and the caller needs that kind's permission
/// to reach it: the grant action for an access request's, approval for a
/// capability's. Otherwise it is refused with 403 and reaches no recorded
/// answer.
fn answer_gone(decisions: &Shared, id: &str, request: &ResolveRequest, held: Held) -> Response {
    let done = decisions.outcome(id, &request.scope_digest);
    let Some(kind) = done
        .as_ref()
        .map(|done| done.kind)
        .or_else(|| decisions.recorded_kind(id))
    else {
        return not_found();
    };
    let permitted = match kind {
        OutcomeKind::Access => held.grant,
        OutcomeKind::Capability | OutcomeKind::Migration => held.approve,
    };
    if !permitted {
        return resolve_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this caller may not resolve this kind of decision",
        );
    }
    if kind == OutcomeKind::Access
        && request.action == ResolveAction::Accept
        && let Err(message) = check_grant_terms(request)
    {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", message);
    }
    // Files and a snapshot digest belong to a lock migration alone.
    if matches!(kind, OutcomeKind::Access | OutcomeKind::Capability) && names_files(request) {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", NO_FILES);
    }
    // A migration is never replayed: a retry may name other files than the
    // recorded one did, and the recorded outcome says nothing of which.
    if kind == OutcomeKind::Migration {
        return already_resolved();
    }
    // A capability accept takes neither a ttl nor `permanent`, retried or not.
    if kind == OutcomeKind::Capability
        && request.action == ResolveAction::Accept
        && (request.ttl_seconds.is_some() || request.permanent)
    {
        return resolve_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_body",
            "approving a capability takes no ttl_seconds and no permanent",
        );
    }
    match done {
        Some(done) => answer_again(&done, request),
        None => already_resolved(),
    }
}

fn not_found() -> Response {
    resolve_error(
        StatusCode::NOT_FOUND,
        "not_found",
        "no open decision has this id",
    )
}

/// The scope the admin was shown against the request as it is now: a
/// request that changed since is answered with what it is now, and nothing
/// is written.
fn check_scope(open: &OpenRequest, scope_digest: &str) -> Option<Response> {
    scope_conflict(&open.item, scope_digest)
}

/// [`check_scope`] over any listed item.
fn scope_conflict(item: &Value, scope_digest: &str) -> Option<Response> {
    let current = item
        .get("scope_digest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    (current != scope_digest).then(|| {
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "scope_changed",
                "message": "the request changed since it was listed; nothing was written",
                "scope": item.get("scope").cloned().unwrap_or(Value::Null),
                "scope_digest": current,
            })),
        )
            .into_response()
    })
}

/// Resolve a capability item the lock listed, for a caller who may approve
/// it. A deny is not taken (the design says only that a reject leaves the
/// file refused); an accept takes neither a ttl nor `permanent`, and writes
/// the lock entry for an unapproved file (`accept`).
async fn resolve_capability(
    state: &Arc<AppState>,
    decisions: &Shared,
    actor: &crate::control_plane::ControlPlaneActor,
    id: &str,
    hit: &CapabilityHit,
    request: &ResolveRequest,
) -> Response {
    if request.action == ResolveAction::Deny {
        return resolve_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_resolvable",
            "a capability is approved or left as it is; a deny is not taken here",
        );
    }
    // `ttl_seconds: null` and `permanent: false` are the fields' absent
    // values and pass: telling "sent as false" from "not sent" would need a
    // second representation of the body, for no benefit to a caller.
    if request.ttl_seconds.is_some() || request.permanent {
        return resolve_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_body",
            "approving a capability takes no ttl_seconds and no permanent",
        );
    }
    if let Some(changed) = scope_conflict(&hit.item, &request.scope_digest) {
        return changed;
    }
    // Accepted at this digest, and the list has yet to drop the item: a retry
    // gets the recorded answer. The digest covers the lock epoch, so an item
    // listed again after a write never matches an older outcome.
    if !names_files(request)
        && let Some(done) = decisions.outcome(id, &request.scope_digest)
    {
        return answer_again(&done, request);
    }
    if hit.change.is_some() {
        if names_files(request) {
            return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", NO_FILES);
        }
        return super::change::accept_change(state, decisions, actor, id, hit, request).await;
    }
    let Some((backend, found)) = &hit.found else {
        return super::accept::not_available_yet();
    };
    // Files and a snapshot digest belong to the lock-state items alone.
    if !found.kind.about_the_lock() && names_files(request) {
        return resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", NO_FILES);
    }
    super::accept::accept(super::accept::Accepting {
        state,
        decisions,
        actor,
        id,
        backend,
        found,
        replace: None,
        epoch: hit.epoch,
        request,
    })
    .await
}

/// A retry of a resolve recorded at this scope digest: a deny of an access
/// request, or an accept of a capability, gets the recorded outcome and
/// nothing is written; any other action conflicts.
fn answer_again(done: &Outcome, request: &ResolveRequest) -> Response {
    match (done.kind, request.action) {
        (OutcomeKind::Access, ResolveAction::Deny) => Json(json!({
            "ok": true,
            "action": "deny",
            "event_id": done.event_id,
            "already_recorded": true,
        }))
        .into_response(),
        (OutcomeKind::Capability, ResolveAction::Accept) => match &done.status {
            Some(status) => {
                Json(super::accept::answer(&done.event_id, status, true)).into_response()
            }
            None => already_resolved(),
        },
        _ => already_resolved(),
    }
}

/// A resolve of an id resolved here at another digest, or with another action.
fn already_resolved() -> Response {
    resolve_error(
        StatusCode::CONFLICT,
        "already_resolved",
        "this request was already resolved",
    )
}

/// The most refusals one deny note names: it must fit one log record.
const MAX_DENY_POSITIONS: usize = 20_000;

/// Deny `open`: write one governance audit record naming every refusal the
/// admin was shown, then fold it into the set. The write and the fold run
/// with no await between them, so a dropped request cannot leave a record
/// the set does not know; a replay of the record later changes nothing.
fn deny(
    state: &AppState,
    decisions: &Shared,
    actor: &crate::control_plane::ControlPlaneActor,
    id: &str,
    open: &OpenRequest,
    request: &ResolveRequest,
) -> Response {
    let total: usize = open
        .entries
        .iter()
        .map(|(_, positions)| positions.len())
        .sum();
    if total > MAX_DENY_POSITIONS {
        return resolve_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_too_large",
            "too many refusals to resolve at once",
        );
    }
    let Some(store) = state.control_plane_store.as_ref() else {
        return audit_unavailable();
    };
    let event_id = event_id(open);
    // The admin audit stream every grant decision goes to, under the
    // grant-mutation action: who denied what sits beside who granted what.
    let event = ControlPlaneAuditEvent {
        event_id: event_id.clone(),
        actor_id: actor.actor_id.clone(),
        action: ControlPlaneAction::MutateGrant,
        target_id: format!("access_request:{}", open.agent),
        reason: request.reason.trim().to_owned(),
        rollback: ControlPlaneRollbackPlan {
            summary: "a decline grants and revokes nothing".to_owned(),
            step:
                "grant the capability to allow the agent; a later refusal also reopens the request"
                    .to_owned(),
        },
        grant_change: None,
        ui_decision: Some(decision_record(open, &request.scope_digest)),
        capability_approval: None,
    };
    if store.append_audit(&event).is_err() {
        return audit_unavailable();
    }
    decisions.update(|set| set.apply_decisions(decisions_of(open)));
    decisions.remember(
        id,
        Outcome {
            kind: OutcomeKind::Access,
            event_id: event_id.clone(),
            scope_digest: request.scope_digest.clone(),
            status: None,
        },
    );
    Json(json!({"ok": true, "action": "deny", "event_id": event_id})).into_response()
}

/// The answer when the record could not be written: nothing was folded.
pub(super) fn audit_unavailable() -> Response {
    resolve_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "audit_unavailable",
        "the decision could not be recorded; nothing was changed",
    )
}
