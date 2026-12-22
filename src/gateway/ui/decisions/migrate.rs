// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock-state items: a missing lock offered as a migration, a corrupt one
//! as a repair, the candidates the operator reviews, and the accept bound to
//! what was shown. An oversized or misplaced lock is told what to do by hand.

use std::sync::Arc;

use axum::extract::{Extension, Path as RoutePath, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::super::control_plane::mutations::admitted_actor;
use super::super::guard::Guard;
use super::accept::{Accepting, Recorder, committed, operation_id, refusal};
use super::resolve::{audit_unavailable, resolve_error};
use crate::capability::lock_migrate::{Chosen, Migration, Shown, migrate};
use crate::capability::lock_write::Refusal;
use crate::capability::snapshot::{Candidate, Snapshot, take};
use crate::config_reload::Generation;
use crate::control_plane::{ControlPlaneAction, ControlPlaneRbac};
use crate::decisions::{FindingKind, Lookup, keyed_digest};
use crate::gateway::router::AppState;

/// Scans in flight: one, because each holds up to the snapshot bound. The
/// permit covers the scan, not a slow download of the answer to an approver.
static PREVIEW: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// The keyed digest of a snapshot: what the candidates answer shows and an
/// accept must repeat.
pub(super) fn snapshot_digest(key: &[u8; 32], snapshot: &Snapshot) -> String {
    let parts = snapshot.digest_parts();
    let mut all: Vec<&str> = vec!["capability-lock/snapshot/v1"];
    all.extend(parts.iter().map(String::as_str));
    keyed_digest(key, &all)
}

fn invalid(message: &str) -> Response {
    resolve_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_body", message)
}

/// An accept of an item whose lock the app cannot write entries into: refused,
/// with what the operator does by hand.
pub(super) fn guidance(kind: FindingKind) -> Response {
    let (code, message) = if kind == FindingKind::LockUnusable {
        (
            "lock_unusable",
            "the app cannot repair this lock (it must be a plain file of at most 4 MiB that can be read): edit or remove capabilities.lock beside gateway.yaml by hand, then restart the gateway",
        )
    } else {
        (
            "lock_misplaced",
            "the lock is where the gateway refuses to read it: it must be capabilities.lock beside gateway.yaml and outside every capability folder; move it there by hand, or, if the config folder is itself inside a capability folder, move the config folder or change the capability folder",
        )
    };
    resolve_error(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}

/// Accept a missing or corrupt lock's item: write the lock from the files the
/// caller chose, bound to the state and the snapshot it was shown.
pub(super) async fn accept(job: Accepting<'_>) -> Response {
    let (Some(files), Some(shown)) = (&job.request.files, &job.request.snapshot_digest) else {
        return invalid("name the files to include and the snapshot_digest you were shown");
    };
    if files.is_empty() {
        return invalid("choose at least one file");
    }
    let live = job.state.meta_mcp.capabilities.read().clone();
    let Some(live) = live.filter(|candidate| candidate.name == job.backend) else {
        return super::accept::not_available_yet();
    };
    let Some((config, roots)) = live.lock_inputs() else {
        return refusal(&Refusal::NotWritable(None));
    };
    let Some(store) = job.state.control_plane_store.clone() else {
        return audit_unavailable();
    };
    let operation = operation_id(job.id, &job.request.scope_digest);
    let state = if job.found.kind == FindingKind::LockMissing {
        Shown::Missing
    } else {
        Shown::Corrupt(job.found.digest.clone())
    };
    let recorder = Recorder {
        store,
        actor_id: job.actor.actor_id.clone(),
        operation: operation.clone(),
        backend: job.backend.to_owned(),
        reason: job.request.reason.trim().to_owned(),
    };
    let (key, shown) = (job.decisions.digest_key(), shown.clone());
    let chosen: Vec<(String, String, String)> = files
        .iter()
        .map(|file| (file.root.clone(), file.path.clone(), file.digest.clone()))
        .collect();
    let named = operation.clone();
    // Before the write, as an add's accept does it (`accept::accept`).
    job.decisions
        .update(crate::decisions::DecisionSet::bump_lock_epoch);
    let done = tokio::task::spawn_blocking(move || {
        let picks: Vec<Chosen<'_>> = chosen
            .iter()
            .map(|(root, path, digest)| Chosen { root, path, digest })
            .collect();
        let is_shown = |snapshot: &Snapshot| snapshot_digest(&key, snapshot) == shown;
        let plan = Migration {
            shown: state,
            chosen: &picks,
            is_shown: &is_shown,
            operation: &named,
        };
        migrate(&config, &roots, &plan, &mut |step, stage| {
            recorder.record(step, stage)
        })
    })
    .await;
    match done {
        Ok(Ok(written)) => committed(&job, &live, written, &operation).await,
        Ok(Err(why)) => refusal(&why),
        Err(_) => resolve_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "lock_write_failed",
            "the write stopped unexpectedly; whether the lock changed is not known, check the lock file",
        ),
    }
}

/// `GET /ui/api/decisions/{id}/candidates`: the files a migration offers,
/// with their content, read once into the snapshot an accept is checked
/// against. For an approver only; any other item is not found.
pub(super) async fn candidates_decision(
    State(state): State<Arc<AppState>>,
    Extension(generation): Extension<Arc<Generation>>,
    guard: Guard,
    RoutePath(id): RoutePath<String>,
) -> Response {
    let (actor, _) = match admitted_actor(&generation, &guard) {
        Ok(admitted) => admitted,
        Err(refused) => return *refused,
    };
    if !ControlPlaneRbac::authorize(&actor, ControlPlaneAction::ApproveServer).allowed {
        return resolve_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this caller may not approve capabilities",
        );
    }
    let not_found = || resolve_error(StatusCode::NOT_FOUND, "not_found", "no such migration item");
    let Some(decisions) = state.meta_mcp.decisions() else {
        return super::unavailable(&[]);
    };
    let hit = match decisions.request(&id) {
        Ok(Some(Lookup::Capability(hit))) => hit,
        Ok(_) => return not_found(),
        Err(sources) => return super::unavailable(&sources),
    };
    let listed = match &hit.found {
        Some((owner, found))
            if matches!(
                found.kind,
                FindingKind::LockMissing | FindingKind::LockCorrupt
            ) =>
        {
            (owner.clone(), found.digest.clone())
        }
        _ => return not_found(),
    };
    let (listed, shown) = listed;
    let live = state.meta_mcp.capabilities.read().clone();
    let Some(live) = live.filter(|candidate| candidate.name == listed) else {
        return not_found();
    };
    let Some((_, roots)) = live.lock_inputs() else {
        return not_found();
    };
    // One preview at a time: each reads and holds up to the snapshot bound.
    // The permit moves into the blocking job, so a request that is dropped
    // cannot free it while the scan still runs.
    let wait = std::time::Duration::from_secs(10);
    let Ok(Ok(permit)) = tokio::time::timeout(wait, PREVIEW.acquire()).await else {
        return resolve_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "candidates_busy",
            "another preview of the files is being prepared; try again in a moment",
        );
    };
    // The lock must still be in the state the item showed when the scan starts
    // and when it ends; the answer is encoded inside the job too, under the
    // permit.
    let scope = hit.item.get("scope_digest").cloned().unwrap_or(Value::Null);
    let key = decisions.digest_key();
    let scanned = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let unchanged = || live.lock_state_now().as_deref() == Some(shown.as_str());
        if !unchanged() {
            return None;
        }
        let snapshot = take(&roots);
        if !unchanged() {
            return None;
        }
        let files: Vec<Value> = snapshot.files.iter().map(Candidate::to_json).collect();
        serde_json::to_vec(&json!({
            "scope_digest": scope,
            "snapshot_digest": snapshot_digest(&key, &snapshot),
            "partial": snapshot.partial,
            "files": files,
        }))
        .ok()
    })
    .await;
    match scanned {
        Ok(Some(body)) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Ok(None) => not_found(),
        Err(_) => resolve_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "candidates_unavailable",
            "the files could not be read just now; try again",
        ),
    }
}
