// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Accepting a changed item: the entry at the file's key is replaced by one
//! for the bytes shown. It goes through the same writer and audit path as an
//! add; the only difference is the entry it names as being replaced.

use std::sync::Arc;

use axum::response::Response;

use super::accept::{Accepting, accept, not_available_yet, shadowed};
use super::resolve::ResolveRequest;
use crate::control_plane::ControlPlaneActor;
use crate::decisions::{CapabilityFinding, CapabilityHit, ChangeReason, FindingKind, Shared};
use crate::gateway::router::AppState;

/// Accept the change the changed item `id` lists, as `hit` found it.
pub(super) async fn accept_change(
    state: &Arc<AppState>,
    decisions: &Shared,
    actor: &ControlPlaneActor,
    id: &str,
    hit: &CapabilityHit,
    request: &ResolveRequest,
) -> Response {
    let Some((backend, change)) = &hit.change else {
        return not_available_yet();
    };
    // No lock key: a pin mismatch, which the lock-state items answer for.
    let Some(key) = &change.key else {
        return not_available_yet();
    };
    // A file with no entry that carries a reserved name has nothing to replace.
    if key.reason == ChangeReason::Shadowing {
        return shadowed();
    }
    // The same facts an add acts on; the kind only passes the accept's match.
    let found = CapabilityFinding {
        file: change.file.clone(),
        root: key.root.clone(),
        relative: key.relative.clone(),
        digest: change.actual.clone(),
        lock_digest: key.lock_digest.clone(),
        name: change.loaded_as.clone().unwrap_or_default(),
        kind: FindingKind::Unapproved,
    };
    accept(Accepting {
        state,
        decisions,
        actor,
        id,
        backend,
        found: &found,
        replace: Some(&key.expected),
        epoch: hit.epoch,
        request,
    })
    .await
}
