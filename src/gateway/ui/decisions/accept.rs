// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Accepting a capability item the lock listed: one entry into the lock,
//! under the approval permission, with an audit intent before the write and
//! an outcome after it. Every refusal writes nothing.

use std::sync::Arc;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::resolve::{ResolveRequest, audit_unavailable, resolve_error};
use crate::capability::lock_write::{Plan, Refusal, Stage, Target, Written, approve};
use crate::control_plane::{
    CapabilityApprovalRecord, ControlPlaneAction, ControlPlaneActor, ControlPlaneAuditEvent,
    ControlPlaneRollbackPlan, ControlPlaneStore, LockEntryRecord,
};
use crate::decisions::{
    ApprovalStatus, CapabilityFinding, FindingKind, Outcome, OutcomeKind, Shared,
};
use crate::gateway::router::AppState;

/// What the accept knows of the item it acts on.
pub(super) struct Accepting<'a> {
    pub(super) state: &'a Arc<AppState>,
    pub(super) decisions: &'a Shared,
    pub(super) actor: &'a ControlPlaneActor,
    /// The item's id, as listed.
    pub(super) id: &'a str,
    pub(super) backend: &'a str,
    pub(super) found: &'a CapabilityFinding,
    /// For a changed item, the digest of the lock entry it replaces as the
    /// item was listed; `None` for an item that adds an entry.
    pub(super) replace: Option<&'a str>,
    /// The lock epoch the item was listed at: the writer refuses a stale one.
    pub(super) epoch: u64,
    pub(super) request: &'a ResolveRequest,
}

/// The answer for an item no accept writes (a pin mismatch has no lock key).
pub(super) fn not_available_yet() -> Response {
    resolve_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "not_available_yet",
        "approving this kind of capability is not available yet",
    )
}

/// A shadowing file has no entry to write: another entry owns its name. The
/// fix is outside the lock's API, so the answer says where.
pub(super) fn shadowed() -> Response {
    resolve_error(
        StatusCode::CONFLICT,
        "name_taken",
        "another entry in the lock owns this file's name. Change the name in this file, \
         delete it if it is only a copy (never the approved file), or edit the other \
         entry by hand. Nothing was written",
    )
}

/// A file that does not load gets no entry from an accept; the log says why.
pub(super) fn unloadable() -> Response {
    resolve_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "not_loadable",
        "this file does not load: the gateway log says why. Fix or delete the file. \
         Nothing was written",
    )
}

/// Accept a new capability into the lock.
pub(super) async fn accept(job: Accepting<'_>) -> Response {
    match job.found.kind {
        FindingKind::Unapproved => {}
        FindingKind::LockMissing | FindingKind::LockCorrupt => {
            return super::migrate::accept(job).await;
        }
        FindingKind::LockUnusable | FindingKind::LockMisplaced => {
            return super::migrate::guidance(job.found.kind);
        }
        FindingKind::Shadowing => return shadowed(),
        FindingKind::NotLoadable => return unloadable(),
    }
    let backend = job.state.meta_mcp.capabilities.read().clone();
    let Some(backend) = backend.filter(|backend| backend.name == job.backend) else {
        return not_available_yet();
    };
    let Some((config, roots)) = backend.lock_inputs() else {
        return refusal(&Refusal::NotWritable(None));
    };
    let Some(store) = job.state.control_plane_store.clone() else {
        return audit_unavailable();
    };
    let operation = operation_id(job.id, &job.request.scope_digest);
    let (found, actor_id) = (job.found.clone(), job.actor.actor_id.clone());
    let replace = job.replace.map(str::to_owned);
    let (reason, backend_name) = (job.request.reason.trim().to_owned(), job.backend.to_owned());
    let recorder = Recorder {
        store,
        actor_id,
        operation: operation.clone(),
        backend: backend_name,
        reason,
    };
    let (epoch, seen) = (job.decisions.lock_epoch(), job.epoch);
    let Some(after) = After::of(&job, &backend, &operation) else {
        return not_available_yet();
    };
    write_then_finish(after, move || {
        let target = Target {
            root: &found.root,
            relative: &found.relative,
            file_digest: &found.digest,
            lock_digest: &found.lock_digest,
            prior_digest: replace.as_deref(),
            confirmed: Some((&epoch, seen)),
        };
        approve(&config, &roots, &target, &mut |plan, stage| {
            recorder.record(plan, stage)
        })
    })
    .await
}

/// An id shared by an approval's intent and outcome events: unique per
/// attempt, whatever the clock says, by a process counter. The random nonce
/// keeps two ids apart across a restart with a failed clock; it is not a
/// secret and never authorises anything.
pub(super) fn operation_id(item_id: &str, scope_digest: &str) -> String {
    use rand::RngExt as _;
    static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let attempt = ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[allow(clippy::disallowed_methods, reason = "id")]
    let nonce: u64 = rand::rng().random();
    let now = crate::clock::utc_now()
        .map(|at| at.to_rfc3339())
        .unwrap_or_default();
    let digest = crate::hashing::sha256_hex(
        format!("{item_id}\0{scope_digest}\0{now}\0{attempt}\0{nonce}").as_bytes(),
    );
    format!("cap-{}", &digest[..24])
}

/// Writes an approval's audit events to the governance audit.
pub(super) struct Recorder {
    pub(super) store: Arc<dyn ControlPlaneStore>,
    pub(super) actor_id: String,
    pub(super) operation: String,
    pub(super) backend: String,
    pub(super) reason: String,
}

impl Recorder {
    /// Append the event for `stage`; whether it was recorded.
    pub(super) fn record(&self, plan: &Plan, stage: &Stage) -> bool {
        let entry = LockEntryRecord {
            sha256: plan.entry.sha256.clone(),
            name: plan.entry.name.clone(),
        };
        let prior = plan.prior.as_ref().map(|prior| LockEntryRecord {
            sha256: prior.sha256.clone(),
            name: prior.name.clone(),
        });
        let intent = CapabilityApprovalRecord::intent(
            self.operation.clone(),
            plan.root.clone(),
            plan.relative.clone(),
            entry,
            prior,
            plan.prior_lock_digest.clone(),
        );
        let (word, record) = match stage {
            Stage::Intent => ("intent", intent),
            Stage::Committed(digest) => ("committed", intent.outcome(Some(digest.clone()))),
            Stage::Failed => ("failed", intent.outcome(None)),
        };
        let event = ControlPlaneAuditEvent {
            event_id: format!("{}-{word}", self.operation),
            actor_id: self.actor_id.clone(),
            action: ControlPlaneAction::ApproveServer,
            target_id: format!("capability_lock:{}", self.backend),
            reason: format!("capability approval {word}: {}", self.reason),
            rollback: if plan.root.is_empty() && plan.prior_lock_digest != "missing" {
                ControlPlaneRollbackPlan {
                    summary: "undo the capability lock repair".to_owned(),
                    step: format!(
                        "stop the gateway; if capabilities.lock still has the digest the \
                         committed record names, replace it with the kept copy \
                         capabilities.lock.prior-{}, otherwise it was edited since and is \
                         yours to judge; then start the gateway",
                        self.operation
                    ),
                }
            } else if plan.root.is_empty() {
                ControlPlaneRollbackPlan {
                    summary: "undo the capability lock migration".to_owned(),
                    step: "stop the gateway; if capabilities.lock still has the digest the \
                           committed record names, remove it to return to no lock, otherwise it \
                           was edited since and is yours to judge; then start the gateway"
                        .to_owned(),
                }
            } else if plan.prior.is_some() {
                ControlPlaneRollbackPlan {
                    summary: "restore the prior entry of the capability lock".to_owned(),
                    step: "stop the gateway; if capabilities.lock still has the digest this \
                           operation's committed record names, put back the prior entry that \
                           record names for this key and no other change, otherwise the lock \
                           was edited since and is yours to judge first; then start the gateway"
                        .to_owned(),
                }
            } else {
                ControlPlaneRollbackPlan {
                    summary: "remove the approved entry from the capability lock".to_owned(),
                    step: "restart the gateway to reset the sticky lock after restoring the prior \
                           lock; the typed record names the prior entry and the written lock's \
                           digest"
                        .to_owned(),
                }
            },
            grant_change: None,
            ui_decision: None,
            capability_approval: Some(record),
        };
        self.store.append_audit(&event).is_ok()
    }
}

/// What the work after a lock write needs, owned, so it runs in a task of
/// its own that a client going away cannot stop.
pub(super) struct After {
    decisions: Arc<Shared>,
    live: Arc<crate::capability::CapabilityBackend>,
    backend: String,
    id: String,
    kind: FindingKind,
    /// The accepted finding's root, path and digest; none for a lock item.
    accepted: Option<(String, String, String)>,
    scope_digest: String,
    operation: String,
}

impl After {
    /// From the accept `job` on `live`, under `operation`; `None` while the
    /// gateway holds no decision set.
    pub(super) fn of(
        job: &Accepting<'_>,
        live: &Arc<crate::capability::CapabilityBackend>,
        operation: &str,
    ) -> Option<Self> {
        let found = job.found;
        let (root, relative) = (found.root.clone(), found.relative.clone());
        let key = (root, relative, found.digest.clone());
        let accepted = (!found.kind.about_the_lock()).then_some(key);
        Some(Self {
            decisions: Arc::clone(job.state.meta_mcp.decisions()?),
            live: Arc::clone(live),
            backend: job.backend.to_owned(),
            id: job.id.to_owned(),
            kind: found.kind,
            accepted,
            scope_digest: job.request.scope_digest.clone(),
            operation: operation.to_owned(),
        })
    }
}

/// Run `write` and all that follows it as one detached task; the handler only
/// waits for the answer. If the write or the work after it stops unexpectedly
/// (a panic), the task itself reads the lock again and turns off what it
/// refuses before the error answer, so a client gone by then changes nothing.
pub(super) async fn write_then_finish(
    after: After,
    write: impl FnOnce() -> Result<Written, Refusal> + Send + 'static,
) -> Response {
    let task = tokio::spawn(async move {
        let live = Arc::clone(&after.live);
        let finished = match tokio::task::spawn_blocking(write).await {
            Ok(Ok(written)) => {
                let finishing = std::panic::AssertUnwindSafe(finish(after, written));
                futures::FutureExt::catch_unwind(finishing).await.ok()
            }
            Ok(Err(why)) => return Err(why),
            Err(_) => None,
        };
        if finished.is_none() {
            // The lock may be renamed by now: judged by it, not the old one.
            live.refresh_lock().await;
            live.sweep_refused().await;
        }
        Ok(finished)
    });
    struct Cancel(tokio::task::AbortHandle);
    impl Drop for Cancel {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _with_the_request = Cancel(task.abort_handle());
    match task.await {
        Ok(Ok(Some(body))) => Json(body).into_response(),
        Ok(Err(why)) => refusal(&why),
        Ok(Ok(None)) | Err(_) => resolve_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "lock_write_failed",
            "the write stopped unexpectedly; whether the lock changed is not known, check the lock file",
        ),
    }
}

/// After the write, with the sidecar still held: keep the written lock in
/// force unless the disk shows another, turn off what it refuses, reload,
/// retire the finding accepted, and remember the outcome for a retry whose
/// answer was lost. The answer.
async fn finish(after: After, written: Written) -> serde_json::Value {
    let After {
        decisions,
        live: backend,
        backend: name,
        id,
        kind,
        accepted,
        scope_digest,
        operation,
    } = after;
    backend.refresh_after_write(written.lock.clone()).await;
    let off = backend.sweep_refused().await;
    // Before the reload: a finding it makes afresh for the same bytes under a
    // newer lock stays, and a failed reload still leaves this one retired.
    if let Some((root, relative, digest)) = &accepted {
        backend.retire_finding(root, relative, digest);
    }
    let reloaded = match backend.reload().await {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(%error, "the capability reload after an approval failed");
            false
        }
    };
    // The scan reads files: off the async workers. A failed read leaves the
    // changes as they were rather than emptying them.
    let current = tokio::task::spawn_blocking({
        let backend = Arc::clone(&backend);
        move || super::capability_changes(&backend)
    })
    .await
    .ok();
    decisions.update(|set| {
        set.set_capability_findings(&name, backend.held_lock_files());
        if let (Some((changes, unjudged)), Ok(now)) = (current, crate::clock::utc_now()) {
            set.set_capability_unreadable(&name, unjudged);
            set.set_capability_changes(&name, changes, now);
        }
        set.republish();
    });
    // Only an event that was appended is cited; otherwise the intent stands
    // and the lock file is the ground truth.
    let event_id = if written.recorded {
        format!("{operation}-committed")
    } else {
        format!("{operation}-intent")
    };
    let status = ApprovalStatus {
        audit_recorded: written.recorded,
        reloaded,
        off,
    };
    decisions.remember(
        &id,
        Outcome {
            kind: if kind.about_the_lock() {
                OutcomeKind::Migration
            } else {
                OutcomeKind::Capability
            },
            event_id: event_id.clone(),
            scope_digest,
            status: Some(status.clone()),
        },
    );
    tracing::info!(
        capability = %written.entry.name,
        lock = %written.lock_digest,
        "a capability was approved into the lock"
    );
    drop(written);
    answer(&event_id, &status, false)
}

/// The answer to an accept, first or replayed: `audit_recorded` says whether
/// the outcome event was appended (if not, `event_id` is the intent's) and
/// `reloaded` whether the reload right after the lock commit worked, and
/// `off` the files the accept stopped serving because the lock refuses them.
pub(super) fn answer(
    event_id: &str,
    status: &ApprovalStatus,
    already_recorded: bool,
) -> serde_json::Value {
    let mut body = json!({
        "ok": true,
        "action": "accept",
        "event_id": event_id,
        "audit_recorded": status.audit_recorded,
        "reloaded": status.reloaded,
        "off": status.off,
    });
    if already_recorded {
        body["already_recorded"] = json!(true);
    }
    body
}

/// The gateway cannot write this lock: 409, with the one lock line the
/// accept would have written, to add by hand, when the writer re-read the lock
/// and the file and both were still what the approver was shown. It is built
/// by the writer from those fresh reads, after the permission, the item and
/// its scope digest were checked, so it is never stale and names no root or
/// config directory.
fn not_writable(line: Option<&str>) -> Response {
    let mut body = json!({
        "error": "lock_not_writable",
        "message": "the gateway cannot write this lock; once it can, open the item again",
    });
    if let Some(line) = line {
        body["message"] = json!("the gateway cannot write this lock; add the entry by hand");
        body["entry_to_add"] = json!(line);
    }
    (StatusCode::CONFLICT, Json(body)).into_response()
}

/// The answer for a refusal: always 409 where what the operator saw is no
/// longer what is there, and nothing was written.
pub(super) fn refusal(why: &Refusal) -> Response {
    let (status, code, message) = match why {
        Refusal::Changed => (
            StatusCode::CONFLICT,
            "scope_changed",
            "the capability or the lock changed since it was listed; nothing was written. \
             Reload the list, then try again",
        ),
        Refusal::NotConfigured => (
            StatusCode::CONFLICT,
            "scope_changed",
            "the root for this approval is no longer configured; nothing was written",
        ),
        Refusal::Busy => (
            StatusCode::CONFLICT,
            "busy",
            "the lock is being changed; retry",
        ),
        Refusal::NotWritable(line) => return not_writable(line.as_deref()),
        Refusal::TooLarge => (
            StatusCode::CONFLICT,
            "lock_too_large",
            "the lock would pass its size limit; nothing was written",
        ),
        Refusal::NameTaken => (
            StatusCode::CONFLICT,
            "name_taken",
            "another entry already holds this capability name; nothing was written",
        ),
        Refusal::NotLoadable(why) => {
            tracing::debug!(%why, "an approved file did not parse");
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_loadable",
                "the file does not parse as a capability; nothing was written",
            )
        }
        Refusal::NotSelectable => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_selectable",
            "a chosen file is not one the snapshot offers, or does not parse; nothing was written",
        ),
        Refusal::Audit => return audit_unavailable(),
        Refusal::Io(error) => {
            tracing::warn!(%error, "the capability lock could not be written");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "lock_write_failed",
                "the lock could not be written; nothing was changed",
            )
        }
    };
    resolve_error(status, code, message)
}
