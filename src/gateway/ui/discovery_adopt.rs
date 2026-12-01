// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `POST /ui/api/discovery/adopt`: one find from another client's config
//! file becomes a disabled backend in gateway.yaml (ADR-021, ADR-024).
//!
//! The caller names a find and the gateway.yaml revision it was listed
//! against; it never supplies a command, URL or value. The find is read
//! again from its client file, judged by the shared adopt rule, its literal
//! values go to the secret store, and the one locked writer splices the
//! backend in place or refuses. No answer or log line holds a value, URL,
//! argument or file text.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::super::errors::{
    classed, config_path_unavailable, config_refusal, flat_error, gate_refusal, no_config_file,
    no_reload_write, nothing_attempted, stale, structured_error,
};
use super::super::guard::Guard;
use super::super::secret_slots::{self, Store, Unopened};
use super::{Gateway, name_refusal, read_gateway};
use crate::config::SecretStoreChoice;
use crate::config_persistence::keyedit::{SlotId, Template};
use crate::config_persistence::{NOT_IN_PLACE, edit_text};
use crate::config_reload::{
    Expected, IntentKind, NO_AUDIT_LOG, Replace, ReplaceError, ReplaceOutcome, Replaced,
    SecretStep, StatusChange,
};
use crate::discovery::DiscoveredServer;
use crate::discovery::adopt::{AdoptRefusal, Adoption, Literal, adoption, refusals};
use crate::discovery::listing::{DiscoveryCache, ScanTimedOut};
use crate::gateway::router::AppState;
#[cfg(test)]
use crate::secret_store::Chosen;
use crate::secret_store::{SaveError, StoreError, Vault};

/// Test-only: the store an adopt saves into instead of the configured one,
/// as a request extension (the pattern of the injected `DiscoveryCache`).
/// Absent from every non-test build.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct AdoptStoreForTest(pub(super) Store);

/// The compute's refusal when the name is already a backend in the bytes
/// it was handed.
const MANAGED: &str = "managed";
/// The compute's refusal when the store returned a different number of
/// references than there are literals: a bug, never the caller's.
const REFERENCES: &str = "references";

/// The adopt body: a find and the revision it was listed against.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdoptBody {
    find_id: String,
    revision: String,
}

/// One refused find: every reason with its field, never a value.
fn not_adoptable(reasons: &[(&'static str, String)]) -> Response {
    let gateway_side = reasons
        .iter()
        .any(|(code, _)| matches!(*code, "managed" | "capabilities_name"));
    let status = if gateway_side {
        StatusCode::CONFLICT
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let refusals: Vec<_> = reasons
        .iter()
        .map(|(reason, field)| json!({"reason": reason, "field": field}))
        .collect();
    (
        status,
        Json(json!({"error": "not_adoptable", "refusals": refusals})),
    )
        .into_response()
}

fn fixed(status: StatusCode, message: &'static str) -> Response {
    flat_error(status, message).into_response()
}

const FAILED: &str = "the adopt did not complete";
const STORE_UNAVAILABLE: &str = "secrets.store cannot take the discovered values";

/// The writer's result as one answer. Only fixed text leaves: an inner
/// error string is never returned, and only the variant name is logged, but
/// for the guard's refusal, whose text the operator needs to fix the file.
pub(super) fn answer(name: &str, written: Result<ReplaceOutcome, ReplaceError>) -> Response {
    let failed = |variant: &'static str| {
        tracing::warn!(variant, "discovery adopt: the config write failed");
        fixed(StatusCode::INTERNAL_SERVER_ERROR, FAILED)
    };
    let class = written.as_ref().err().and_then(nothing_attempted);
    let answer = match written {
        Ok(ReplaceOutcome {
            revision: Some(revision),
            ..
        }) => (
            StatusCode::CREATED,
            Json(json!({
                "status": "adopted",
                "name": name,
                "enabled": false,
                "revision": revision.as_str(),
                "args_copied_verbatim": true,
            })),
        )
            .into_response(),
        // An add always changes the bytes; unchanged ones mean nothing was added.
        Ok(ReplaceOutcome { revision: None, .. }) => failed("unchanged"),
        Err(ReplaceError::Stale { current }) => stale(&current).into_response(),
        Err(ReplaceError::Gated(refusal)) => gate_refusal(refusal),
        Err(ReplaceError::Busy) => {
            fixed(StatusCode::CONFLICT, "the config is being written; retry")
        }
        Err(ReplaceError::Refused(why)) if why == MANAGED => {
            not_adoptable(&[("managed", "name".to_owned())])
        }
        Err(ReplaceError::Refused(why)) if why == NOT_IN_PLACE => (
            StatusCode::CONFLICT,
            Json(json!({"error": "not_in_place", "message": NOT_IN_PLACE})),
        )
            .into_response(),
        // The gateway's own posture (nothing started, 409) or the audit log
        // refusing a started intent (503): fixed text the operator can act on.
        Err(ReplaceError::NoAuditLog) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "audit_log_required", "message": NO_AUDIT_LOG})),
        )
            .into_response(),
        Err(ReplaceError::SecretBeingDeleted { .. }) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": crate::config_reload::SECRET_BEING_DELETED_CODE,
                "message": crate::config_reload::SECRET_BEING_DELETED_TEXT,
            })),
        )
            .into_response(),
        Err(ReplaceError::AuditRefused(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "audit_log_required", "message": NO_AUDIT_LOG})),
        )
            .into_response(),
        Err(ReplaceError::Refused(_)) => failed("refused"),
        Err(ReplaceError::Secrets(SaveError::Refused(StoreError::Unavailable(_)))) => {
            fixed(StatusCode::UNPROCESSABLE_ENTITY, STORE_UNAVAILABLE)
        }
        Err(ReplaceError::Secrets(_)) => failed("secrets"),
        // The adopt keeps API keys still waiting in gateway.yaml.
        Err(ReplaceError::ReloadRefused {
            class: crate::config_reload::RefusalClass::RestartPending { waiting },
            ..
        }) => super::super::errors::restart_pending(waiting.names()),
        Err(ReplaceError::ReloadRefused { .. }) => failed("reload_refused"),
        Err(ReplaceError::Unsupported(_)) => failed("unsupported"),
        Err(ReplaceError::Stage(_)) => failed("stage"),
        Err(ReplaceError::Write(_)) => failed("write"),
        // The writer refused before the target changed and left no scratch.
        Err(ReplaceError::WriterRefused { .. }) => fixed(StatusCode::CONFLICT, FAILED),
        Err(ReplaceError::RollbackFailed { .. }) => failed("rollback_failed"),
        Err(ReplaceError::Unconfirmed { .. }) => failed("unconfirmed"),
        Err(ReplaceError::Failed(_)) => failed("failed"),
        Err(ReplaceError::NoConfigFile) => no_config_file().into_response(),
        // The guard's text names the file and the fix: the server log gets
        // it, the answer never does.
        Err(ReplaceError::ConfigRefused(why)) => {
            tracing::warn!(
                variant = "config_refused",
                detail = %why,
                "discovery adopt: the config write refused gateway.yaml"
            );
            config_refusal().into_response()
        }
    };
    classed(class, answer)
}

/// Where each store reference goes: `(header?, key)`, in the order the
/// literals were saved.
type Slots = Vec<(bool, String)>;

/// The secret slot of `name`'s literal `key`: under `headers` or `env`. Its
/// display form is the secret step's field for that literal.
pub(super) fn adopt_slot(name: &str, header: bool, key: &str) -> SlotId {
    secret_slots::backend_slot(name, header, key)
}

/// The writer's compute: inserts `backend` under `name`, each literal's value
/// a slot the writer fills with its store reference once the entry exists,
/// as a splice of the current bytes. Its refusals are fixed strings
/// ([`MANAGED`], [`REFERENCES`], or [`edit_text`]'s), never anything read
/// from the file.
pub(super) fn compute(
    name: String,
    backend: crate::config::BackendConfig,
    slots: Slots,
) -> impl FnOnce(&[u8]) -> Result<Template, String> + Send {
    move |bytes| {
        let text = std::str::from_utf8(bytes).map_err(|_| "not utf-8".to_owned())?;
        let mut backend = backend;
        let mut ids = Vec::with_capacity(slots.len());
        for (header, key) in &slots {
            let id = adopt_slot(&name, *header, key);
            let map = if *header {
                &mut backend.headers
            } else {
                &mut backend.env
            };
            map.insert(key.clone(), Template::placeholder_for(&id));
            ids.push(id);
        }
        let spliced = edit_text(text, |config| {
            if config.backends.contains_key(&name) {
                return Err(MANAGED);
            }
            config.backends.insert(name, backend);
            Ok(())
        })
        .map_err(str::to_owned)?;
        Template::from_placeholders(spliced.into_bytes(), &ids).map_err(|_| REFERENCES.to_owned())
    }
}

/// The store the configured choice resolves to, or the answer when none can
/// take the values: 422 when the choice cannot be met on this host, 500
/// otherwise. The store's own message is never returned.
/// Kept for adopt's own rows, which pin its answer to each choice.
#[cfg(test)]
pub(super) fn chosen(choice: Result<Chosen, StoreError>) -> Result<Store, Box<Response>> {
    secret_slots::chosen(choice).map_err(|why| Box::new(unopened(why)))
}

/// Adopt's answer to a store that could not be opened: fixed text only.
fn unopened(why: Unopened) -> Response {
    match why {
        Unopened::Unavailable => fixed(StatusCode::UNPROCESSABLE_ENTITY, STORE_UNAVAILABLE),
        Unopened::Failed => fixed(StatusCode::INTERNAL_SERVER_ERROR, FAILED),
        Unopened::TimedOut => store_timed_out(),
    }
}

/// The store choice and the vault beside gateway.yaml (the shared opener:
/// off the async workers, bounded by the writer's wait; a 503 past it).
async fn open_store(
    configured: SecretStoreChoice,
    dir: std::path::PathBuf,
) -> Result<(Store, Result<Vault, StoreError>), Box<Response>> {
    secret_slots::open_store(configured, dir)
        .await
        .map_err(|why| Box::new(unopened(why)))
}

/// The answer when the store choice or the vault did not answer within the
/// writer's wait: retryable, and naming no store.
pub(super) fn store_timed_out() -> Response {
    fixed(
        StatusCode::SERVICE_UNAVAILABLE,
        "the secret store did not answer; retry",
    )
}

/// A `value_too_large` reason, by client field, for each literal `store`
/// cannot hold.
fn over_limit(adoption: &Adoption, store: &Store) -> Vec<(&'static str, String)> {
    let limit = store.limit();
    adoption
        .literals
        .iter()
        .filter(|literal| literal.value.as_bytes().len() > limit)
        .map(|literal| ("value_too_large", literal.field()))
        .collect()
}

/// The writer's secret step: each literal saved under its backend field.
/// A vault that cannot be opened (no home for its lock) is a 500 with fixed
/// text; the store's own message is never returned.
pub(super) fn secret_step(
    name: &str,
    literals: Vec<Literal>,
    store: Store,
    vault: Result<Vault, StoreError>,
) -> Result<SecretStep, Box<Response>> {
    let values = literals
        .into_iter()
        .map(|literal| (literal.field(), literal.value))
        .collect();
    secret_slots::secret_step(name, values, store, vault).map_err(|why| Box::new(unopened(why)))
}

/// The find a fresh scan resolved, or the answer when it did not: changed
/// since the listing (409), or the scan timed out (503).
pub(super) fn found(
    resolved: Result<Option<DiscoveredServer>, ScanTimedOut>,
) -> Result<DiscoveredServer, Box<Response>> {
    match resolved {
        Ok(Some(server)) => Ok(server),
        Ok(None) => Err(Box::new(
            (StatusCode::CONFLICT, Json(json!({"error": "find_changed"}))).into_response(),
        )),
        Err(ScanTimedOut) => Err(Box::new(fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "discovery scan timed out",
        ))),
    }
}

/// The one refusal every unreadable body gets.
fn invalid_body() -> Response {
    structured_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_body",
        "the body must be {\"find_id\", \"revision\"} and nothing else",
    )
    .into_response()
}

/// `POST /ui/api/discovery/adopt`.
pub(super) async fn adopt_discovery(
    State(state): State<Arc<AppState>>,
    injected: Option<Extension<Arc<DiscoveryCache>>>,
    #[cfg(test)] store_for_test: Option<Extension<AdoptStoreForTest>>,
    guard: Guard,
    body: Result<Json<AdoptBody>, JsonRejection>,
) -> Response {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    // Every rejection gets the same fixed text: axum's own would quote the
    // body back.
    let Ok(Json(body)) = body else {
        return invalid_body();
    };
    let Some(cache) = super::cache_for(&state, injected) else {
        return super::discovery_unavailable();
    };
    let Some(path) = state.config_path.clone() else {
        return config_path_unavailable().into_response();
    };
    let read = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || read_gateway("discovery", Some(&path))).await
    };
    let Ok(Ok(gateway)) = read else {
        return config_refusal().into_response();
    };
    let Gateway::File { revision, config } = &gateway else {
        return no_config_file().into_response();
    };
    if revision.as_str() != body.revision {
        return stale(revision).into_response();
    }
    let Some(context) = state.meta_mcp.reload_context() else {
        return no_reload_write().into_response();
    };
    let server = match found(cache.resolve(&body.find_id).await) {
        Ok(server) => server,
        Err(refused) => return *refused,
    };

    let mut reasons: Vec<(&'static str, String)> = refusals(&server)
        .into_iter()
        .map(|(refusal, field): (AdoptRefusal, String)| (refusal.code(), field))
        .collect();
    if let Some(code) = name_refusal(&gateway, &server.name) {
        reasons.push((code, "name".to_owned()));
    }
    // Judged before any store is touched: a find the adopt rule or its name
    // refuses never probes the keychain, and a store failure never hides why
    // it was refused. Only `value_too_large` needs the store, for its limit.
    if !reasons.is_empty() {
        reasons.sort_by(|a, b| a.1.cmp(&b.1));
        return not_adoptable(&reasons);
    }
    let adoption = adoption(&server);
    let dir = path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();
    let opened = if adoption.literals.is_empty() {
        None
    } else {
        match open_store(config.secrets.store, dir).await {
            Ok(opened) => Some(opened),
            Err(refused) => return *refused,
        }
    };
    #[cfg(test)]
    let opened = match (opened, store_for_test) {
        (Some((_, vault)), Some(Extension(AdoptStoreForTest(store)))) => Some((store, vault)),
        (opened, _) => opened,
    };
    if let Some((store, _)) = &opened {
        let over = over_limit(&adoption, store);
        if !over.is_empty() {
            return not_adoptable(&over);
        }
    }

    let name = server.name.clone();
    let slots: Slots = adoption
        .literals
        .iter()
        .map(|literal| (literal.header, literal.key.clone()))
        .collect();
    let step = opened.map(|(store, vault)| secret_step(&name, adoption.literals, store, vault));
    let secrets = match step.transpose() {
        Ok(secrets) => secrets,
        Err(refused) => return *refused,
    };
    let replace = Replace {
        expected: Expected::Revision(revision.clone()),
        compute: Box::new(compute(name.clone(), adoption.backend, slots)),
        replaced: Replaced::Discard,
        secrets,
        status_change: StatusChange::Refuse,
    };
    let who = super::super::admin_audit::caller_who(
        &state,
        guard.client.as_ref(),
        guard.identity.as_ref(),
    );
    answer(
        &name,
        super::super::write_audited(&state, context, replace, IntentKind::Adopt, &who).await,
    )
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "discovery_adopt_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "discovery_adopt_route_tests.rs"]
mod route_tests;
