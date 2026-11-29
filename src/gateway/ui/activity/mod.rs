// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Activity page's reads and exports over the transparency logs: the
//! invocation log and the governance log, newest first, as rows built from a
//! per-kind allowlist.

// Widened within the UI so the status report decides Activity access with
// the resolver the routes use, not a copy of its role rules.
pub(in crate::gateway::ui) mod access;
mod answer;
/// The bounded counting scan, and the Policies screen's hits per rule.
pub(in crate::gateway::ui) mod counts;
mod csv;
mod cursor;
mod export;
pub(in crate::gateway::ui) mod forward;
mod joiner;
mod key_lookup;
mod read_state;
mod reader;
mod receipt;
mod receipt_scan;
/// The decision set's startup read of one record kind.
pub(super) mod replay;
mod rows;
mod seek;
mod strict_scan;

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Extension, FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use self::access::{Access, Refused};
use self::answer::{DELIVERY_WINDOW, Effect, SCOPE_LABEL, SUPPORTED_EFFECTS};
use self::reader::Limits;
use self::rows::{FeedOutcome, Filter, row};
use super::AppState;
use super::errors::{auth_required, flat_error};
use super::guard::Guard;
use crate::config_reload::Generation;
use crate::gateway::routes;

/// Rows per page unless the caller asks for fewer or more.
const DEFAULT_LIMIT: usize = 50;
/// The most rows one page returns.
const MAX_LIMIT: usize = 200;
/// The most bytes one page examines; a sparse filter past it gets
/// `scan_exhausted` and a token to keep looking.
const PAGE_SCAN_BYTES: u64 = 8 << 20;

/// The outcomes the list can filter on today.
const SUPPORTED_OUTCOMES: [&str; 4] = ["ok", "failed", "blocked", "cleaned"];

pub(super) fn activity_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(routes::UI_ACTIVITY, get(list))
        .route(routes::UI_ACTIVITY_EXPORT, get(export_route))
        .route(routes::UI_ACTIVITY_COUNTS, get(counts::counts_route))
        .route(routes::UI_ACTIVITY_RECEIPT, get(receipt_route))
        .route(routes::UI_KEY_SERVER_LOOKUP_EMAIL, post(key_lookup::lookup))
}

/// The list's query, as sent. Parsed by [`parse`].
#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    outcome: Option<String>,
    effect: Option<String>,
    server: Option<String>,
    caller: Option<String>,
    rule: Option<String>,
    q: Option<String>,
    from: Option<String>,
    to: Option<String>,
    cursor: Option<String>,
    limit: Option<String>,
}

/// The logs a page reads, and the secret that checks their signatures.
struct Logs {
    invocation: PathBuf,
    governance: Option<PathBuf>,
    secret: Option<Vec<u8>>,
}

impl Logs {
    /// The anchors and secret one request checks rows with.
    fn check(&self) -> rows::Check<'_> {
        rows::Check::new(
            self.secret.as_deref(),
            &self.invocation,
            self.governance.as_deref(),
        )
    }
}

fn logs(state: &AppState) -> Option<Logs> {
    let invocation = state.transparency_log.as_ref()?.path();
    let governance = state
        .control_plane_store
        .as_ref()
        .and(state.control_plane_base.as_ref())
        .map(|base| {
            base.path
                .join(crate::control_plane::role_mapping::GOVERNANCE_LOG_FILE)
        });
    Some(Logs {
        invocation,
        governance,
        secret: verification_secret(&state.live_config),
    })
}

/// The invocation log and the governance log, as every Activity read finds
/// them; `None` when this gateway keeps no transparency log.
pub(in crate::gateway::ui) fn log_paths(state: &AppState) -> Option<(PathBuf, Option<PathBuf>)> {
    logs(state).map(|l| (l.invocation, l.governance))
}

/// The key rows' HMACs are checked with: the one the logger runs with. A
/// reload changes the configured key, not the running logger's, so a key
/// loaded but not yet running would read every row as invalid.
fn verification_secret(live: &crate::config_reload::LiveConfig) -> Option<Vec<u8>> {
    let secret = &live.running().security.transparency_log.shared_secret;
    (!secret.is_empty()).then(|| secret.clone().into_bytes())
}

/// An early answer from a parsing or admission step. Boxed: a `Response`
/// is large, and the happy path should not carry its size.
type Early = Box<Response>;

fn bad_request(body: Value) -> Response {
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn refused(r: Refused) -> Response {
    match r {
        Refused::Unauthenticated => auth_required(StatusCode::UNAUTHORIZED).into_response(),
        Refused::Forbidden => flat_error(
            StatusCode::FORBIDDEN,
            "Activity needs an admin credential or an OIDC identity mapped to a role",
        )
        .into_response(),
    }
}

/// The caller's access and the logs to read, or the refusal. The role is the
/// one the request's pinned generation maps (ADR-023).
fn admit(
    state: &AppState,
    generation: &Generation,
    guard: &Guard,
) -> Result<(Access, Logs), Early> {
    let mapping = &generation.config().control_plane.role_mapping;
    let access = guard.admit_activity(|client, identity| {
        access::resolve(client, identity, mapping).map_err(|r| Box::new(refused(r)))
    })?;
    let logs = logs(state).ok_or_else(|| {
        Box::new(
            flat_error(StatusCode::NOT_FOUND, "no transparency log is configured").into_response(),
        )
    })?;
    Ok((access, logs))
}

/// An Activity request admitted as each Activity route admits it. The pinned
/// generation, the guard and then the route's own input `T` (its query or its
/// path) are taken in that order, so a malformed query is still refused before
/// [`admit`] decides the caller's access.
struct Admitted<T> {
    access: Access,
    logs: Logs,
    input: T,
}

impl<T: FromRequestParts<Arc<AppState>>> FromRequestParts<Arc<AppState>> for Admitted<T> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        let Extension(generation) = Extension::<Arc<Generation>>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let guard = Guard::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let input = T::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let (access, logs) = admit(state, &generation, &guard).map_err(|r| *r)?;
        Ok(Self {
            access,
            logs,
            input,
        })
    }
}

/// Run a blocking read off the async runtime, holding one of `reads`' slots
/// (the state's [`ProcessFacts::activity_reads`]); a read beyond the limit waits
/// its turn. The slot moves into the blocking closure, so it is held until the
/// read itself finishes, even when the caller stops waiting.
///
/// [`ProcessFacts::activity_reads`]: crate::gateway::router::ProcessFacts::activity_reads
async fn blocking(
    reads: &Arc<tokio::sync::Semaphore>,
    read: impl FnOnce() -> Response + Send + 'static,
) -> Response {
    let Ok(permit) = Arc::clone(reads).acquire_owned().await else {
        return flat_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the activity read failed",
        )
        .into_response();
    };
    tokio::task::spawn_blocking(move || {
        let _held = permit;
        read()
    })
    .await
    .unwrap_or_else(|_| {
        flat_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the activity read failed",
        )
        .into_response()
    })
}

/// What one live-stream read is given: the list's page byte budget, and the
/// key the rows' HMACs are checked with, resolved as the list resolves it.
pub(in crate::gateway::ui) struct StreamRead {
    pub(in crate::gateway::ui) bytes: u64,
    pub(in crate::gateway::ui) secret: Option<Vec<u8>>,
}

/// Run one live-stream read under the same gate as the list, the receipt and
/// the export. The permit moves into the blocking closure, so it is held
/// until the read itself finishes, even when the caller stops waiting.
pub(in crate::gateway::ui) async fn stream_read<T: Send + 'static>(
    state: &AppState,
    read: impl FnOnce(StreamRead) -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    let given = StreamRead {
        bytes: PAGE_SCAN_BYTES,
        secret: verification_secret(&state.live_config),
    };
    let permit = Arc::clone(state.process.activity_reads())
        .acquire_owned()
        .await
        .map_err(|_| std::io::Error::other("the activity read gate is closed"))?;
    tokio::task::spawn_blocking(move || {
        let _held = permit;
        read(given)
    })
    .await
    .map_err(|_| std::io::Error::other("the activity read did not finish"))?
}

async fn list(State(state): State<Arc<AppState>>, read: Admitted<Query<ListQuery>>) -> Response {
    let Admitted {
        access,
        logs,
        input: Query(query),
    } = read;
    blocking(state.process.activity_reads(), move || {
        list_page(&logs, &access, &query)
    })
    .await
}

fn not_kept() -> Response {
    flat_error(StatusCode::NOT_FOUND, "no such entry in the kept log").into_response()
}

async fn receipt_route(
    State(state): State<Arc<AppState>>,
    read: Admitted<Path<String>>,
) -> Response {
    let Admitted {
        access,
        logs,
        input: Path(id),
    } = read;
    let Some(id) = receipt::parse_id(&id) else {
        return not_kept();
    };
    let log = match id.log {
        reader::Which::Invocation => logs.invocation.clone(),
        reader::Which::Governance => match logs.governance.clone() {
            Some(path) => path,
            None => return not_kept(),
        },
    };
    blocking(
        state.process.activity_reads(),
        move || match receipt::receipt(&log, &id, &access, &logs.check()) {
            Ok(Some(body)) => Json(body).into_response(),
            Ok(None) => not_kept(),
            Err(error) => {
                tracing::warn!(%error, "activity receipt read failed");
                flat_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the activity log could not be read",
                )
                .into_response()
            }
        },
    )
    .await
}

/// A parsed query: the filter, the page size, and where to resume.
struct Parsed {
    filter: Filter,
    limit: usize,
    cursor: Option<reader::Cursor>,
    /// A token was sent but is not this process's: read from the newest row.
    token_reset: bool,
}

fn time(
    field: &str,
    value: Option<&str>,
) -> Result<Option<chrono::DateTime<chrono::FixedOffset>>, Early> {
    value
        .map(|t| {
            chrono::DateTime::parse_from_rfc3339(t).map_err(|_| {
                Box::new(bad_request(
                    json!({"error": format!("`{field}` must be an RFC 3339 time")}),
                ))
            })
        })
        .transpose()
}

fn parse(q: &ListQuery) -> Result<Parsed, Early> {
    let outcome = match q.outcome.as_deref() {
        // `cleaned` filters on the joined effect, not on a call's outcome.
        None | Some("cleaned") => None,
        Some("ok") => Some(FeedOutcome::Ok),
        Some("failed") => Some(FeedOutcome::Failed),
        Some("blocked") => Some(FeedOutcome::Blocked),
        Some(_) => {
            return Err(Box::new(bad_request(json!({
                "error": "outcome not supported",
                "supported": SUPPORTED_OUTCOMES,
            }))));
        }
    };
    let effect = match q.effect.as_deref().map(Effect::parse) {
        None => None,
        Some(Some(e)) => Some(e),
        Some(None) => {
            return Err(Box::new(bad_request(json!({
                "error": "effect not supported",
                "supported": SUPPORTED_EFFECTS,
            }))));
        }
    };
    let limit = match q.limit.as_deref() {
        None => DEFAULT_LIMIT,
        Some(l) => match l.parse::<usize>() {
            Ok(n) if (1..=MAX_LIMIT).contains(&n) => n,
            _ => {
                return Err(Box::new(bad_request(
                    json!({"error": format!("`limit` must be 1 to {MAX_LIMIT}")}),
                )));
            }
        },
    };
    let cursor = q.cursor.as_deref().map(cursor::decode);
    Ok(Parsed {
        filter: Filter {
            outcome,
            cleaned: q.outcome.as_deref() == Some("cleaned"),
            effect,
            server: q.server.clone(),
            caller: q.caller.clone(),
            q: q.q.clone(),
            rule: q.rule.clone(),
            from: time("from", q.from.as_deref())?,
            to: time("to", q.to.as_deref())?,
        },
        limit,
        token_reset: matches!(cursor, Some(None)),
        cursor: cursor.flatten(),
    })
}

/// One page of the list. Blocking: it reads the log files.
fn list_page(logs: &Logs, access: &Access, query: &ListQuery) -> Response {
    let parsed = match parse(query) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let limits = Limits {
        matches: parsed.limit,
        bytes: PAGE_SCAN_BYTES,
    };
    let check = logs.check();
    // Read before the head is opened: the read's `as_of` is a floor.
    let start = read_state::read_start();
    let read = |cursor: Option<&reader::Cursor>| {
        read_state::list_read(logs, &check, access, &parsed.filter, limits, cursor)
    };
    // Only a caller who may see save rows is handed the open set; anyone else
    // gets a token marked as made without it. A seeing caller who presents
    // such a token restarts at the head: continuing with no set would list a
    // save whose outcome that read passed as unfinished.
    let sees_saves = mutant!(
        "d4b",
        !matches!(access, Access::All),
        mutant!(
            "d4c",
            access.scope() != access::AccessScope::Scoped,
            matches!(access, Access::All)
        )
    );
    let withheld = mutant!(
        "d4h",
        false,
        sees_saves && parsed.cursor.as_ref().is_some_and(|c| c.open_withheld)
    );
    let mut cursor_reset = withheld;
    let mut first = read(parsed.cursor.as_ref().filter(|_| !withheld));
    // A token whose segment is gone restarts at the head: a new read, so
    // none of the saves the token left open is above it. Read again with
    // none open, rather than pair against ids from the abandoned read.
    if let Ok((page, ..)) = &first
        && page.cursor_reset
    {
        cursor_reset = true;
        if parsed.cursor.as_ref().is_some_and(|c| !c.open.is_empty()) {
            first = read(None);
        }
    }
    let (page, answers, counts) = match first {
        Ok(read) => read,
        Err(error) => {
            tracing::warn!(%error, "activity read failed");
            return flat_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the activity log could not be read",
            )
            .into_response();
        }
    };
    let continued = parsed.cursor.as_ref().filter(|_| !cursor_reset);
    let as_of = read_state::as_of(continued.and_then(|c| c.as_of.as_deref()), start);
    debug_assert_eq!(answers.len(), page.lines.len());
    let rows: Vec<Value> = page
        .lines
        .iter()
        .zip(&answers)
        .filter_map(|(line, j)| {
            let mut built = row(line, &check, j)?;
            read_state::stamp(&mut built, line, as_of);
            Some(built)
        })
        .collect();
    let next_cursor = page.next.clone().map(|mut next| {
        let as_of_text = as_of.map(|t| t.to_rfc3339());
        let sealed_first = mutant!(
            "d4d",
            {
                let mut early = next.clone();
                early.open = counts.open_ids();
                early.as_of = as_of_text.clone();
                Some(cursor::encode(&early))
            },
            None
        );
        if mutant!("d4a", false, mutant!("d4k", true, sees_saves)) {
            next.open = counts.open_ids();
            next.open_withheld = mutant!("d4j", true, false);
        } else {
            next.open = mutant!(
                "d4e",
                parsed
                    .cursor
                    .as_ref()
                    .map(|c| c.open.clone())
                    .unwrap_or_default(),
                Vec::new()
            );
            next.open_withheld = mutant!("d4i", false, true);
        }
        next.as_of = as_of_text;
        if let Some(token) = sealed_first {
            return token;
        }
        cursor::encode(&next)
    });
    Json(json!({
        // Which Access this page applied. Status's admin flag does not say so.
        "access": access.scope(),
        "rows": rows,
        // When this read began: an unfinished save's age is judged against it.
        "as_of": as_of.map(|t| t.to_rfc3339()),
        // Log-wide, even when every row here is valid.
        "signing_anchor": {
            "invocation": check.report(reader::Which::Invocation),
            "governance": check.report(reader::Which::Governance),
        },
        "next_cursor": next_cursor,
        "scan_exhausted": page.scan_exhausted,
        "cursor_reset": cursor_reset || parsed.token_reset,
        "unreadable_lines": page.unreadable.len(),
        "order": "recorded",
        "join_incomplete": counts.join_incomplete,
        "answer_integrity_failed": counts.answer_integrity_failed,
        "answer_integrity_unattributed": counts.unattributed(),
        "delivery_beyond_window": counts.delivery_beyond_window,
        "delivery_window_bytes": DELIVERY_WINDOW,
        "answer_integrity_scope": SCOPE_LABEL,
    }))
    .into_response()
}

/// The export's query: the list's filters and the format.
#[derive(Debug, Default, Deserialize)]
struct ExportQuery {
    #[serde(flatten)]
    list: ListQuery,
    format: Option<String>,
}

/// The filters an export ran under, as sent, for its manifest.
fn filters_sent(q: &ListQuery) -> Value {
    json!({
        "outcome": q.outcome, "effect": q.effect, "server": q.server, "caller": q.caller,
        "q": q.q, "rule": q.rule, "from": q.from, "to": q.to,
    })
}

async fn export_route(
    State(state): State<Arc<AppState>>,
    read: Admitted<Query<ExportQuery>>,
) -> Response {
    let Admitted {
        access,
        logs,
        input: Query(query),
    } = read;
    let signer = state.meta_mcp.public_provenance_signer();
    blocking(state.process.activity_reads(), move || {
        export_response(&logs, &access, &query, signer.as_deref())
    })
    .await
}

/// One export. NDJSON is signed with the provenance key and refused without
/// one; the gateway never makes a key nobody publishes. CSV is unsigned.
fn export_response(
    logs: &Logs,
    access: &Access,
    query: &ExportQuery,
    signer: Option<&crate::trust::provenance_public::ProvenancePublicSigner>,
) -> Response {
    use axum::http::header;
    let parsed = match parse(&query.list) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let csv = match query.format.as_deref() {
        None | Some("ndjson") => false,
        Some("csv") => true,
        Some(_) => return bad_request(json!({"error": "`format` is ndjson or csv"})),
    };
    let signer = match (csv, signer) {
        (false, None) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": format!(
                        "{} is not set: the NDJSON export is signed and this gateway has no signing key",
                        crate::trust::provenance_public::PROVENANCE_SEED_ENV
                    ),
                    "csv": "CSV is unsigned: evidence to read, not to verify",
                })),
            )
                .into_response();
        }
        (_, signer) => signer,
    };
    let size = if csv {
        export::csv_size
    } else {
        export::ndjson_size
    };
    // The cap covers the whole download: room is kept for the framing.
    let framing = if csv {
        export::csv_framing()
    } else {
        export::MANIFEST_RESERVE
    };
    let caps = export::Caps {
        bytes: export::CAPS.bytes - framing,
        ..export::CAPS
    };
    let collected = match export::collect(
        &logs.invocation,
        logs.governance.as_deref(),
        &parsed.filter,
        access,
        &logs.check(),
        caps,
        size,
    ) {
        Ok(c) => c,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
            return flat_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "the log rotated past this export while it ran; start it again",
            )
            .into_response();
        }
        Err(error) => {
            tracing::warn!(%error, "activity export read failed");
            return flat_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the activity log could not be read",
            )
            .into_response();
        }
    };
    match signer {
        Some(signer) if !csv => (
            [
                (header::CONTENT_TYPE, "application/x-ndjson"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"activity.ndjson\"",
                ),
            ],
            export::ndjson(&collected, filters_sent(&query.list), signer),
        )
            .into_response(),
        _ => (
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"activity.csv\"",
                ),
            ],
            export::csv(&collected),
        )
            .into_response(),
    }
}

#[cfg(test)]
#[path = "answer_alloc_tests.rs"]
mod answer_alloc_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_budget_tests.rs"]
mod answer_budget_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_export2_tests.rs"]
mod answer_export2_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_export3_tests.rs"]
mod answer_export3_tests;
#[cfg(test)]
#[path = "answer_export_tests.rs"]
mod answer_export_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_far_tests.rs"]
mod answer_far_tests;
#[cfg(test)]
#[path = "answer_fixture_tests.rs"]
mod answer_fixture;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_integrity2_tests.rs"]
mod answer_integrity2_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_integrity_tests.rs"]
mod answer_integrity_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_joiner_tests.rs"]
mod answer_joiner_tests;
#[cfg(test)]
#[path = "answer_list_tests.rs"]
mod answer_list_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_page_tests.rs"]
mod answer_page_tests;
#[cfg(test)]
#[path = "answer_profile_tests.rs"]
mod answer_profile_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_progress_tests.rs"]
mod answer_progress_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_reach_tests.rs"]
mod answer_reach_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_receipt2_tests.rs"]
mod answer_receipt2_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_receipt3_tests.rs"]
mod answer_receipt3_tests;
#[cfg(test)]
#[path = "answer_receipt_tests.rs"]
mod answer_receipt_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_segment_tests.rs"]
mod answer_segment_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_stream_tests.rs"]
mod answer_stream_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_unattributed_tests.rs"]
mod answer_unattributed_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "answer_window_tests.rs"]
mod answer_window_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "counts_tests.rs"]
mod counts_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "decision_export_tests.rs"]
mod decision_export_tests;
#[cfg(test)]
#[path = "decision_fixtures_tests.rs"]
mod decision_fixtures;
#[cfg(tp5)]
#[cfg(test)]
#[path = "decision_receipt_tests.rs"]
mod decision_receipt_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "list_tests.rs"]
mod list_tests;
#[cfg(tp5)]
#[cfg(test)]
#[cfg(feature = "firewall")]
#[path = "policy_hits2_tests.rs"]
mod policy_hits2_tests;
#[cfg(tp5)]
#[cfg(test)]
#[cfg(feature = "firewall")]
#[path = "policy_hits_tests.rs"]
mod policy_hits_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "refusal_tests.rs"]
mod refusal_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "scan_window_tests.rs"]
mod scan_window_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "scope_tests.rs"]
mod scope_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "security_tests.rs"]
mod security_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "sigstate_tests.rs"]
mod sigstate_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "key_lookup_route_tests.rs"]
mod key_lookup_route_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "save_rows_tests.rs"]
mod save_rows_tests;
