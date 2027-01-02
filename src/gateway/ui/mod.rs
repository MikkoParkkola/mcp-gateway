// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Embedded web UI for the MCP Gateway.
//!
//! Serves a single-page HTML dashboard from the same axum server,
//! with JSON API endpoints for live status, tools, and configuration.
//! Also exposes `GET /dashboard` — a self-contained operator dashboard
//! rendered as inline HTML with automatic 5-second refresh.
//!
//! All UI code is gated behind the `webui` feature flag.

mod access_report;
mod access_table;
/// Every admin route refuses a backend-scoped admin.
#[cfg(tp3)]
#[cfg(test)]
mod admin_scope_tests;
#[cfg(test)]
pub(in crate::gateway) use self::access_table::plain_rows;
mod activity;
pub mod admin_audit;
pub mod backend_ops;
pub mod backends;
pub mod capabilities;
mod cli_login;
/// Every web UI change has a CLI form; CLI commands and config writes are
/// classified for remote use.
#[cfg(test)]
pub(crate) mod cli_parity_tests;
mod config_file;
mod config_history;
/// Every UI API answer type is classified for the api command.
#[cfg(tp3)]
#[cfg(test)]
mod content_types_tests;
pub mod control_plane;
#[cfg(feature = "cost-governance")]
mod costs_settings;
#[cfg(feature = "cost-governance")]
mod costs_standing;
mod dashboard;
pub(in crate::gateway) mod decisions;
mod discovery;
mod errors;
/// The `OpenAPI` import's refusal sentences, for `gateway::test_helpers`.
pub(in crate::gateway) use errors::{CAPABILITIES_OFF, DIGEST_REQUIRED, DOCUMENT_CHANGED};
mod events;
mod gateway_health;
mod gateway_status;
mod gateway_upgrade;
mod guard;
mod history;
pub mod import;
mod imports;
mod keys;
mod keys_create;
mod keys_revoke;
mod keys_write;
mod overview;
mod policies;
#[cfg(feature = "firewall")]
mod policies_part2;
#[cfg(tp3)]
#[cfg(all(test, feature = "firewall"))]
mod policies_part2_tests;
#[cfg(tp3)]
#[cfg(all(test, feature = "firewall"))]
mod policies_read_only_tests;
#[cfg(tp3)]
#[cfg(all(test, feature = "firewall"))]
mod policies_relay_tests;
#[cfg(feature = "firewall")]
mod policies_rules;
#[cfg(tp3)]
#[cfg(all(test, feature = "firewall"))]
mod policies_shadow_tests;
#[cfg(test)]
mod policies_test_support;
#[cfg(tp3)]
#[cfg(test)]
mod policies_tests;
mod preview;
mod preview_identity;
mod principal;
mod refusals;
mod restart;
pub(crate) mod restart_confirm;
#[cfg(tp3)]
#[cfg(test)]
mod restart_confirm_tests;
#[cfg(tp3)]
#[cfg(test)]
mod restart_get_tests;
#[cfg(tp3)]
#[cfg(test)]
mod restart_tests;
mod secret_slots;
pub(crate) mod session;
mod settings;
mod settings_log_check;
mod settings_unused;
mod shell;
mod status;
pub(crate) mod stream;
mod tool_call;
#[cfg(test)]
pub(crate) use tool_call::DEADLINE_FOR_TEST;

use crate::gateway::routes;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use self::errors::flat_error;
use self::guard::Guard;
use super::auth::AuthenticatedClient;
use super::router::AppState;
use crate::config_reload::{
    AuditPosture, GatewayAuth, IntentKind, RELOAD_LOCK_WAIT, ReloadContext, Replace, ReplaceError,
    ReplaceOutcome, replace_audited,
};
use crate::stats::TopTool;

use self::dashboard::dashboard_handler;

/// Writes `replace` under this gateway's audit posture: an intent of `kind`
/// first on an audited gateway, refused outright with auth on and no audit
/// log. The one way a web UI route writes gateway.yaml.
async fn write_audited(
    state: &AppState,
    context: Arc<ReloadContext>,
    replace: Replace,
    kind: IntentKind,
    who: &crate::security::audit::AuditWho,
) -> Result<ReplaceOutcome, ReplaceError> {
    let auth = GatewayAuth::of(state.live_config.running().auth.enabled);
    let audit = AuditPosture::of(state.transparency_log.clone(), auth).audit(kind)?;
    replace_audited(
        context,
        replace,
        audit,
        crate::config_reload::history::Source::Ui {
            who: who.account.clone(),
        },
        RELOAD_LOCK_WAIT,
    )
    .await
}

/// Embedded HTML — compiled into the binary, zero filesystem dependency.
const INDEX_HTML: &str = include_str!("index.html");

/// Build the authenticated `/ui/api/*` and `/dashboard` sub-router.
pub fn api_router() -> Router<Arc<AppState>> {
    let router = Router::new()
        .route(routes::UI_SETTINGS_DIFF, post(settings::settings_diff))
        .route(routes::UI_SETTINGS, post(settings::settings_save))
        .route(
            routes::UI_SETTINGS_UNUSED,
            get(settings_unused::list_unused),
        )
        .route(
            routes::UI_SETTINGS_UNUSED_ENTRY,
            axum::routing::delete(settings_unused::delete_unused_entry),
        )
        .route(routes::UI_STATUS, get(status::status))
        .route(routes::UI_OVERVIEW, get(overview::overview))
        .route(routes::UI_TOOLS, get(tools))
        .route(routes::UI_TOOLS_CALL, post(tool_call::call))
        .route(routes::UI_REFUSALS, get(refusals::refusals))
        .route(routes::UI_GATEWAY, get(gateway_status::gateway_status))
        .route(
            routes::UI_GATEWAY_HEALTH,
            get(gateway_health::gateway_health),
        )
        .route(
            routes::UI_KEYS,
            get(keys::keys).post(keys_create::create_key),
        )
        .route(routes::UI_KEYS_NAME, delete(keys_revoke::revoke_key))
        .route(routes::UI_CONFIG, get(config))
        .route(routes::UI_RELOAD, post(reload))
        .route(routes::UI_DASHBOARD_LINK, post(session::dashboard_link))
        .route(routes::DASHBOARD, get(dashboard_handler))
        .route(routes::UI_PREVIEWS, post(preview::preview_backend))
        .merge(activity::activity_router())
        .merge(capabilities::capabilities_router())
        .merge(control_plane::control_plane_router())
        .merge(backends::backends_router())
        .merge(events::events_router())
        .merge(import::import_router())
        .merge(discovery::discovery_router())
        .merge(decisions::decisions_router())
        .merge(policies::policies_router())
        .merge(history::history_router())
        .merge(config_history::config_history_router())
        .merge(restart::restart_router())
        .merge(stream::stream_router());

    #[cfg(feature = "cost-governance")]
    let router = router.route(routes::UI_COSTS, get(costs));
    #[cfg(feature = "cost-governance")]
    let router = router.route(
        routes::UI_COSTS_SETTINGS,
        get(costs_settings::costs_settings),
    );
    // Test builds: a guarded handler that answers without admitting its
    // caller fails the test that sent the request.
    #[cfg(test)]
    let router = router.route_layer(axum::middleware::from_fn(guard::probe::layer));
    router
}

/// The served shell document, for the router's rows: the raw index.html is the source form, so a row comparing
/// what `/ui/*` answers needs the built one. Test builds only; nothing else is widened.
#[cfg(test)]
pub(crate) fn shell_document() -> &'static str {
    *shell::DOCUMENT
}

/// Every served shell asset as (served name, bytes), for the router's rows: no file on disk carries a served name.
/// Test builds only; this and `shell_document` are the whole widening.
#[cfg(test)]
pub(crate) fn shell_assets() -> &'static [(&'static str, &'static [u8])] {
    shell::ASSETS.as_slice()
}

/// Build the unauthenticated `/ui` route (serves static HTML, no data). The shell's served set is built here,
/// so an asset tree that cannot build fails when the routes are made, never on a request.
pub fn html_router() -> Router {
    std::sync::LazyLock::force(&shell::BUILT);
    Router::new()
        .route(routes::UI, get(index))
        .route(routes::UI_CLASSIC, get(index))
        .route(routes::UI_ASSET, get(shell::asset))
        .route(
            routes::UI_SHELL,
            get(shell::document).fallback(shell::not_found),
        )
}

// ── Handlers ────────────────────────────────────────────────────────

/// `GET /ui` and `GET /ui/classic` — serve the single-page HTML dashboard
/// (`/ui/classic` keeps it reachable once `/ui` serves the new UI, MIK-8870).
///
/// Returns `Cache-Control: no-cache` so browsers always fetch fresh HTML
/// after gateway restarts (the HTML is embedded via `include_str!`).
///
/// Its policy lets the page load and connect to this origin only. Unlike
/// the shell's it allows inline script and style: the page is one inline
/// script with inline handlers, and is retired when `/ui` serves the shell.
async fn index() -> impl IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
            (header::CONTENT_SECURITY_POLICY, CLASSIC_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(INDEX_HTML),
    )
}

/// The classic page's Content-Security-Policy (see `index`).
const CLASSIC_CSP: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
    connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// ── Dashboard domain types ───────────────────────────────────────────

/// Overall health status of a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum HealthStatus {
    /// Backend is reachable and healthy.
    Healthy,
    /// Backend is reachable but showing elevated errors.
    Degraded,
    /// Backend is unreachable or not running.
    Down,
}

impl HealthStatus {
    /// CSS class suffix used by the dashboard renderer.
    fn css_class(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Down => "Down",
        }
    }
}

/// Health data for a single backend.
#[derive(Debug, Clone, Serialize)]
pub struct BackendHealth {
    /// Backend name.
    pub name: String,
    /// Current health status.
    pub status: HealthStatus,
    /// P50 latency in milliseconds (None if no data yet).
    pub latency_ms: Option<u64>,
    /// Error rate as a fraction 0.0–1.0.
    pub error_rate: f64,
    /// Number of tools cached from this backend.
    pub tool_count: usize,
}

/// Aggregate session / call metrics.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    /// Number of active streaming sessions.
    pub active_sessions: usize,
    /// Cumulative tool invocations across all backends.
    pub total_calls: u64,
    /// Average P50 latency in milliseconds across all backends.
    pub avg_latency_ms: Option<u64>,
}

/// Full aggregated state used to render the operator dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardState<'a> {
    /// Per-backend health matrix.
    pub backends: Vec<BackendHealth>,
    /// Session / call summary.
    pub session_summary: SessionSummary,
    /// Calls per tool since start, most-called first (`UsageStats::snapshot`
    /// keeps the top 10). The stats count attempts and carry no outcome,
    /// timestamp or latency, so neither does a row (MIK-8370).
    pub tool_counts: Vec<TopTool>,
    /// Cache statistics.
    pub cache_stats: CacheStats,
    /// Gateway uptime in seconds.
    pub uptime_secs: u64,
    /// Gateway version string.
    pub version: &'a str,
}

/// Cache hit/miss statistics.
#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    /// Hit rate as fraction 0.0–1.0.
    pub hit_rate: f64,
    /// Total cache hits.
    pub total_hits: u64,
    /// Total cache misses.
    pub total_misses: u64,
}

// ── Dashboard renderer ───────────────────────────────────────────────

/// Renders [`DashboardState`] as a self-contained HTML page.
///
/// No external dependencies — all CSS is inlined.
pub struct DashboardRenderer;

// ── Existing handlers (tools / config / reload) ─────────────────────

/// MIK-8786: the auth facts the page decides from, stated in both views of
/// `GET /ui/api/status`: whether authentication is on, and whether this caller
/// is signed in and is an admin. Three booleans about the caller, none about
/// backends; an anonymous caller already learns on/off from 401 versus 200.
fn auth_facts(state: &AppState, client: Option<&AuthenticatedClient>) -> Value {
    json!({
        "enabled": state.live_config.generation().auth().enabled,
        "signed_in": client.is_some_and(|c| c.authenticated),
        "admin": crate::gateway::auth::is_gateway_admin(client),
    })
}

/// `GET /ui/api/tools` — flat list of all cached tools across servers.
async fn tools(
    State(state): State<Arc<AppState>>,
    guard: Guard,
    Query(params): Query<ToolsQuery>,
) -> impl IntoResponse {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Admin: the operator dashboard behind admin auth; not a tenant read"
    )]
    let backends = state.backends.all();
    let mut entries: Vec<Value> = Vec::new();
    let query_lower = params.q.as_deref().unwrap_or("").to_lowercase();
    let server_filter = params.server.as_deref().unwrap_or("");

    for backend in &backends {
        let name = &backend.name;

        // Server filter
        if !server_filter.is_empty() && name.as_str() != server_filter {
            continue;
        }

        // get_tools() returns from cache if populated (no network I/O).
        // If cache is empty, it will connect + fetch — acceptable for the tools tab.
        if let Ok((tools, declared)) = backend.shared_tools_with_declared_hints().await {
            for tool in tools.iter() {
                // Search filter
                if !query_lower.is_empty() {
                    let name_match = tool.name.to_lowercase().contains(&query_lower);
                    let desc_match = tool
                        .description
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&query_lower);
                    if !name_match && !desc_match {
                        continue;
                    }
                }

                let (class, class_source) =
                    preview::tool_class(tool, declared.contains(&tool.name));
                entries.push(json!({
                    "name": tool.name,
                    "server": name,
                    "description": tool.description,
                    "schema": tool.input_schema,
                    "class": class,
                    "class_source": class_source,
                    // The admin view lists every cached tool, so one left out
                    // of `allowed_tools` can be ticked again.
                    "selected": !backend.is_unselected(&tool.name),
                }));
            }
        }
    }

    // The names, copied out so the entries can take their counts in place.
    let names: Vec<(String, String)> = entries
        .iter()
        .map(|e| {
            let text = |key: &str| e[key].as_str().unwrap_or_default().to_owned();
            (text("server"), text("name"))
        })
        .collect();
    let labels: Vec<crate::counters::Filter<'_>> = names
        .iter()
        .map(|(server, tool)| crate::counters::Filter::Tool(server, tool))
        .collect();
    let (windows, counts_since, series_start) = call_windows(&state, &labels);
    for (entry, w) in entries.iter_mut().zip(windows) {
        entry["calls_24h"] = json!(w.day);
        entry["calls_prev_24h"] = json!(w.prev_day);
        entry["calls_1h"] = json!(w.hour);
        entry["calls_prev_1h"] = json!(w.prev_hour);
        entry["calls_series"] = json!(w.series);
    }

    Json(json!({
        "tools": entries,
        "total": entries.len(),
        "counts_since": counts_since,
        "series_start": series_start,
    }))
    .into_response()
}

/// `GET /ui/api/config` — sanitized configuration (secrets masked). One
/// generation per response: the one pinned on this request (ADR-023).
async fn config(
    State(state): State<Arc<AppState>>,
    Extension(generation): Extension<Arc<crate::config_reload::Generation>>,
    guard: Guard,
) -> impl IntoResponse {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Admin: the operator dashboard behind admin auth; not a tenant read"
    )]
    let backends = state.backends.all();
    let mut servers: Vec<Value> = backends
        .iter()
        .map(|b| {
            let s = b.status();
            // Read from the request's generation, not the backend instance:
            // an owner-only reload replaces no backend (display only), and a
            // backend a concurrent reload registered may not be in this
            // generation yet (then `null`). Admin only, by ruling: never on
            // the open `/ui/api/status`.
            let owner = generation
                .config()
                .backends
                .get(&s.name)
                .and_then(crate::config::BackendConfig::owner);
            json!({
                "name": s.name,
                "owner": owner,
                "transport": s.transport,
                "running": s.running,
                // As written, so a pattern that matches no current tool shows.
                "allowed_tools": b.allowed_tools(),
            })
        })
        .collect();
    servers.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str())); // registry order varies

    // Each backend secret slot that holds a reference, as written, read from
    // the literal file: never a resolved value (ADR-028). The flat map and the
    // records come from one load; either way out, both are empty, never absent.
    let (secret_references, secret_reference_records) = match state.config_path.clone() {
        Some(path) => tokio::task::spawn_blocking(move || {
            crate::config::Config::load_literal(Some(&path)).map_or_else(
                |e| {
                    tracing::warn!(error = %e, "secret references hidden: config did not load");
                    Default::default()
                },
                |literal| {
                    (
                        crate::config::display::backend_secret_references(&literal),
                        crate::config::display::backend_secret_reference_records(&literal),
                    )
                },
            )
        })
        .await
        .unwrap_or_default(),
        None => Default::default(),
    };

    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "meta_mcp_enabled": state.meta_mcp_enabled,
        "streaming_enabled": state.streaming_config.enabled,
        "sanitize_input": generation.sanitize_input(),
        "ssrf_protection": generation.ssrf_protection(),
        "environment": generation.environment(),
        "servers": servers,
        "secret_references": secret_references,
        "secret_reference_records": secret_reference_records,
    }))
    .into_response()
}

/// `POST /ui/api/reload` — trigger an immediate config reload (admin only).
async fn reload(State(state): State<Arc<AppState>>, guard: Guard) -> impl IntoResponse {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }

    let Some(reload_context) = state.meta_mcp.reload_context() else {
        return self::errors::no_reload_write().into_response();
    };

    let who = admin_audit::caller_who(&state, guard.client.as_ref(), guard.identity.as_ref());
    match reload_context
        .manual_reload_outcome(crate::config_reload::history::Source::Ui {
            who: who.account.clone(),
        })
        .await
    {
        Ok(outcome) => {
            let pending = outcome.restart_required;
            let mut body = json!({
                "status": "ok",
                "changes": outcome.changes,
                "restart_required": pending,
                "restart_reason": outcome.restart_reason,
            });
            // What a restart would boot is the published config.
            let refusal = pending
                .then(|| crate::gateway::next_start_refusal(&reload_context.live_config.get()))
                .flatten();
            if let Some(keys) = restart_confirm::restart_advice(
                pending,
                refusal.as_deref(),
                Some(&reload_context.config_path),
            ) && let Some(answer) = body.as_object_mut()
            {
                answer.extend(keys);
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(error) => {
            // Whose fault, not just that it failed (MIK-8058): a file the
            // network posture refuses is the operator's config, a shutdown is
            // the gateway unavailable.
            use crate::config_reload::{ReloadFailure, is_gate_refusal, reload_failure};
            if is_gate_refusal(&error) {
                return flat_error(StatusCode::CONFLICT, error).into_response();
            }
            let status = match reload_failure(&error) {
                ReloadFailure::PostureRefused => StatusCode::CONFLICT,
                ReloadFailure::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
                ReloadFailure::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            };
            flat_error(status, error).into_response()
        }
    }
}

/// `GET /ui/api/costs` — aggregate cost data for the web UI (admin only).
///
/// Returns aggregate totals, per-API-key breakdown, and per-session breakdown.
/// Each key row also says where the key stands against its own daily limit,
/// read under this request's generation, and the body when limits reset.
/// Requires admin access (returns 401 for unauthenticated public requests).
#[cfg(feature = "cost-governance")]
async fn costs(
    State(state): State<Arc<AppState>>,
    Extension(generation): Extension<Arc<crate::config_reload::Generation>>,
    guard: Guard,
) -> impl IntoResponse {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    let tracker = state.meta_mcp.cost_tracker();
    let mut body = serde_json::json!({
        "aggregate": serde_json::to_value(tracker.aggregate()).unwrap_or(serde_json::Value::Null),
        "by_key":     serde_json::to_value(tracker.all_keys()).unwrap_or(serde_json::json!([])),
        "by_session": serde_json::to_value(tracker.all_sessions_fingerprinted()).unwrap_or_default(),
        // The zone daily budgets count days in (ADR-026).
        "day_zone": state.meta_mcp.day_zone(),
    });
    let read = state
        .meta_mcp
        .budget_enforcer
        .as_deref()
        .map(|enforcer| (enforcer, enforcer.governance(Some(&generation))));
    costs_standing::add_members(&mut body, &tracker, read, crate::clock::unix_secs().ok());
    Json(body).into_response()
}

// ── Private helpers ──────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ToolsQuery {
    q: Option<String>,
    server: Option<String>,
}

/// Each label's calls in the last 24 hours (the 48 half-hour buckets ending
/// with the current, partial one) and in the same local wall-clock hours of
/// the day before (on a DST date that span is one hour shorter or longer),
/// and the hour windows and half-hour series, read in one store read, plus
/// when counting began and the series' first point. A count is `None` when
/// it could be low (calls folded into an overflow, or no longer held); every
/// count and both starts are `None` when the counter store is not running or
/// the clock cannot be read: the caller still answers, with nulls.
fn call_windows(
    state: &AppState,
    labels: &[crate::counters::Filter<'_>],
) -> (Vec<crate::counters::CallWindows>, Option<u64>, Option<i64>) {
    let (Some(store), Ok(now)) = (state.meta_mcp.counters(), crate::clock::unix_secs()) else {
        return (
            vec![crate::counters::CallWindows::UNKNOWN; labels.len()],
            None,
            None,
        );
    };
    let sums = store.window_sums(labels, now, &crate::local_day::host_zone());
    (sums.counts, Some(sums.since), Some(sums.series_start))
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_tests.rs"]
mod keys_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_file_tests.rs"]
mod keys_file_tests;

#[cfg(tp3)]
#[cfg(test)]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
mod discovery_wiring_tests;

#[cfg(test)]
#[path = "keys_create_fixture_tests.rs"]
mod keys_create_fixture_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_create_tests.rs"]
mod keys_create_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_create_refusal_tests.rs"]
mod keys_create_refusal_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "key_name_tests.rs"]
mod key_name_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_create_cli_tests.rs"]
mod keys_create_cli_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_create_writer_tests.rs"]
mod keys_create_writer_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_first_key_tests.rs"]
mod keys_first_key_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "keys_revoke_request_tests.rs"]
mod keys_revoke_request_tests;
