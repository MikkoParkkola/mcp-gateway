// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Assembling the gateway's one HTTP router: its routes, the layers around
//! them and their order.

use crate::gateway::routes;
use std::sync::Arc;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
};
use tower_http::{catch_panic::CatchPanicLayer, trace::TraceLayer};

use super::{
    AppState, ConnectOffers, accounts, backend_handlers, build_auth_state, compression, handlers,
    helpers, origin_guard, pin_generation, trace_span, well_known,
};
use crate::gateway::auth::{AuthState, auth_middleware};
use crate::gateway::health_metrics::layers::{error_layer, latency_layer};
use crate::gateway::oauth::{AgentAuthState, agent_auth_middleware, jwks_handler};
use crate::gateway::openwebui_adapter::{OpenWebUiAdapterState, openwebui_adapter_middleware};
#[cfg(feature = "metrics")]
use crate::gateway::streaming::NotificationMultiplexer;
use crate::key_server::handler::key_server_routes;
use crate::personal_accounts::AccountHandles;

/// `/livez`; the invariant is stated at the route table.
async fn probe_ok() -> &'static str {
    "ok"
}

/// `/readyz`: `/livez` plus the audit log (D1-f) and the capability catalogue.
/// While the log is degraded the probe itself attempts one bounded
/// append, so a pod the Service has drained still recovers without call
/// traffic (Revision 3). A backend still in its startup scan answers every
/// call with an empty or partial catalogue; no backend means none configured,
/// which is ready. `/livez` stays constant, so the kubelet unreadies the pod
/// but never restarts it.
async fn readyz(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> (axum::http::StatusCode, String) {
    match &state.transparency_log {
        // The cause is a fixed label such as `storage_full`, never a path.
        Some(log) if log.admit().await.is_err() => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "audit log unavailable: {}",
                if log.is_stalled() {
                    "stalled"
                } else {
                    log.last_failure_cause().unwrap_or("io_error")
                }
            ),
        ),
        _ => match capabilities_unready(&state) {
            Some(reason) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, reason),
            None => (axum::http::StatusCode::OK, "ok".to_string()),
        },
    }
}

/// Why the capability catalogue is not ready, if it is not: still loading, or
/// the scan has failed five attempts and is being retried. Fixed texts: a
/// probe is often reachable without credentials, so no error text is in them;
/// the operator log has it.
fn capabilities_unready(state: &AppState) -> Option<String> {
    let capabilities = state.meta_mcp.get_capabilities()?;
    if capabilities.initial_scan_complete() {
        return None;
    }
    Some(
        capabilities
            .scan_failure_reason()
            .unwrap_or("capabilities loading")
            .to_string(),
    )
}

/// Agent auth, then the Open `WebUI` adapter, then authentication. Layers wrap
/// outward, so a layer added LATER runs EARLIER: authentication runs first and
/// the adapter reads an assertion only once the presenter is identified, which
/// it then requires to be a named API key. Reversing the adapter and auth
/// lines would let an unauthenticated request assert an identity. One helper
/// for both the main chain and the accounts owner routes, so the order is
/// written once. `None` adapter installs no layer: the no-adapter deployment
/// keeps its exact previous behaviour.
pub(super) fn authenticate(
    routes: Router<Arc<AppState>>,
    agent_auth: AgentAuthState,
    adapter: Option<OpenWebUiAdapterState>,
    auth: AuthState,
) -> Router<Arc<AppState>> {
    let mut routes = routes.layer(middleware::from_fn_with_state(
        agent_auth,
        agent_auth_middleware,
    ));
    if let Some(adapter) = adapter {
        routes = routes.layer(middleware::from_fn_with_state(
            adapter,
            openwebui_adapter_middleware,
        ));
    }
    routes.layer(middleware::from_fn_with_state(auth, auth_middleware))
}

/// `/metrics`, carrying the scrape token resolved once at router build.
#[cfg(feature = "metrics")]
fn metrics_route(
    config: &crate::config::Config,
    multiplexer: Arc<NotificationMultiplexer>,
) -> Router {
    let token = config
        .server
        .resolve_metrics_token(&config.env_overlay())
        .map(Arc::<str>::from);
    Router::new()
        .route(routes::METRICS, get(handlers::metrics_handler))
        .with_state(handlers::MetricsState { token, multiplexer })
}

/// Routes on the app state that run outside authentication and the E1-f audit
/// layer, merged after both are applied: dashboard logout (E5), which an
/// expired session and an audit outage must never block, and the dashboard
/// handoff code (#2130), whose posted code is its own credential.
fn unauthenticated_routes() -> Router<Arc<AppState>> {
    #[cfg(feature = "webui")]
    {
        crate::gateway::ui::session::logout_router()
    }
    #[cfg(not(feature = "webui"))]
    {
        Router::new()
    }
}

/// Webhook delivery re-validates each session against the same authorizer
/// the middleware uses, so the two cannot disagree about who may see what.
/// MIN.2: every session-stream copy is judged for its session's caller, on
/// the same process read history the answers are judged against.
fn bind_multiplexer(state: &AppState, auth_state: &AuthState) {
    state.multiplexer.set_authorizer(auth_state.clone());

    if let Some(judge) = crate::gateway::outbound::SessionJudge::new(
        helpers::read_guard(state),
        state.meta_mcp.rejection_audit(),
        state.meta_mcp.transparency_log().cloned(),
    ) {
        state.multiplexer.set_read_judge(judge);
    }
}

/// RFC 9728 protected-resource metadata, unauthenticated: clients fetch it
/// before they hold a token.
fn protected_resource_route(state: &Arc<AppState>, bind_origin: Option<String>) -> Router {
    Router::new()
        .route(
            routes::PROTECTED_RESOURCE,
            get(
                move |axum::extract::State(state): axum::extract::State<Arc<AppState>>| {
                    let bind_origin = bind_origin.clone();
                    async move {
                        well_known::oauth_protected_resource_handler(state, bind_origin).await
                    }
                },
            ),
        )
        .with_state(Arc::clone(state))
}

/// [`super::create_router_with`] plus the managed-account handles, which only a
/// gateway that brought custody up has.
pub(crate) fn create_router_with_accounts(
    state: Arc<AppState>,
    extra: Option<Router>,
    accounts: Option<AccountHandles>,
) -> Router {
    let auth_state = build_auth_state(&state);
    bind_multiplexer(&state, &auth_state);
    // `state` moves into the router below; `/metrics` keeps this handle.
    #[cfg(feature = "metrics")]
    let multiplexer = Arc::clone(&state.multiplexer);

    // Agent auth middleware state (cloned to avoid Arc wrapping AgentAuthState).
    let agent_auth_state = state.agent_auth.clone();

    // Key server routes run outside the standard auth middleware (they ARE the auth step).
    let maybe_ks_routes: Option<Router> = state
        .key_server
        .as_ref()
        .map(|ks| key_server_routes(Arc::clone(ks), Arc::clone(&state.live_config)));

    // JWKS endpoint — unauthenticated, no agent auth required.
    let jwks_route = Router::new()
        .route(routes::JWKS, get(jwks_handler))
        .with_state(Arc::clone(&state.gateway_key_pair));

    // RFC 9728 protected-resource metadata — unauthenticated (clients fetch it
    // before holding a token). Populated from config, not the request Host.
    // The bind fallback origin is snapshotted from the *startup* config here:
    // `server.host`/`port` are restart-required, so the advertised origin must
    // not follow a hot host/port edit that has not moved the listener.
    // `public_url` is still read live inside the handler.
    let startup_config = state.live_config.get();
    let bind_origin =
        well_known::bind_fallback_origin(&startup_config.server.host, startup_config.server.port);
    let origin_policy = Arc::new(origin_guard::OriginPolicy::from_live(&state.live_config));
    let pin_source = Arc::clone(&state.live_config);
    let protected_resource_route = protected_resource_route(&state, bind_origin);

    #[allow(unused_mut)]
    let mut routes = Router::new()
        .route(routes::HEALTH, get(handlers::health_handler))
        // Orchestrator probes answer from the process alone. `/health` fails
        // when any backend is down, and probing it restarted every replica for
        // one flapping upstream. Reaching this handler means the config loaded
        // and the listener is up; readiness adds the audit log (D1-f) and the
        // startup capability scan.
        // Graceful shutdown closes the listener, which is how both turn red.
        .route(routes::LIVEZ, get(probe_ok))
        .route(routes::READYZ, get(readyz))
        .route(routes::API_COSTS, get(backend_handlers::costs_handler))
        .route(
            routes::MCP,
            timed_post(handlers::meta_mcp_handler)
                .get(handlers::mcp_sse_handler)
                .delete(handlers::mcp_delete_handler),
        )
        // No sub-path alias: one with a wildcard tail never served, because
        // `backend_handler` extracts the name alone and answered 500.
        .route(
            routes::MCP_BACKEND,
            timed_post(backend_handlers::backend_handler),
        )
        // Helpful error for deprecated SSE endpoint (common misconfiguration)
        .route(
            routes::SSE,
            get(handlers::sse_deprecated_handler).post(handlers::sse_deprecated_handler),
        );

    // Merge web UI API routes (auth-aware: admin gets full data, public gets redacted)
    #[cfg(feature = "webui")]
    {
        routes = routes.merge(crate::gateway::ui::admin_audit::audited_api_router(&state));
    }

    // Open WebUI assertion adapter; `None` when none is configured, and then
    // no environment lookup happens.
    let openwebui_adapter =
        OpenWebUiAdapterState::from_config(&startup_config, &startup_config.env_overlay());
    // The dispatch sites offer from the same custody the owner routes use.
    if let Some(handles) = &accounts {
        let live = Arc::clone(&state.live_config);
        let offers = ConnectOffers::new(Arc::clone(&handles.journeys), live);
        state.meta_mcp.install_connect_offers(offers);
    }
    // Merged outside the main `TraceLayer` below, with its own path-only span
    // (§4.3): the callback's query carries the code and state.
    let accounts_router = accounts::router(accounts, &startup_config, |owner| {
        authenticate(
            owner,
            agent_auth_state.clone(),
            openwebui_adapter.clone(),
            auth_state.clone(),
        )
    })
    .map(|router| router.with_state(Arc::clone(&state)));

    let mut app = authenticate(routes, agent_auth_state, openwebui_adapter, auth_state)
        .merge(unauthenticated_routes())
        .layer(CatchPanicLayer::new())
        .layer(compression())
        // Method and route only (#1529). Routes merged below are outside it.
        .layer(TraceLayer::new_for_http().make_span_with(trace_span::span_for))
        .with_state(state);

    // Merge key server routes (unauthenticated) if enabled
    if let Some(ks_routes) = maybe_ks_routes {
        app = app.merge(ks_routes);
    }

    // Merge JWKS route (unauthenticated)
    app = app.merge(jwks_route);

    // Merge RFC 9728 protected-resource metadata route (unauthenticated)
    app = app.merge(protected_resource_route);

    // Merge /metrics outside auth: it checks its own scrape token, not the bearer
    #[cfg(feature = "metrics")]
    {
        app = app.merge(metrics_route(&startup_config, multiplexer));
    }

    // Merge web UI HTML route (unauthenticated — static HTML, no data). Outside
    // the TraceLayer as before, but compressed by the same one rule as the rest.
    #[cfg(feature = "webui")]
    {
        app = app.merge(crate::gateway::ui::html_router().layer(compression()));
    }

    if let Some(extra) = extra {
        app = app.merge(extra);
    }

    if let Some(accounts_router) = accounts_router {
        app = app.merge(accounts_router);
    }

    // `server.max_body_size` caps every body read, the /mcp handlers included
    // (they buffer through `helpers::read_body`). Like the origin gate it must
    // wrap the FULLY MERGED router: a layer covers only the routes merged
    // before it, and the key server, webhooks and accounts are merged above.
    app = app.layer(DefaultBodyLimit::max(startup_config.server.max_body_size));

    // Origin/Host validation wraps the FULLY MERGED router, and does so last so
    // it runs first. Two properties depend on that placement:
    //
    // - it is outside authentication, so a cross-site request is refused before
    //   any identity, the anonymous one included, is assigned;
    // - it covers the routes merged above, which sit outside the auth layer and
    //   would otherwise skip the gate entirely. That set includes the key
    //   server's token exchange and revocation endpoints.
    //
    // Non-browser callers are unaffected: they send no `Origin`, and Prometheus
    // and health probes reach `/metrics` and `/health` as before.
    let app = app.layer(middleware::from_fn_with_state(
        origin_policy,
        origin_guard::origin_guard_middleware,
    ));
    outermost(app, pin_source)
}

/// The layers added last, so they run first on every route merged above and
/// the fallback, whether or not the route authenticates. The generation is
/// pinned before anything else runs (ADR-023); the error count wraps that, so
/// it sees the final answer of every route, authentication's and the admin
/// routes' refusals included.
pub(super) fn outermost(app: Router, pin_source: Arc<crate::config_reload::LiveConfig>) -> Router {
    app.layer(middleware::from_fn_with_state(pin_source, pin_generation))
        .layer(middleware::from_fn(error_layer))
}

/// A `POST` route whose calls leave an added-latency sample.
fn timed_post<H, T>(handler: H) -> axum::routing::MethodRouter<Arc<AppState>>
where
    H: axum::handler::Handler<T, Arc<AppState>>,
    T: 'static,
{
    post(handler).layer(middleware::from_fn(latency_layer))
}
