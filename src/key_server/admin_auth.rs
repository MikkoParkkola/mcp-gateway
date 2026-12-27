// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The admin token check in front of the token deletion routes.

use std::sync::Arc;

use axum::{
    Json,
    extract::{FromRef, FromRequestParts},
    http::{StatusCode, request::Parts},
    response::IntoResponse,
};
use serde_json::json;

use super::KeyServer;
use crate::config_reload::LiveConfig;
use crate::gateway::auth::judge::judge_admin_token;

/// Check the `Authorization: Bearer <token>` header against the configured
/// admin token. Returns `Err(response)` if auth fails.
///
/// The `Err` variant carries an `axum::response::Response` which is large
/// by design — it wraps the full HTTP response to be returned immediately.
#[allow(clippy::result_large_err)]
pub(super) fn check_admin_auth(
    ks: &KeyServer,
    live: &LiveConfig,
    parts: &Parts,
) -> Result<(), axum::response::Response> {
    use subtle::ConstantTimeEq;

    let Some(ref admin_token) = ks.config.admin_token else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "admin_not_configured",
                "message": "Admin token not configured — revocation endpoints disabled"
            })),
        )
            .into_response());
    };

    // Constant-time comparison to prevent timing side-channels
    // An empty admin token is refused at load (C4); refusing it here too means
    // a KeyServer built in code never accepts `Authorization: Bearer `.
    let accepts = |presented: &str| {
        !admin_token.is_empty() && presented.as_bytes().ct_eq(admin_token.as_bytes()).into()
    };
    let refusal = || {
        (
            StatusCode::UNAUTHORIZED,
            [("WWW-Authenticate", "Bearer")],
            Json(json!({
                "error": "unauthorized",
                "message": "Invalid admin token"
            })),
        )
            .into_response()
    };
    judge_admin_token(live, parts, accepts, refusal)
}

/// What the routes are served with. `live` holds the failed-login limit.
#[derive(Clone)]
pub(super) struct RouteState {
    pub(super) key_server: Arc<KeyServer>,
    pub(super) live: Arc<LiveConfig>,
}

impl FromRef<RouteState> for Arc<KeyServer> {
    fn from_ref(state: &RouteState) -> Self {
        Arc::clone(&state.key_server)
    }
}

/// Proof that [`check_admin_auth`] accepted the request. Extracted first, so
/// nothing else in the request is judged before it.
pub(super) struct AdminAuth;

impl FromRequestParts<RouteState> for AdminAuth {
    type Rejection = axum::response::Response;

    fn from_request_parts(
        parts: &mut Parts,
        state: &RouteState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(check_admin_auth(&state.key_server, &state.live, parts).map(|()| Self))
    }
}
