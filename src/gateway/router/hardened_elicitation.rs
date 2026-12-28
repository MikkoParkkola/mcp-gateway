// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! GH1942.HARDEN.1 row 10: under `security.posture: hardened` a legacy client
//! must declare elicitation.
//!
//! On `/mcp` only an `initialize` that declares it opens a legacy session, and
//! every other legacy request, GET included, may only resume one. Sessions live
//! in memory and the posture is restart-only, so every live legacy session of a
//! hardened process was opened by a declaring `initialize`; no handshake state
//! is kept. The direct route keeps no session at all, so it serves no legacy
//! request other than a declaring `initialize`.

use crate::error::rpc_codes::{INVALID_PARAMS, INVALID_REQUEST};
use crate::gateway::meta_mcp::invoke::egress::Egressed;
use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;

use super::AppState;
use super::helpers::{RpcHttp, build_http_error_response, build_http_response};
use crate::protocol::RequestId;
use crate::protocol::meta::{Era, RequestShape};
use crate::security::SecurityPosture;

/// The refusal message, verbatim from the design.
pub(super) const REFUSAL: &str = "client must declare elicitation (security.posture=hardened)";

/// Whether the running posture is `hardened`.
pub(super) fn is_hardened(state: &AppState) -> bool {
    state.live_config.running().security.posture == SecurityPosture::Hardened
}

/// Whether `request` is an `initialize`.
pub(super) fn is_initialize(request: &Value) -> bool {
    request.get("method").and_then(Value::as_str) == Some("initialize")
}

/// Whether `request` is an `initialize` whose capabilities declare
/// elicitation, read by the same parser the handshake uses.
pub(super) fn declares_elicitation(request: &Value) -> bool {
    is_initialize(request)
        && crate::protocol::meta::Declared::from_handshake(request.pointer("/params/capabilities"))
            .has("elicitation")
}

/// The answer to a legacy request that has no session. `named` is the session
/// id the request carried. With one it gets the 404 that makes a 2025-era
/// client start a new session, the same for an ended, an unknown and another
/// caller's id. Without one it gets the 403 that asks for elicitation.
pub(super) fn refusal(named: Option<&str>) -> RpcHttp {
    let (message, status) = match named {
        Some(_) => (
            "session not found; send a new initialize",
            StatusCode::NOT_FOUND,
        ),
        None => (REFUSAL, StatusCode::FORBIDDEN),
    };
    build_http_error_response(None, INVALID_REQUEST, message, status)
}

/// `/mcp`'s refusal of a request with no session under `hardened`. One that
/// declared the modern revision in its body and omitted a field is told which
/// field, as the direct route and a header-declared request are (MIK-8162);
/// anything else is a legacy client and gets [`refusal`].
pub(super) fn refuse(
    request: &Value,
    declared_version: Option<&str>,
    named: Option<&str>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let params = request.get("params");
    if let RequestShape::Malformed { missing } =
        crate::protocol::meta::classify_request(params, declared_version)
    {
        // The id as `/mcp` reads it everywhere else, so the error answers the
        // request it refuses.
        let id = request
            .get("id")
            .and_then(super::helpers::extract_request_id);
        // Plain JSON whatever `Accept` offered, as the intake's own
        // metadata refusal.
        return super::helpers::unframed(
            build_http_error_response(
                id,
                INVALID_PARAMS,
                format!("missing required request metadata: {}", missing.join(", ")),
                StatusCode::BAD_REQUEST,
            )
            .into_response(),
        );
    }
    refusal(named).into_response()
}

/// The direct route's one reading of what a request declared: the header
/// read once, duplicate-safe, then the observing classifier, as `/mcp` reads
/// it (handlers.rs `classify_and_observe`). The hardened refusal and the era a
/// response is shaped for both come from this one reading (MIK-8022).
pub(super) fn classify_direct<'h>(
    headers: &'h HeaderMap,
    method: &str,
    params: Option<&Value>,
) -> (RequestShape, Option<&'h str>) {
    // A doubled header takes the modern reading and is refused by the
    // single-occurrence check.
    let mut versions = headers.get_all("mcp-protocol-version").iter();
    let declared_version = match (versions.next(), versions.next()) {
        (Some(only), None) => only.to_str().ok(),
        (None, _) => None,
        (Some(_), Some(_)) => Some(crate::protocol::meta::MODERN_VERSIONS[0]),
    };
    // No session on this route, so no session revision to consult.
    let shape = crate::protocol::meta::classify_and_observe(method, params, declared_version, None);
    (shape, declared_version)
}

/// The direct route's refusal, or `None`.
///
/// `reading` is [`classify_direct`]'s, so under every posture a malformed
/// request, a modern header over a legacy body, a doubled or contradicted
/// header, or an unsupported revision is refused here as on `/mcp`
/// (MIK-8040). Under `hardened` only, what remains legacy is refused unless
/// it is a declaring `initialize`.
pub(super) fn direct_refusal(
    state: &AppState,
    headers: &HeaderMap,
    request: &Value,
    (method, params): (&str, Option<&Value>),
    id: Option<&RequestId>,
    (shape, declared_version): (&RequestShape, Option<&str>),
) -> Option<RpcHttp> {
    if let RequestShape::Malformed { missing } = shape {
        return Some(build_http_error_response(
            id.cloned(),
            INVALID_PARAMS,
            format!("missing required request metadata: {}", missing.join(", ")),
            StatusCode::BAD_REQUEST,
        ));
    }
    if let Some((rpc, status)) = super::handlers::request_checks::request_check_refusal(
        state,
        headers,
        shape,
        declared_version,
        method,
        params,
        id,
    ) {
        return Some(build_http_response(&Egressed::gateway_own(rpc), status));
    }
    (is_hardened(state) && shape.era() == Era::Legacy && !declares_elicitation(request))
        .then(|| refusal(None))
}
