// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Wire errors and descriptor types of the events extension (draft at
//! `28ec35e9`; design §6).

use crate::error::rpc_codes::{INTERNAL_ERROR, INVALID_PARAMS, METHOD_NOT_FOUND};
use serde_json::{Value, json};

/// SEP-3415 Error Handling: an unknown event, or one invisible to the caller.
pub(crate) const NOT_FOUND: i32 = -32023;
/// SEP-3415: no authenticated principal, or the source refuses.
pub(crate) const FORBIDDEN: i32 = -32024;
/// SEP-3415: a cap or rate limit was hit.
pub(crate) const RESOURCE_EXHAUSTED: i32 = -32025;
/// SEP-3415: a feature this gateway or backend does not offer.
pub(crate) const UNSUPPORTED: i32 = -32026;
/// SEP-3415: the callback endpoint failed verification.
pub(crate) const CALLBACK_ENDPOINT_ERROR: i32 = -32027;

/// A JSON-RPC error answer of an `events/*` method.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RpcError {
    pub code: i32,
    pub message: &'static str,
    pub data: Option<Value>,
}

impl RpcError {
    fn new(code: i32, message: &'static str, data: Option<Value>) -> Self {
        Self {
            code,
            message,
            data,
        }
    }

    /// `-32601`: events are off, or the transport does not serve them.
    pub(crate) fn method_not_found() -> Self {
        Self::new(METHOD_NOT_FOUND, "Method not found", None)
    }

    /// `-32602` naming the offending field, never its value.
    pub(crate) fn invalid(field: &str) -> Self {
        Self::new(
            INVALID_PARAMS,
            "Invalid params",
            Some(json!({ "field": field })),
        )
    }

    /// [`NOT_FOUND`]: unknown, or invisible to this caller (indistinguishable).
    pub(crate) fn not_found() -> Self {
        Self::new(NOT_FOUND, "NotFound", Some(json!({ "kind": "event" })))
    }

    /// [`FORBIDDEN`]: no authenticated principal, or the source refuses.
    pub(crate) fn forbidden() -> Self {
        Self::new(FORBIDDEN, "Forbidden", None)
    }

    /// [`RESOURCE_EXHAUSTED`] naming the exhausted limit.
    pub(crate) fn exhausted(limit: &str, max: Option<usize>) -> Self {
        let mut data = json!({ "limit": limit });
        if let Some(max) = max {
            data["max"] = json!(max);
        }
        Self::new(RESOURCE_EXHAUSTED, "ResourceExhausted", Some(data))
    }

    /// [`UNSUPPORTED`]: a delivery mode other than `webhook`.
    pub(crate) fn unsupported_mode(mode: &Value) -> Self {
        Self::new(
            UNSUPPORTED,
            "Unsupported",
            Some(json!({ "feature": "deliveryMode", "value": mode })),
        )
    }

    /// [`UNSUPPORTED`]: delivery mode `mode` is not offered for this type,
    /// and why.
    pub(crate) fn unsupported_delivery(mode: &str, why: super::delivery::NoTap) -> Self {
        let reason = match why {
            super::delivery::NoTap::OwnerScoped => "owner_scoped",
            super::delivery::NoTap::DemandDriven => "demand_driven",
        };
        Self::new(
            UNSUPPORTED,
            "Unsupported",
            Some(json!({ "feature": "deliveryMode", "value": mode, "reason": reason })),
        )
    }

    /// [`UNSUPPORTED`] ending a stream whose type's schema (`feature`:
    /// `inputSchema` or `payloadSchema`) changed in place (SEP-3415).
    pub(crate) fn schema_changed(feature: &str) -> Self {
        Self::new(
            UNSUPPORTED,
            "Unsupported",
            Some(json!({ "feature": feature, "reason": "schema_changed" })),
        )
    }

    /// `-32020`: an `Mcp-Param-*` header and the argument it mirrors
    /// disagree, or one is there without the other.
    pub(crate) fn header_mismatch() -> Self {
        Self::new(
            crate::error::rpc_codes::HEADER_MISMATCH,
            "HeaderMismatch",
            None,
        )
    }

    /// `-32000`: the backend could not be started to learn its transport, the
    /// code `tools/call` answers a backend failure with (MIK-7969).
    pub(crate) fn backend_unavailable() -> Self {
        Self::new(-32000, "BackendUnavailable", None)
    }

    /// [`UNSUPPORTED`] for an upstream-notification event `name` its backend cannot
    /// offer, naming why (I5 design §11 D2/D3).
    pub(crate) fn unsupported_backend_events(name: &str, reason: &'static str) -> Self {
        Self::new(
            UNSUPPORTED,
            "Unsupported",
            Some(json!({ "feature": "backendEvents", "value": name, "reason": reason })),
        )
    }

    /// [`UNSUPPORTED`] for a passthrough token the lease refuses,
    /// naming why and, for the core-dump guard, which call failed.
    pub(crate) fn lease_refused(refusal: super::lease::LeaseRefusal) -> Self {
        let (reason, detail) = refusal.reason();
        let mut data = json!({ "feature": "passthroughLease", "reason": reason });
        if let Some(detail) = detail {
            data["detail"] = json!(detail);
        }
        Self::new(UNSUPPORTED, "Unsupported", Some(data))
    }

    /// [`CALLBACK_ENDPOINT_ERROR`] with one of the [`CallbackFailure`] categories.
    pub(crate) fn callback(reason: CallbackFailure) -> Self {
        Self::new(
            CALLBACK_ENDPOINT_ERROR,
            "CallbackEndpointError",
            Some(json!({ "reason": reason.as_str() })),
        )
    }

    /// `-32603`: the store could not commit.
    pub(crate) fn internal() -> Self {
        Self::new(INTERNAL_ERROR, "Internal error", None)
    }

    /// `-32603` for a verdict the host clock could not judge (before 1970,
    /// MIK-8202). An internal error on the wire; told apart in process, so
    /// no caller reads it as an admission or as a refusal.
    pub(crate) fn clock_unreadable() -> Self {
        Self::new(
            INTERNAL_ERROR,
            "Internal error",
            Some(json!({ "reason": "clock_unreadable" })),
        )
    }

    /// Whether this is [`Self::clock_unreadable`].
    pub(crate) fn is_clock_unreadable(&self) -> bool {
        self.code == INTERNAL_ERROR
            && self
                .data
                .as_ref()
                .is_some_and(|data| data["reason"] == "clock_unreadable")
    }
}

/// Why a callback endpoint failed. Only this category ever reaches a caller:
/// never the endpoint's body, headers or status line (design §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallbackFailure {
    /// Refused by the destination policy, or the TCP connect failed.
    ConnectionRefused,
    /// No answer inside the timeout.
    Timeout,
    /// The TLS handshake or certificate check failed.
    TlsError,
    /// A 4xx answer.
    Http4xx,
    /// A 5xx answer.
    Http5xx,
    /// A 2xx or 3xx answer that did not echo the challenge.
    ChallengeFailed,
    /// Not sent: the host clock reads before 1970, so the request could not
    /// be signed with a timestamp (MIK-8202). Settled unsent, never counted.
    ClockUnreadable,
}

impl CallbackFailure {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection_refused",
            Self::Timeout => "timeout",
            Self::TlsError => "tls_error",
            Self::Http4xx => "http_4xx",
            Self::Http5xx => "http_5xx",
            Self::ChallengeFailed => "challenge_failed",
            Self::ClockUnreadable => "clock_unreadable",
        }
    }
}

/// What produced an event. 4.0.1 kinds are reserved so records written now
/// parse later (design §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code, reason = "the 4.0.1 sources are reserved kinds")]
pub(crate) enum SourceKind {
    Webhook,
    BackendNotification,
    TaskSettled,
    RestWatch,
    GatewayOperational,
    Schedule,
}

impl SourceKind {
    /// The stable name mixed into event ids; never changes for a kind.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::BackendNotification => "backend_notification",
            Self::TaskSettled => "task_settled",
            Self::RestWatch => "rest_watch",
            Self::GatewayOperational => "gateway_operational",
            Self::Schedule => "schedule",
        }
    }
}

/// Who may see an event type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code, reason = "the Operator scope lands with 4.0.1")]
pub(crate) enum Visibility {
    /// Callers admitted to this backend.
    Backend(String),
    /// The owner of the underlying record (task events).
    Owner,
    /// Operator standing.
    Operator,
}

impl Visibility {
    /// The backend a credential must be granted to receive this scope, if
    /// any: owner-scoped events need only a live credential.
    pub(crate) fn grant_backend(&self) -> Option<&str> {
        match self {
            Self::Backend(backend) => Some(backend),
            Self::Owner | Self::Operator => None,
        }
    }
}

/// One event type in the catalogue.
#[derive(Debug, Clone)]
pub(crate) struct EventDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub payload_schema: Value,
    pub scope: Visibility,
    #[allow(dead_code, reason = "read by the I1 kind check and I2 audit")]
    pub kind: SourceKind,
}

impl EventDescriptor {
    /// The `events/list` entry.
    pub(crate) fn to_wire(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "delivery": super::delivery::delivery_modes(self),
            "inputSchema": self.input_schema,
            "payloadSchema": self.payload_schema,
        })
    }
}
