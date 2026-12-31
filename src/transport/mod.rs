// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Transport implementations for MCP backends

mod command_split;
mod handshake;
mod http;
#[cfg(test)]
pub(crate) use http::start_hook;
/// The byte count of one answer, for sends made outside a transport.
pub(crate) use http::{ByteBudget, FILE_LIMIT, ReadFailure, read_within};
pub(crate) mod form_approval;
mod lender;
pub(crate) mod notification_sink;
pub(crate) mod notify_ingress;
// The macOS preview's escapee scan reads a process's start-time environment
// through it; its rows run on every unix test build.
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(
    not(feature = "webui"),
    allow(dead_code, reason = "only the web UI's command preview reads it")
)]
pub(crate) mod procargs;
// Also built for unix tests, whose rows drive the pipe directly; the
// re-exports below are the route's and so webui-only.
#[cfg(any(feature = "webui", all(test, unix)))]
mod preview_pipe;
mod spawn_alone;
mod stdio;
pub(crate) mod submit_mark;
pub(crate) mod upstream_tap;
pub mod websocket;
#[cfg(test)]
pub(crate) mod websocket_test_server;
mod write_claim;

pub(crate) use self::command_split::join_command;
pub use self::command_split::{split_command, split_command_unix, split_command_windows};
pub(crate) use self::spawn_alone::spawn_alone;
// The command preview route's transport and opening exchange.
#[cfg(feature = "webui")]
pub(crate) use self::handshake::preview_handshake;
pub use self::http::HttpTransport;
pub(crate) use self::http::SlotCredential;
#[cfg(feature = "a2a")]
pub(crate) use self::http::guarded_client;
#[cfg(any(test, feature = "webui"))]
pub(crate) use self::http::is_budget_refusal;
#[cfg(test)]
pub(crate) use self::http::peer_refusal_for_test;
#[doc(hidden)]
pub use self::http::transport_follows_redirect;
pub(crate) use self::lender::{Lender, LentCredential, Loan, Refusal, SendCheck};
#[cfg(feature = "webui")]
pub(crate) use self::preview_pipe::{PipeFailure, PreviewPipe};
// For src/preview_sandbox only: its macOS launcher reads these through here.
#[cfg(all(target_os = "macos", feature = "webui"))]
pub(crate) use self::stdio::{
    footprint, group_members, identity, kill_available, kill_identity, leader_start, listing,
    marked,
};
// Only the A2A deferred cancel counts its refusal from outside the lender.
#[cfg(feature = "a2a")]
pub(crate) use self::lender::count_refusal;
#[cfg(all(test, unix))]
pub(crate) use self::stdio::HURRY_WINDOW;
#[cfg(all(test, unix))]
pub(crate) use self::stdio::KILL_RESERVE_FOR_TEST;
#[cfg(all(test, unix))]
pub(crate) use self::stdio::NESTED_TERM_MARGIN_FOR_TEST;
#[cfg(all(test, unix))]
pub(crate) use self::stdio::NESTED_TERM_NEED_FOR_TEST;
#[cfg(test)]
pub(crate) use self::stdio::assigned_package_cache_dir;
pub(crate) use self::stdio::isolated_env_and_assigned_cache;
#[cfg(all(test, unix))]
pub(crate) use self::stdio::signal_log;
pub use self::stdio::{
    CEILING_MAX_FRAME_BYTES, DEFAULT_MAX_FRAME_BYTES, MIN_MAX_FRAME_BYTES, StdioTransport,
    isolated_package_manager_env,
};
pub(crate) use self::stdio::{LiveTree, StopDeadline, stop_deadline, within_stop_deadline};
pub use self::websocket::McpFrame;

/// Reduce a URL to its origin before it reaches a log line or an error string.
/// Shared by the HTTP and WebSocket transports: either URL may carry userinfo
/// or a query-string token.
fn sanitize_url_for_diagnostics(raw: &str) -> String {
    crate::security::sanitize::redact_url_for_diagnostics(raw)
}

use std::collections::HashSet;

use async_trait::async_trait;
use dashmap::DashMap;
use serde_json::Value;
use tokio::sync::oneshot;

use crate::{Result, protocol::JsonRpcResponse};

/// Whether a request the gateway already put on the wire may be sent a second
/// time (ADR-012 A3).
///
/// A transport failure after the backend acted is indistinguishable from one
/// before it, so no resend site can decide this on its own — the permission
/// travels down from the layer that knows the method and the tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResendPermission {
    /// Do not re-issue; surface the original error instead.
    Denied,
    /// The call is provably free of a duplicable side effect.
    Permitted,
}

/// Methods that cannot carry a side effect, so re-issuing one is safe.
///
/// Deliberately an allowlist rather than a denylist: a method added to MCP
/// later must inherit `Denied`, not permission (ADR-012 A3, amendment 2).
const SIDE_EFFECT_FREE_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    // The modern-era liveness probe (`Backend::liveness_method`). Read-only in
    // the same sense as `tools/list`: it asks the peer what it is, changes
    // nothing, and the probe depends on session recovery being able to resend
    // it the way `ping` always could (MIK-7217, OUTBOUND.1).
    "server/discover",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
];

/// The single resend predicate, shared by both resend sites (the backend retry
/// layer and HTTP session-expiry recovery) so the two cannot drift apart.
///
/// A `tools/call` is permitted only when its tool is in `permitted` — the set
/// the backend built from explicit `readOnlyHint`/`idempotentHint` annotations
/// (ADR-012 A1). Everything else is permitted only by the allowlist above.
#[must_use]
pub fn resend_permission<S: std::hash::BuildHasher>(
    method: &str,
    params: Option<&Value>,
    permitted: &HashSet<String, S>,
) -> ResendPermission {
    if method == "tools/call" {
        let named = params
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str);
        return match named {
            Some(name) if permitted.contains(name) => ResendPermission::Permitted,
            _ => ResendPermission::Denied,
        };
    }
    if SIDE_EFFECT_FREE_METHODS.contains(&method) {
        ResendPermission::Permitted
    } else {
        ResendPermission::Denied
    }
}

/// Transport trait for MCP communication
#[async_trait]
pub trait Transport: Send + Sync {
    /// Send a request and wait for response
    async fn request(&self, method: &str, params: Option<Value>) -> Result<JsonRpcResponse>;

    /// Send a request with additional per-request outbound headers (e.g. a
    /// propagated end-user identity credential, MIK-6704) plus the caller's
    /// identity key that partitions upstream session state (MIK-6784).
    ///
    /// The headers are passed by value down the call stack — never stashed on
    /// the shared transport — so concurrent requests from different users cannot
    /// cross-contaminate (tenant isolation, IDP.3). `identity_key` is the stable
    /// per-caller binding (see [`crate::identity_propagation::PropagatedCredential`]
    /// `::cache_binding`); an HTTP-header-bearing transport uses it to select and
    /// store an `MCP-Session-Id` bucket unique to that caller, so a stateful
    /// upstream cannot serve one user's session-bound data to another (MIK-6784).
    /// `None` selects the shared default bucket, preserving single-tenant
    /// behavior byte-for-byte. Transports that carry no HTTP headers (stdio,
    /// websocket) ignore both `extra_headers` and `identity_key` and behave
    /// exactly like [`Transport::request`]. Default impl ignores them.
    ///
    /// `_resend` says whether this one request may be re-issued should the
    /// transport have to recover mid-flight (ADR-012 A3). It is a parameter,
    /// not transport state, for the same tenant-isolation reason the headers
    /// are: on a shared transport, one caller's read-only call must not license
    /// a resend of another caller's side-effecting one. The default impl
    /// ignores it because it recovers nothing.
    async fn request_with_headers(
        &self,
        method: &str,
        params: Option<Value>,
        _extra_headers: &[(String, String)],
        _identity_key: Option<&str>,
        _resend: ResendPermission,
    ) -> Result<JsonRpcResponse> {
        self.request(method, params).await
    }

    /// Send a request that additionally declares the gateway's upstream *tasks*
    /// extension in the modern `_meta` client-capability envelope.
    ///
    /// A distinct method rather than a flag inside `params`: the declaration is
    /// a statement the transport makes about itself, and a JSON marker would be
    /// forgeable by anything that can reach [`Transport::request_with_headers`]
    /// — including a caller-supplied argument list that arrived over the wire.
    /// Only the trusted task adapter calls this, and it is the only way to get
    /// the extension onto the wire; ordinary requests keep declaring empty
    /// capabilities, unchanged.
    ///
    /// The pinned upstream SDK admits task-augmented execution only when the
    /// same request carries
    /// `_meta["io.modelcontextprotocol/clientCapabilities"].extensions
    /// ["io.modelcontextprotocol/tasks"] = {}` (probed against fastmcp-tasks
    /// 4.0.3: without it the identical `tools/call` answers synchronously, and
    /// `tasks/get` answers `-32021`). That envelope exists only in the modern
    /// dialect, so a transport with no modern `_meta` channel cannot express
    /// this at all.
    ///
    /// The default impl therefore FAILS, locally, without sending anything. It
    /// deliberately does not fall back to [`Transport::request`]: a silent
    /// fallback would put a task submission on the wire that the peer answers
    /// synchronously, and the caller would record a task that upstream never
    /// created. Only [`crate::transport::HttpTransport`] overrides it.
    async fn request_with_task_capability(
        &self,
        method: &str,
        _params: Option<Value>,
        _extra_headers: &[(String, String)],
        _identity_key: Option<&str>,
    ) -> Result<JsonRpcResponse> {
        Err(crate::Error::Protocol(format!(
            "cannot send `{method}` with the upstream tasks capability: this transport has no \
             modern `_meta` channel to declare it in"
        )))
    }

    /// Whether this transport instance actually applies `extra_headers`
    /// passed to [`Transport::request_with_headers`] to the wire (MIK-6710).
    ///
    /// The default `request_with_headers` impl above ignores `extra_headers`
    /// entirely and falls back to [`Transport::request`], so a caller that
    /// resolves a per-user identity-propagation credential (MIK-6704) and
    /// forwards it via `request_with_headers` to a transport that does not
    /// override this method would have that credential silently dropped —
    /// the backend then runs unauthenticated while the caller's audit trail
    /// records a mint, not a refusal. Identity-propagation dispatch gates
    /// (`resolve_caller_credential`, the direct backend route) call this
    /// BEFORE minting or forwarding a credential, and fail closed for a
    /// `required` backend when it returns `false`.
    ///
    /// Defaults to `false` (fail closed): only [`crate::transport::HttpTransport`]
    /// overrides this to `true`. stdio and websocket transports carry no
    /// per-request HTTP header channel and must not claim otherwise.
    fn carries_identity_headers(&self) -> bool {
        false
    }

    /// Whether this transport scrubs a backend's injected values out of what
    /// it reads: it holds the backend's value set (DELTA-10). A call
    /// carrying an injected value is refused on a transport that does not.
    ///
    /// Defaults to `false` (fail closed): a transport that never attached a
    /// set, or a new kind that does not say, gets no secret.
    fn redacts_injected_values(&self) -> bool {
        false
    }

    /// Send a notification (no response expected)
    async fn notify(&self, method: &str, params: Option<Value>) -> Result<()>;

    /// Send a notification carrying the caller's identity key, so a
    /// header-bearing transport can route it through the same
    /// `MCP-Session-Id` bucket [`Transport::request_with_headers`] used for
    /// that identity (MIK-6735 fix 2). Mirrors the `request`/
    /// `request_with_headers` split above: `_identity_key` is ignored by the
    /// default impl, which falls back to plain [`Transport::notify`] — exactly
    /// right for stdio/websocket transports that carry no per-request HTTP
    /// header channel and have no session bucket to select. `None` preserves
    /// single-tenant behavior byte-for-byte.
    async fn notify_with_headers(
        &self,
        method: &str,
        params: Option<Value>,
        _extra_headers: &[(String, String)],
        _identity_key: Option<&str>,
    ) -> Result<()> {
        self.notify(method, params).await
    }

    /// Check if transport is connected
    fn is_connected(&self) -> bool;

    /// Close the transport
    async fn close(&self) -> Result<()>;

    /// End the transport's process tree now, synchronously and without any
    /// Tokio runtime (MIK-7923): a replaced capability's child must die even
    /// when the runtime that started it sits idle or is gone. A no-op for
    /// transports that own no process. `close` still runs later where it can,
    /// and waits (bounded) for what this started.
    fn kill_tree_now(&self) {}
}

/// RAII removal of a `pending` entry when its request future is dropped.
///
/// [`Transport::request`] implementations register a response `oneshot` sender
/// in their `pending` map before writing the request, then await the response.
/// The map entry is normally removed by the reader task when it routes the
/// matching response, or by the transport's own request timeout. Neither fires
/// when an OUTER timeout or task abort drops the in-flight request future
/// first — the entry would otherwise leak in `pending` for the life of the
/// transport, and a late response would find no matching sender.
///
/// The entry is meant to live exactly as long as the request does, so the guard
/// removes it on drop. On the success path the reader has already removed the
/// entry, making the removal a harmless no-op.
///
/// Generic over the reply payload: the stdio transport's map carries
/// [`JsonRpcResponse`], and the gateway's stdio client channel carries the raw
/// reply frame as a `Value`, because that is what `ClientChannel::send_request`
/// hands back (`src/gateway/proxy.rs:523`). One guard, both maps — a second
/// copy of this type is a second place for the cancellation contract to rot.
pub(crate) struct PendingRequestGuard<'a, T = JsonRpcResponse> {
    pending: &'a DashMap<String, oneshot::Sender<T>>,
    key: String,
}

impl<'a, T> PendingRequestGuard<'a, T> {
    /// Wrap a `pending` map entry so it is removed when the guard drops.
    #[must_use]
    pub(crate) fn new(pending: &'a DashMap<String, oneshot::Sender<T>>, key: &str) -> Self {
        Self {
            pending,
            key: key.to_string(),
        }
    }
}

impl<T> Drop for PendingRequestGuard<'_, T> {
    fn drop(&mut self) {
        self.pending.remove(&self.key);
    }
}

#[allow(dead_code)]
fn break_probe_inbound_parse(text: &str) -> serde_json::Result<serde_json::Value> {
    serde_json::from_str(text)
}
