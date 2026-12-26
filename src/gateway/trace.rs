// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Trace ID generation and task-local propagation.
//!
//! A `TraceId` is a UUID v4 string prefixed with `"gw-"` that is minted
//! once per `gateway_invoke` call and:
//!
//! - Returned in the response JSON as `"trace_id"`.
//! - Propagated to all outbound HTTP requests as the `X-Trace-Id` header.
//! - Attached to all [`tracing`] spans for the duration of the call.
//!
//! # Task-local propagation
//!
//! The current trace ID is stored in [`TRACE_ID`], a `tokio::task_local!`
//! slot.  Call [`with_trace_id`] to scope a future to a particular ID, and
//! [`current`] to read it from anywhere in the call stack.
//!
//! # Example
//!
//! ```rust,ignore
//! use mcp_gateway::gateway::trace;
//!
//! let id = trace::generate();
//! let result = trace::with_trace_id(id.clone(), async {
//!     assert_eq!(trace::current(), Some(id));
//!     // ... work ...
//! }).await;
//! ```

use std::time::Instant;

use uuid::Uuid;

tokio::task_local! {
    /// Task-local storage for the current request trace ID.
    ///
    /// Set by [`with_trace_id`]; read by [`current`].
    pub static TRACE_ID: String;
}

/// Generate a new gateway trace ID: `"gw-<uuid-v4>"`.
///
/// # Example
///
/// ```rust,ignore
/// let id = mcp_gateway::gateway::trace::generate();
/// assert!(id.starts_with("gw-"));
/// ```
#[must_use]
pub fn generate() -> String {
    format!("gw-{}", Uuid::new_v4())
}

/// Return the trace ID set for the current task, or `None` if none is set.
///
/// This is a zero-cost read when called from within a [`with_trace_id`] scope.
#[must_use]
pub fn current() -> Option<String> {
    TRACE_ID.try_with(Clone::clone).ok()
}

/// Run `future` with `trace_id` installed as the task-local trace ID.
///
/// Any call to [`current`] from within `future` (or any future it spawns
/// via `.await`) will return `Some(trace_id.clone())`.
pub async fn with_trace_id<F, T>(trace_id: String, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    TRACE_ID.scope(trace_id, future).await
}

/// The tracing target both halves of a tool call are emitted under.
///
/// Pinned explicitly rather than left to the module path: anyone filtering by
/// module (`RUST_LOG=mcp_gateway::gateway::meta_mcp::invoke=info`) has to keep
/// seeing these lines, and they are emitted from this module. One target for
/// both halves keeps a call's pair adjacent in a filtered log.
pub const TOOL_CALL_TARGET: &str = "mcp_gateway::gateway::meta_mcp::invoke";

/// The most characters of a caller-supplied name the opening line records.
const MAX_LOGGED_NAME_CHARS: usize = 128;

/// A caller-supplied name as the opening line records it.
///
/// The opening line runs before `server` and `tool` are validated, so a name is
/// bounded and escaped: a crafted value cannot inject a line into the log or
/// produce an oversized field.
fn bounded(name: &str) -> String {
    let mut kept: String = name.chars().take(MAX_LOGGED_NAME_CHARS).collect();
    let truncated = kept.len() < name.len();
    kept = kept.escape_debug().to_string();
    if truncated {
        kept.push('…');
    }
    kept
}

/// A short, stable fingerprint of a session id, or `-` when there is none.
///
/// Both halves of a call carry it, so they correlate without the raw session
/// id appearing in logs. It is keyed with a random per-process secret, so the
/// fingerprint cannot be computed from a known session id, and it changes when
/// the gateway restarts.
fn session_fingerprint(session_id: Option<&str>) -> String {
    use hmac::{KeyInit, Mac};
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let Some(session_id) = session_id else {
        return "-".to_string();
    };
    let key = KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        key
    });
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(session_id.as_bytes());
    hex::encode(&mac.finalize().into_bytes()[..8])
}

/// Log the opening half of a tool call, when the request arrives.
///
/// It is emitted at the same boundary as the closing line, so a cached call
/// and a call rejected before dispatch get a matched pair. It has its own name
/// so existing queries on `tool invoked`, which marks a dispatch, keep counting
/// dispatches only.
pub fn log_tool_request_received(
    trace_id: &str,
    agent_id: Option<&str>,
    args: &serde_json::Value,
    session_id: Option<&str>,
) {
    let name = |key: &str| {
        bounded(
            args.get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
        )
    };
    tracing::info!(
        target: TOOL_CALL_TARGET,
        agent_id = %bounded(agent_id.unwrap_or("anonymous")),
        server = %name("server"),
        tool = %name("tool"),
        trace_id = %trace_id,
        session = %session_fingerprint(session_id),
        "tool request received"
    );
}

/// The outcome category the closing line records for a tool call.
///
/// A fixed category rather than the error text: errors from backends, guards
/// and credential minting can carry URLs, provider detail or tokens, and
/// gateway logs are often shipped elsewhere. A result the tool itself marked
/// `isError` is a `tool_error`, not a success.
#[must_use]
pub fn tool_call_outcome(result: &crate::Result<serde_json::Value>) -> &'static str {
    use crate::Error as E;
    match result {
        Ok(value) if value.get("isError").and_then(serde_json::Value::as_bool) == Some(true) => {
            "tool_error"
        }
        Ok(_) => "ok",
        Err(error) => match error {
            E::Forbidden { .. } | E::ResponseFirewallRefused => "denied",
            E::BackendTimeout(_) => "timeout",
            E::BackendNotFound(_) | E::ToolNotFound(_) => "not_found",
            E::BackendUnavailable(_) | E::CircuitOpen(_) | E::TransportConnect(_) | E::Shutdown => {
                "unavailable"
            }
            E::Transport(_)
            | E::TransportPermanent(_)
            | E::Http(_)
            | E::JsonRpc { .. }
            | E::JsonRpcRetryable { .. }
            | E::OAuth(..)
            | E::Tls(..)
            | E::Io(_) => "backend_error",
            E::Protocol(_) | E::ProtocolVersionRejected { .. } | E::Json(_) => "invalid_request",
            E::Config(_)
            | E::ConfigValidation(_)
            | E::ConfigWatcher(_)
            | E::CapabilityHashMismatch { .. }
            | E::Internal(_) => "internal_error",
        },
    }
}

/// Run `call`, then log the closing half of the call it makes.
///
/// Without a closing line, a request the gateway answered and a response the
/// caller never received read alike in the log: a caller can time out on a
/// call the gateway completed minutes earlier. This line carries the opening
/// line's `trace_id`, so one call joins from arrival to the response handed
/// back. It records `outcome(&result)`, never the error text.
///
/// The elapsed time is measured around `call` alone, not around the caller's
/// read of the result: a slow caller is not a slow backend.
pub async fn log_response_returned<F, T, E>(
    trace_id: &str,
    session_id: Option<&str>,
    call: F,
    outcome: impl FnOnce(&Result<T, E>) -> &'static str,
) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    let started = Instant::now();
    let result = call.await;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let category = outcome(&result);
    let session = session_fingerprint(session_id);
    if category == "ok" {
        tracing::info!(
            target: TOOL_CALL_TARGET,
            trace_id = %trace_id,
            session = %session,
            elapsed_ms,
            outcome = category,
            "tool response returned"
        );
    } else {
        tracing::warn!(
            target: TOOL_CALL_TARGET,
            trace_id = %trace_id,
            session = %session,
            elapsed_ms,
            outcome = category,
            "tool response returned"
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── generate ──────────────────────────────────────────────────────────

    #[test]
    fn generate_returns_gw_prefixed_string() {
        let id = generate();
        assert!(
            id.starts_with("gw-"),
            "trace ID must start with 'gw-': {id}"
        );
    }

    #[test]
    fn generate_embeds_valid_uuid_v4() {
        let id = generate();
        let uuid_part = id.strip_prefix("gw-").expect("prefix must be 'gw-'");
        let uuid = Uuid::parse_str(uuid_part).expect("UUID part must parse");
        assert_eq!(uuid.get_version_num(), 4, "must be UUID v4");
    }

    #[test]
    fn generate_produces_unique_ids_on_each_call() {
        let id1 = generate();
        let id2 = generate();
        assert_ne!(id1, id2, "each call must produce a unique ID");
    }

    // ── current / with_trace_id ───────────────────────────────────────────

    #[tokio::test]
    async fn current_returns_none_outside_scope() {
        // GIVEN: no with_trace_id scope
        // WHEN: current() is called
        // THEN: returns None
        assert_eq!(current(), None);
    }

    #[tokio::test]
    async fn current_returns_id_inside_scope() {
        // GIVEN: a known trace ID
        let id = generate();
        // WHEN: inside a with_trace_id scope
        let found = with_trace_id(id.clone(), async { current() }).await;
        // THEN: current() returns the installed ID
        assert_eq!(found, Some(id));
    }

    #[tokio::test]
    async fn nested_scope_shadows_outer_scope() {
        // GIVEN: two distinct trace IDs
        let outer = "gw-outer".to_string();
        let inner = "gw-inner".to_string();
        // WHEN: nested with_trace_id scopes
        let result = with_trace_id(outer.clone(), async {
            let outer_seen = current();
            let inner_seen = with_trace_id(inner.clone(), async { current() }).await;
            (outer_seen, inner_seen)
        })
        .await;
        // THEN: each scope sees its own ID
        assert_eq!(result.0, Some(outer));
        assert_eq!(result.1, Some(inner));
    }

    #[tokio::test]
    async fn current_returns_none_after_scope_exits() {
        // GIVEN: a scope that completes
        let id = generate();
        with_trace_id(id, async {}).await;
        // THEN: after the scope, current() is None again
        assert_eq!(current(), None);
    }

    // ── log_tool_request_received / log_response_returned ─────────────────

    /// One captured event: its target, its message and its fields as text.
    type Captured = (String, String, std::collections::HashMap<String, String>);

    /// Collect every event `body` emits.
    ///
    /// The collector is scoped to this call with
    /// [`tracing::subscriber::with_default`]; nothing is installed process-wide,
    /// so tests cannot see each other's events or depend on their order.
    fn capture_events(body: impl FnOnce()) -> Vec<Captured> {
        use tracing::field::{Field, Visit};
        use tracing_subscriber::Registry;
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

        #[derive(Default)]
        struct Fields(std::collections::HashMap<String, String>);

        impl Visit for Fields {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0.insert(field.name().to_string(), value.to_string());
            }

            fn record_u64(&mut self, field: &Field, value: u64) {
                self.0
                    .insert(field.name().to_string(), format!("u64:{value}"));
            }

            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0
                    .insert(field.name().to_string(), format!("{value:?}"));
            }
        }

        struct Collector(std::sync::Arc<std::sync::Mutex<Vec<Captured>>>);

        impl<S: tracing::Subscriber> Layer<S> for Collector {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                let mut fields = Fields::default();
                event.record(&mut fields);
                let message = fields.0.remove("message").unwrap_or_default();
                let target = event.metadata().target().to_string();
                self.0
                    .lock()
                    .expect("collector lock")
                    .push((target, message, fields.0));
            }
        }

        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = Registry::default()
            .with(tracing::level_filters::LevelFilter::TRACE)
            .with(Collector(events.clone()));
        tracing::subscriber::with_default(subscriber, body);
        let recorded = events.lock().expect("collector lock");
        recorded.clone()
    }

    /// Run one call through both halves and return what they logged.
    fn one_call(
        args: &serde_json::Value,
        session_id: Option<&str>,
        result: crate::Result<serde_json::Value>,
    ) -> (String, Vec<Captured>) {
        let trace_id = generate();
        let events = capture_events(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime.block_on(async {
                log_tool_request_received(&trace_id, Some("agent-a"), args, session_id);
                let _ = log_response_returned(
                    &trace_id,
                    session_id,
                    async { result },
                    tool_call_outcome,
                )
                .await;
            });
        });
        (trace_id, events)
    }

    fn named<'a>(events: &'a [Captured], message: &str) -> Vec<&'a Captured> {
        events.iter().filter(|(_, m, _)| m == message).collect()
    }

    /// Both halves join on `trace_id` and on one session fingerprint, never the
    /// raw session id.
    #[test]
    fn a_successful_call_logs_a_matched_pair_without_the_raw_session_id() {
        let args = serde_json::json!({"server": "backend", "tool": "search"});
        let (trace_id, events) = one_call(
            &args,
            Some("sess-secret-1"),
            Ok(serde_json::json!({"content": []})),
        );

        let opened = named(&events, "tool request received");
        let closed = named(&events, "tool response returned");
        assert_eq!(
            (opened.len(), closed.len()),
            (1, 1),
            "one line per half: {events:?}"
        );
        assert_eq!(opened[0].2.get("trace_id"), Some(&trace_id));
        assert_eq!(closed[0].2.get("trace_id"), Some(&trace_id));
        let session = opened[0].2.get("session").expect("a session fingerprint");
        assert_eq!(
            closed[0].2.get("session"),
            Some(session),
            "both halves correlate"
        );
        assert_ne!(session, "-");
        assert!(
            !format!("{events:?}").contains("sess-secret-1"),
            "the raw id is never logged: {events:?}"
        );
        assert_eq!(closed[0].2.get("outcome"), Some(&"ok".to_string()));
        assert_eq!(
            closed[0].2.get("elapsed_ms").map(|v| v.starts_with("u64:")),
            Some(true)
        );
        for (target, _, _) in &events {
            assert_eq!(
                target, TOOL_CALL_TARGET,
                "both halves use the pinned target"
            );
        }
    }

    /// A failed call closes with a category, never the error's text.
    #[test]
    fn a_failed_call_logs_its_category_and_not_the_error_text() {
        let args = serde_json::json!({"server": "backend", "tool": "search"});
        let error =
            crate::Error::Transport("https://backend.example/?token=hunter2 refused".to_string());
        let (_, events) = one_call(&args, None, Err(error));

        let closed = named(&events, "tool response returned");
        assert_eq!(closed.len(), 1, "one closing line: {events:?}");
        assert_eq!(
            closed[0].2.get("outcome"),
            Some(&"backend_error".to_string())
        );
        assert_eq!(closed[0].2.get("session"), Some(&"-".to_string()));
        assert!(
            !format!("{events:?}").contains("hunter2"),
            "no error text in the log: {events:?}"
        );
    }

    /// A result the tool marked `isError` is not counted as a success.
    #[test]
    fn a_tool_error_result_is_not_counted_as_ok() {
        let args = serde_json::json!({"server": "backend", "tool": "search"});
        let (_, events) = one_call(
            &args,
            None,
            Ok(serde_json::json!({"isError": true, "content": []})),
        );
        let closed = named(&events, "tool response returned");
        assert_eq!(closed[0].2.get("outcome"), Some(&"tool_error".to_string()));
    }

    /// Names logged before validation are bounded and escaped.
    #[test]
    fn unvalidated_names_cannot_inject_lines_or_grow_without_bound() {
        let long = "x".repeat(10_000);
        let args = serde_json::json!({"server": "evil\nfake line", "tool": long});
        let (_, events) = one_call(&args, None, Ok(serde_json::json!({})));

        let opened = named(&events, "tool request received");
        let server = opened[0].2.get("server").expect("server");
        assert!(!server.contains('\n'), "a newline is escaped: {server:?}");
        assert_eq!(server, "evil\\nfake line");
        let tool = opened[0].2.get("tool").expect("tool");
        assert_eq!(
            tool.chars().count(),
            MAX_LOGGED_NAME_CHARS + 1,
            "bounded, with a marker: {tool:?}"
        );
        assert!(tool.ends_with('…'));
    }

    /// The categories for the errors a call meets most.
    #[test]
    fn outcome_categories_for_common_errors() {
        use crate::Error as E;
        let of = |e: E| tool_call_outcome(&Err(e));
        assert_eq!(of(E::BackendTimeout("slow".into())), "timeout");
        assert_eq!(of(E::ResponseFirewallRefused), "denied");
        assert_eq!(of(E::ToolNotFound("t".into())), "not_found");
        assert_eq!(of(E::CircuitOpen("b".into())), "unavailable");
        assert_eq!(of(E::Internal("bug".into())), "internal_error");
    }
}
