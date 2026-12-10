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
/// seeing these lines, and they moved out of `invoke` into this module. One
/// target for both halves keeps a call's pair adjacent in a filtered log.
pub const TOOL_CALL_TARGET: &str = "mcp_gateway::gateway::meta_mcp::invoke";

/// Log the opening half of a tool call: the line a `tool response returned`
/// closes.
///
/// `session_id` is recorded beside `trace_id` because a session outlives a
/// call — a caller that timed out and retried shows the same `session_id` on
/// both attempts, which is what tells the two apart from a backend that was
/// called once.
pub fn log_tool_invoked(
    trace_id: &str,
    agent_id: &str,
    server: &str,
    tool: &str,
    session_id: Option<&str>,
) {
    tracing::info!(
        target: TOOL_CALL_TARGET,
        agent_id = %agent_id,
        server = %server,
        tool = %tool,
        trace_id = %trace_id,
        session_id = session_id.unwrap_or("-"),
        "tool invoked"
    );
}

/// Run `call`, then log the closing half of the call it makes.
///
/// The gateway logs `tool invoked` when a call arrives. Without a matching
/// line when the response is produced, a request the gateway answered and a
/// response the caller never received read alike in the log — a caller can
/// time out on a call the gateway completed minutes earlier and nothing in
/// the log separates the two. This emits the closing line on the single
/// delivery boundary, carrying the same `trace_id` as the opening one, so one
/// call joins from arrival to the response handed back and a stall is one
/// grep rather than an inference.
///
/// The elapsed time is measured around `call` alone, not around the caller's
/// read of the result: a slow caller is not a slow backend.
pub async fn log_response_returned<F, T, E>(
    trace_id: &str,
    session_id: Option<&str>,
    call: F,
) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let started = Instant::now();
    let outcome = call.await;
    let elapsed_ms = started.elapsed().as_millis();
    let session_id = session_id.unwrap_or("-");
    match &outcome {
        Ok(_) => tracing::info!(
            target: TOOL_CALL_TARGET,
            trace_id = %trace_id,
            session_id = %session_id,
            elapsed_ms = elapsed_ms,
            "tool response returned"
        ),
        Err(error) => tracing::warn!(
            target: TOOL_CALL_TARGET,
            trace_id = %trace_id,
            session_id = %session_id,
            elapsed_ms = elapsed_ms,
            error = %error,
            "tool response returned"
        ),
    }
    outcome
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

    // ── log_tool_invoked / log_response_returned ──────────────────────────

    /// One captured event: its message and the string-valued fields.
    type Captured = (String, std::collections::HashMap<String, String>);

    /// Collect every event the test body emits.
    ///
    /// The collector is scoped per test with
    /// [`tracing::subscriber::with_default`], so each test sees its own events
    /// regardless of what other tests are doing or what order they run in. A
    /// process-wide default carries only the level filter, which `tracing`
    /// needs to register callsite interest; it emits nothing itself.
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
                self.0
                    .lock()
                    .expect("collector lock")
                    .push((message, fields.0));
            }
        }

        // `tracing` caches each callsite's interest process-wide, and a callsite
        // is first registered under whatever subscriber was current when it was
        // hit. A global default is what makes that registration level safe no
        // matter which test runs first; it is filter-only and emits nothing, so
        // it cannot swallow the events the scoped collector below records.
        static INTEREST: std::sync::Once = std::sync::Once::new();
        INTEREST.call_once(|| {
            let _ = tracing::subscriber::set_global_default(
                Registry::default().with(tracing::level_filters::LevelFilter::TRACE),
            );
        });

        let events: std::sync::Arc<std::sync::Mutex<Vec<Captured>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = Registry::default()
            .with(tracing::level_filters::LevelFilter::TRACE)
            .with(Collector(events.clone()));
        tracing::subscriber::with_default(subscriber, body);
        let recorded = events.lock().expect("collector lock");
        recorded.clone()
    }

    /// The closing line joins the opening one on a call that succeeds.
    ///
    /// A caller can time out on a call the gateway answered minutes earlier,
    /// and without the closing line the log cannot tell that apart from a
    /// request the gateway never finished. The join is `trace_id`, so both
    /// lines must carry the same one.
    #[test]
    fn response_returned_joins_tool_invoked_on_the_success_path() {
        // GIVEN: a call that produces a response
        let trace_id = generate();
        let events = capture_events(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime.block_on(async {
                log_tool_invoked(&trace_id, "agent-a", "backend", "tool", Some("sess-1"));
                let _: Result<u8, std::io::Error> =
                    log_response_returned(&trace_id, Some("sess-1"), async { Ok(7) }).await;
            });
        });

        // THEN: exactly one closing line, carrying the opening line's trace_id
        let opened: Vec<_> = events.iter().filter(|(m, _)| m == "tool invoked").collect();
        let closed: Vec<_> = events
            .iter()
            .filter(|(m, _)| m == "tool response returned")
            .collect();
        assert_eq!(opened.len(), 1, "one opening line: {events:?}");
        assert_eq!(closed.len(), 1, "one closing line: {events:?}");
        assert_eq!(closed[0].1.get("trace_id"), Some(&trace_id));
        assert_eq!(closed[0].1.get("trace_id"), opened[0].1.get("trace_id"));
        assert_eq!(closed[0].1.get("session_id"), Some(&"sess-1".to_string()));
        assert!(
            !closed[0].1.contains_key("error"),
            "a produced response carries no error field: {events:?}"
        );
    }

    /// The error path closes the call too, and says why.
    ///
    /// A call that fails never produces a response, so its closing line is a
    /// `warn` carrying the error. Leaving it out would make a failed call look
    /// like a lost response — the exact ambiguity the pair exists to remove.
    #[test]
    fn response_returned_reports_the_error_path() {
        // GIVEN: a call that errors
        let trace_id = generate();
        let events = capture_events(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime.block_on(async {
                log_tool_invoked(&trace_id, "agent-a", "backend", "tool", None);
                let _: Result<u8, std::io::Error> = log_response_returned(&trace_id, None, async {
                    Err(std::io::Error::other("backend refused"))
                })
                .await;
            });
        });

        // THEN: one closing line, same trace_id, carrying the error
        let opened: Vec<_> = events.iter().filter(|(m, _)| m == "tool invoked").collect();
        let closed: Vec<_> = events
            .iter()
            .filter(|(m, _)| m == "tool response returned")
            .collect();
        assert_eq!(closed.len(), 1, "one closing line: {events:?}");
        assert_eq!(closed[0].1.get("trace_id"), opened[0].1.get("trace_id"));
        assert_eq!(closed[0].1.get("session_id"), Some(&"-".to_string()));
        assert!(
            closed[0]
                .1
                .get("error")
                .is_some_and(|e| e.contains("backend refused")),
            "the closing line must name the error: {events:?}"
        );
    }

    /// Both halves carry the target log filters use.
    ///
    /// These lines live in this module but were emitted from `invoke` before
    /// they moved, so a filter naming that module path is a real, working
    /// filter users have. Left to the module path the filter would silently
    /// stop matching; pinning the target keeps it.
    #[test]
    fn both_halves_are_emitted_under_the_invoke_target() {
        use tracing_subscriber::layer::SubscriberExt as _;

        // The target is a compile-time attribute on the macro, so the only way
        // to observe it is to ask the subscriber what it was called under.
        #[derive(Default)]
        struct TargetCollector(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::layer::Layer<S> for TargetCollector {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let meta = event.metadata();
                self.0
                    .lock()
                    .expect("collector lock")
                    .push(meta.target().to_string());
            }
        }

        static INTEREST: std::sync::Once = std::sync::Once::new();
        INTEREST.call_once(|| {
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::Registry::default()
                    .with(tracing::level_filters::LevelFilter::TRACE),
            );
        });

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::Registry::default()
            .with(tracing::level_filters::LevelFilter::TRACE)
            .with(TargetCollector(seen.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime.block_on(async {
                let id = "gw-target";
                log_tool_invoked(id, "agent-a", "backend", "tool", None);
                let _: Result<u8, std::io::Error> =
                    log_response_returned(id, None, async { Ok(1) }).await;
            });
        });

        let targets = seen.lock().expect("collector lock");
        assert_eq!(targets.len(), 2, "one line per half: {targets:?}");
        for target in targets.iter() {
            assert_eq!(
                target, TOOL_CALL_TARGET,
                "both halves must use the pinned target: {targets:?}"
            );
        }
    }
}
