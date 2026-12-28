// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Task-token comparison that is allowed to lose (MIK-6977).
//!
//! The published 81% figure is a *schema-only first-request* model: 100 tools ×
//! 150 tokens versus the README meta-surface × 260 tokens, with extra
//! discovery turns counted as zero. This module counts those turns, the caller-supplied host
//! context carried by every request, and accumulated discovery responses.
//! Each extra turn reloads both the host context and the meta-surface, so a
//! search-then-invoke path can cost more than loading every tool definition.
//!
//! Selection accuracy, end-to-end latency, and task success are **not**
//! produced here. Those need a live agent run.

/// Direct-connect tool-definition size used by `benchmarks/public_claims.json`.
pub const DIRECT_TOKENS_PER_TOOL: u64 = 150;
/// Meta-tool definition size used by `benchmarks/public_claims.json`: the
/// measured average of the README surface at four bytes per token, rounded up.
pub const META_TOKENS_PER_TOOL: u64 = 260;
/// README benchmark meta-surface. Eleven, not nine: `webhooks.enabled`
/// defaults to true, so a default HTTP deployment is served
/// `gateway_webhook_status`, and it has a reload context, so it is served
/// `gateway_reload_config` too. Quantified at admin standing, matching
/// `meta_tools.standing` in `benchmarks/public_claims.json`.
pub const README_META_TOOLS: u64 = 11;
/// Tool counts the ticket asked for.
pub const TOOL_COUNTS: [u64; 4] = [50, 100, 200, 500];
/// Default discovery path: `gateway_search_tools` then `gateway_invoke`.
pub const DEFAULT_EXTRA_TURNS: u64 = 2;
const DISCOVERY_RESPONSE_FIXTURE: &str =
    include_str!("../benchmarks/discovery_response_fixture.json");

/// Conservative four-bytes-per-token estimate for the checked-in discovery response.
pub fn representative_discovery_response_tokens() -> u64 {
    u64::try_from(DISCOVERY_RESPONSE_FIXTURE.len())
        .unwrap_or(u64::MAX)
        .div_ceil(4)
}

fn accumulated_discovery_history_tokens(extra_discovery_turns: u64) -> u64 {
    let search_turns = extra_discovery_turns.saturating_sub(1);
    // Each search response is present in its immediate follow-up request and
    // remains in every later request, including the final-answer request.
    let history_copies = search_turns.saturating_mul(search_turns.saturating_add(3)) / 2;
    representative_discovery_response_tokens().saturating_mul(history_copies)
}

/// One row of eager-vs-meta task-token math.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskTokenRow {
    /// Permitted backend tools.
    pub n_tools: u64,
    /// Extra LLM turns on the meta path (0 = schema-only first request).
    pub extra_discovery_turns: u64,
    /// Non-schema host context carried by every request.
    pub host_context_tokens_per_request: u64,
    /// Eager: every tool definition loaded once.
    pub eager_tokens: u64,
    /// Meta: repeated meta-surface plus accumulated discovery-response history.
    pub meta_tokens: u64,
    /// `(1 - meta/eager) * 100`. Negative means the meta path lost.
    pub savings_percent: f64,
}

impl TaskTokenRow {
    /// True when the meta path used fewer tokens than eager load.
    pub fn meta_wins(&self) -> bool {
        self.meta_tokens < self.eager_tokens
    }
}

/// Presentation-only percentage derived from the exact integer token counts.
///
/// A very large `u64` can lose low-order bits when represented as `f64`, but
/// that does not affect the retained counts or the `meta_wins` decision. The
/// percentage is display data and does not drive control flow.
#[allow(clippy::cast_precision_loss)]
fn savings_percent(eager_tokens: u64, meta_tokens: u64) -> f64 {
    if eager_tokens == 0 {
        0.0
    } else {
        (1.0 - (meta_tokens as f64 / eager_tokens as f64)) * 100.0
    }
}

/// Compare eager load against a meta-surface that pays `extra_discovery_turns`.
///
/// A completed direct tool call is two requests (prompt + follow-up), each
/// still carrying every tool definition. The meta path is `1 + extra` requests
/// (prompt + search + invoke when extra is 2). Same completed-task length is
/// required on both sides so the comparison can lose.
pub fn task_tokens(
    n_tools: u64,
    extra_discovery_turns: u64,
    host_context_tokens_per_request: u64,
) -> TaskTokenRow {
    assert!(
        extra_discovery_turns > 0,
        "completed-task token math requires at least one meta-tool turn; use schema_only_first_request for zero"
    );
    let eager_turns = 2;
    let meta_turns = extra_discovery_turns.saturating_add(1);
    let eager_tokens = n_tools
        .saturating_mul(DIRECT_TOKENS_PER_TOOL)
        .saturating_mul(eager_turns)
        .saturating_add(host_context_tokens_per_request.saturating_mul(eager_turns));
    let meta_tokens = README_META_TOOLS
        .saturating_mul(META_TOKENS_PER_TOOL)
        .saturating_mul(meta_turns)
        .saturating_add(host_context_tokens_per_request.saturating_mul(meta_turns))
        .saturating_add(accumulated_discovery_history_tokens(extra_discovery_turns));
    let savings_percent = savings_percent(eager_tokens, meta_tokens);
    TaskTokenRow {
        n_tools,
        extra_discovery_turns,
        host_context_tokens_per_request,
        eager_tokens,
        meta_tokens,
        savings_percent,
    }
}

/// Schema-only first-request row: one request each side, no extra turns.
pub fn schema_only_first_request(n_tools: u64) -> TaskTokenRow {
    let eager_tokens = n_tools.saturating_mul(DIRECT_TOKENS_PER_TOOL);
    let meta_tokens = README_META_TOOLS.saturating_mul(META_TOKENS_PER_TOOL);
    let savings_percent = savings_percent(eager_tokens, meta_tokens);
    TaskTokenRow {
        n_tools,
        extra_discovery_turns: 0,
        host_context_tokens_per_request: 0,
        eager_tokens,
        meta_tokens,
        savings_percent,
    }
}

/// Ticket matrix: 50/100/200/500 tools at the default extra-turn count.
pub fn task_token_matrix(host_context_tokens_per_request: u64) -> [TaskTokenRow; 4] {
    TOOL_COUNTS.map(|n| task_tokens(n, DEFAULT_EXTRA_TURNS, host_context_tokens_per_request))
}

#[cfg(tp3)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_only_100_tools_matches_readme_model() {
        let row = schema_only_first_request(100);
        assert_eq!(row.eager_tokens, 15_000);
        assert_eq!(row.meta_tokens, 2_860);
        assert!((row.savings_percent - 80.933).abs() < 0.01);
        assert!(row.meta_wins());
    }

    #[test]
    fn extra_turns_can_make_meta_lose() {
        let win = task_tokens(100, 1, 0);
        let lose = task_tokens(100, 20, 0);
        assert!(win.meta_wins());
        assert!(!lose.meta_wins());
        assert!(lose.savings_percent < 0.0);
        assert!(lose.meta_tokens > lose.eager_tokens);
    }

    #[test]
    #[should_panic(expected = "use schema_only_first_request for zero")]
    fn zero_extra_turns_are_not_a_completed_task() {
        let _ = task_tokens(100, 0, 0);
    }

    #[test]
    fn discovery_response_history_is_counted() {
        let row = task_tokens(100, 2, 0);
        let schemas_only = README_META_TOOLS * META_TOKENS_PER_TOOL * 3;
        assert_eq!(
            row.meta_tokens,
            schemas_only + 2 * representative_discovery_response_tokens()
        );
    }

    #[test]
    fn matrix_covers_the_four_tool_counts() {
        let rows = task_token_matrix(27_000);
        assert_eq!(rows[0].n_tools, 50);
        assert_eq!(rows[1].n_tools, 100);
        assert_eq!(rows[2].n_tools, 200);
        assert_eq!(rows[3].n_tools, 500);
        assert!(
            rows.iter()
                .all(|r| r.extra_discovery_turns == DEFAULT_EXTRA_TURNS)
        );
        assert!(
            rows.iter()
                .all(|r| r.host_context_tokens_per_request == 27_000)
        );
    }

    #[test]
    fn host_context_is_reloaded_on_every_request() {
        let without_host = task_tokens(100, 2, 0);
        let with_host = task_tokens(100, 2, 27_000);
        assert_eq!(with_host.eager_tokens - without_host.eager_tokens, 54_000);
        assert_eq!(with_host.meta_tokens - without_host.meta_tokens, 81_000);
    }
}
