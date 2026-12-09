// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Pure helper functions for Meta-MCP, extracted for testability.
//!
//! These are stateless functions with no async or backend dependencies.
//! Tool schema definitions live in [`super::meta_mcp_tool_defs`].

use crate::error::rpc_codes::INVALID_PARAMS;
use serde_json::{Value, json};

use crate::failsafe::CircuitBreakerStats;
use crate::gateway::meta_mcp_tool_defs::MetaToolExposure;
use crate::protocol::{
    Content, Info, InitializeResult, JsonRpcResponse, PromptsCapability, RequestId,
    ResourcesCapability, ServerCapabilities, Tool, ToolsCallResult, ToolsCapability,
};
use crate::ranking::SearchResult;

#[cfg(test)]
pub(crate) use super::meta_mcp_helpers_routing::build_routing_instructions;
pub(crate) use super::meta_mcp_helpers_routing::{RoutingEntry, build_routing_guide};
use super::meta_mcp_helpers_text::{char_prefix, word_matches_text};
use crate::stats::StatsSnapshot;
use crate::{Error, Result};

// Re-export tool definitions so callers need only one import.
// The individual builders are used via `super::*` in the tests sub-module.
#[allow(unused_imports)]
pub(crate) use super::meta_mcp_tool_defs::{
    ToolTotal, build_base_tools, build_code_mode_execute_tool, build_code_mode_search_tool,
    build_code_mode_tools, build_kill_server_tool, build_list_disabled_capabilities_tool,
    build_meta_tools, build_reload_capabilities_tool, build_reload_config_tool,
    build_revive_server_tool, build_set_state_tool, build_stats_tool, build_webhook_status_tool,
};

// ============================================================================
// Pure functions (testable without async or backends)
// ============================================================================

/// Compute the Levenshtein edit distance between two strings.
///
/// Returns `0` for identical strings, `1` for a single insertion, deletion,
/// or substitution, and so on. Uses the standard two-row DP formulation for
/// `O(b_len)` space.
///
/// # Examples
///
/// ```ignore
/// assert_eq!(levenshtein("gateway_invoke", "gateway_invoke"), 0);
/// assert_eq!(levenshtein("gateway_invokee", "gateway_invoke"), 1);
/// assert_eq!(levenshtein("gatway_invoke", "gateway_invoke"), 1);
/// ```
pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let b_len = b_chars.len();
    let mut prev: Vec<usize> = (0..=b_len).collect();
    let mut curr = vec![0; b_len + 1];
    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            curr[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(curr[j] + 1);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_len]
}

/// Build a "Did you mean?" suggestion message for an unknown tool name.
///
/// Searches `candidates` for names within Levenshtein distance ≤ `threshold`
/// of `tool_name`, returns up to `max_suggestions` sorted by ascending
/// distance. Returns `None` when no candidate is close enough.
///
/// # Examples
///
/// ```ignore
/// let candidates = ["gateway_invoke", "gateway_search_tools", "gateway_list_tools"];
/// let msg = did_you_mean("gateway_invokee", &candidates, 3, 3);
/// assert!(msg.is_some_and(|m: &str| m.contains("gateway_invoke")));
/// ```
pub(crate) fn did_you_mean(
    tool_name: &str,
    candidates: &[&str],
    threshold: usize,
    max_suggestions: usize,
) -> Option<String> {
    let mut suggestions: Vec<(&str, usize)> = candidates
        .iter()
        .map(|name| (*name, levenshtein(tool_name, name)))
        .filter(|(_, dist)| *dist <= threshold)
        .collect();
    suggestions.sort_by_key(|(_, d)| *d);
    suggestions.truncate(max_suggestions);

    if suggestions.is_empty() {
        return None;
    }

    let names: Vec<&str> = suggestions.iter().map(|(n, _)| *n).collect();
    Some(format!("Did you mean: {}?", names.join(", ")))
}

/// Extract the client protocol version from initialize params.
///
/// Returns `"2024-11-05"` when params are `None` or missing `protocolVersion`.
pub(crate) fn extract_client_version(params: Option<&Value>) -> &str {
    extract_nested_optional_str(params, "protocolVersion").unwrap_or("2024-11-05")
}

/// Extract an optional string field from a JSON object.
pub(crate) fn extract_optional_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

/// Extract an optional nested string field from optional params.
pub(crate) fn extract_nested_optional_str<'a>(
    params: Option<&'a Value>,
    key: &str,
) -> Option<&'a str> {
    params.and_then(|p| extract_optional_str(p, key))
}

/// Build a standard invalid-params response for a missing top-level string parameter.
pub(crate) fn missing_parameter_response(id: &RequestId, key: &str) -> JsonRpcResponse {
    JsonRpcResponse::error(
        Some(id.clone()),
        INVALID_PARAMS,
        format!("Missing '{key}' parameter"),
    )
}

/// Extract an optional boolean parameter, defaulting when missing or wrong type.
pub(crate) fn extract_bool_or(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

/// Extensions advertised by `initialize`, to a peer that declared `era`.
///
/// **This conditional is a design event** (`development-process.md` §P3): the
/// release ruling of 2026-09-07 said BUILD the mechanism for
/// `MIK-7272.TASK.1.10b`, and said nothing about serving it conditionally. The
/// era key is a decision made during implementation, it changes what
/// `MIK-7272.TASK.1.10` asserts, and it touches an observable contract, so it
/// is named here rather than shipped quietly.
///
/// It is **not** the narrowing the ruling refused. The narrowing said the
/// extension belongs to `server/discover` and `initialize` never serves it —
/// leaving a criterion unbuilt. This serves it from `initialize`, populated,
/// to every peer that can reach the methods it advertises. The 2025 arm stays
/// empty for a protocol-correctness reason, which the ruling's own escape
/// hatch names as outranking a scope preference: a peer that declares no era
/// is refused `tasks/get`, `tasks/update` and `tasks/cancel` with -32601 by
/// `ADDED_IN_2026_07_28` (`src/gateway/router/handlers.rs`), so advertising
/// the extension to it would claim a capability the gateway actively refuses
/// that audience. The arm is reachable, not decorative: `initialize` is absent
/// from `REMOVED_IN_2026_07_28`, so a peer declaring 2026 reaches this handler
/// and takes the populated arm.
///
/// Source is [`discovery_extensions`], so the handshake and `server/discover`
/// build their lists from one declaration. They differ only in the Events
/// offer: `initialize` always passes `EventsOffer::NotOffered`, and discovery
/// passes the live offer.
///
/// Events is never offered here, whatever the request's era. Its offer follows
/// the revision `initialize` SELECTS, not the one a request names, and
/// `initialize` only ever selects from `SUPPORTED_VERSIONS` (2025-11-25 and
/// older), where SEP-3415 does not define the extension and `events/*` answers
/// -32601 (`ADDED_IN_2026_07_28`).
pub(crate) fn initialize_extensions(
    era: crate::protocol::meta::Era,
) -> std::collections::HashMap<String, Value> {
    match era {
        crate::protocol::meta::Era::Modern => {
            discovery_extensions(crate::protocol::extensions::EventsOffer::NotOffered)
        }
        // Byte-identity for a peer that declares nothing is what `DISCOVER.3`
        // pins, and an always-present `"extensions": {}` would break it: a key
        // that appears for every client is a handshake change, not an additive
        // one.
        crate::protocol::meta::Era::Legacy => std::collections::HashMap::new(),
    }
}

/// Extensions advertised by `server/discover`, the 2026-07-28 surface.
///
/// Read from [`ExtensionSet::gateway_declares`] rather than assembled from
/// literals, so what discovery advertises and what negotiation accepts are the
/// same list by construction — see
/// the cluster b capability and trace metadata design §3.1a
/// for why the source is the implemented set and never a catalogue of known
/// identifiers. `events` says whether the events service can serve this
/// surface; Tasks is always declared. The served keys are sorted by identifier
/// (`ExtensionSet::to_extensions`).
pub(crate) fn discovery_extensions(
    events: crate::protocol::extensions::EventsOffer,
) -> std::collections::HashMap<String, Value> {
    crate::protocol::extensions::ExtensionSet::gateway_declares(events)
        .to_extensions()
        .into_iter()
        .collect()
}

/// Build `ServerCapabilities` from an explicit extension source.
///
/// Split out from [`build_initialize_result`] so the extension source is an
/// injectable parameter rather than a value read from a module-level
/// constant: a test can perturb `extensions` here and observe the wire value
/// change, which is the only way to prove the populate is wired rather than
/// left at its `Default` (design test plan §5.1, §4.1).
/// Only `tools.listChanged` can be true, and only for a feed that delivers it
/// to this caller (F24, MIK-8278).
pub(crate) fn build_server_capabilities(
    extensions: std::collections::HashMap<String, Value>,
    feed: super::ChangeFeed,
) -> ServerCapabilities {
    ServerCapabilities {
        tools: Some(ToolsCapability {
            list_changed: feed.announces_tools(),
            #[cfg(feature = "spec-preview")]
            filtering: Some(true),
            #[cfg(feature = "spec-preview")]
            resolve: Some(true),
        }),
        resources: Some(ResourcesCapability {
            subscribe: false,
            list_changed: false,
        }),
        prompts: Some(PromptsCapability {
            list_changed: false,
        }),
        logging: Some(std::collections::HashMap::new()),
        extensions,
        ..Default::default()
    }
}

/// Build the `InitializeResult` for a given negotiated protocol version.
///
/// `instructions` is appended after the static preamble; pass an empty string
/// to get the minimal discovery-only text.
pub(crate) fn build_initialize_result(
    negotiated_version: &str,
    instructions: &str,
    era: crate::protocol::meta::Era,
    feed: super::ChangeFeed,
) -> InitializeResult {
    InitializeResult {
        protocol_version: negotiated_version.to_string(),
        capabilities: build_server_capabilities(initialize_extensions(era), feed),
        server_info: Info {
            name: "mcp-gateway".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            title: Some("MCP Gateway".to_string()),
            description: Some(
                "Universal MCP Gateway with Meta-MCP for dynamic tool discovery".to_string(),
            ),
        },
        instructions: Some(instructions.to_string()),
    }
}

/// Build the dynamic discovery preamble shared by all initialize responses.
///
/// Includes the live tool and server counts so the agent understands the
/// scope of what is available without listing all schemas and bloating the
/// prompt with every backend tool definition.
///
/// # Arguments
///
/// * `tool_count`   — total tools across all backends, or `None` when any backend
///   has yet to be enumerated (a cached count of `0` would otherwise read as "no tools")
/// * `server_count` — number of registered backends (running or not)
/// * `exposure`     — the meta-tool allow-list; only exposed tools are named
///
/// # Examples
///
/// ```ignore
/// let preamble = build_discovery_preamble(Some(42), 3, &MetaToolExposure::expose_all());
/// assert!(preamble.contains("42 tools"));
/// assert!(preamble.contains("3 backends"));
/// assert!(preamble.contains("FIRST"));
/// ```
pub(crate) fn build_discovery_preamble(
    tool_count: ToolTotal,
    server_count: usize,
    exposure: &MetaToolExposure,
) -> String {
    // Only name tools the operator actually exposed. `initialize` reaches every
    // client before any `tools/list`, so an unfiltered preamble would announce
    // the existence of tools the allow-list hides - the same disclosure the
    // refusal path is worded to avoid - and would steer clients into calls the
    // gateway then refuses.
    // The total is a cache reading, so it is a floor until every backend has been
    // enumerated. Stating it as an exact count is what makes a cold gateway
    // announce "0 tools across N backends" - the opposite of the truth.
    let mut out = format!(
        "This server manages {} across {server_count} backends.\n",
        tool_count.phrase()
    );
    let search = exposure.is_exposed("gateway_search_tools");
    let invoke = exposure.is_exposed("gateway_invoke");
    let list_tools = exposure.is_exposed("gateway_list_tools");
    let list_servers = exposure.is_exposed("gateway_list_servers");

    if search {
        out.push_str(
            "Use gateway_search_tools FIRST to find relevant tools by keyword before invoking.\n",
        );
    }
    out.push_str("Tool schemas are not listed directly so the prompt stays compact.\n");

    if search || invoke {
        out.push_str("\nDiscovery pattern:\n");
        if search {
            out.push_str(
                "1. gateway_search_tools(query=\"your keyword\") -- find tools matching your need\n",
            );
        }
        if invoke {
            out.push_str(
                "2. gateway_invoke(server=\"X\", tool=\"Y\", arguments={...}) -- call the tool\n",
            );
        }
    }

    if list_tools || list_servers {
        out.push_str("\nDirect listing (when you know the backend):\n");
        if list_tools {
            out.push_str(
                "- gateway_list_tools(server=\"brave\") -- list tools from a specific backend\n",
            );
        }
        if list_servers {
            out.push_str("- gateway_list_servers -- list all backends with status\n");
        }
    }
    out
}

/// Parse a Code Mode tool reference into `(tool_name, server)`.
///
/// Accepts two formats:
/// - `"server:tool_name"` — explicit server prefix (colon-separated)
/// - `"tool_name"` — bare name (server is `None`, caller must resolve)
pub(crate) fn parse_code_mode_tool_ref(tool_ref: &str) -> (&str, Option<&str>) {
    match tool_ref.split_once(':') {
        Some((server, tool)) => (tool, Some(server)),
        None => (tool_ref, None),
    }
}

/// Return `true` when `query` is a glob pattern (contains `*` or `?`).
pub(crate) fn is_glob_pattern(query: &str) -> bool {
    query.contains('*') || query.contains('?')
}

/// Match a tool name against a glob pattern.
///
/// Supports:
/// - `*` — matches any sequence of characters (including empty)
/// - `?` — matches exactly one character
///
/// The match is case-insensitive.
pub(crate) fn tool_name_matches_glob(tool_name: &str, pattern: &str) -> bool {
    let name = tool_name.to_lowercase();
    let pat = pattern.to_lowercase();
    glob_match_impl(&name, &pat)
}

/// Check whether a tool matches a glob pattern on its **name only**.
///
/// Returns `true` when the tool name (lowercased) matches the given glob
/// pattern (also lowercased).  Use this instead of [`tool_matches_query`]
/// when the query contains `*` or `?` characters.
pub(crate) fn tool_matches_glob(tool: &Tool, pattern: &str) -> bool {
    tool_name_matches_glob(&tool.name, pattern)
}

/// Glob matching on char slices: collects each side once and hands both to
/// the iterative matcher [`glob_match_steps`].
///
/// Both `text` and `pattern` must already be lowercased by the caller.
fn glob_match_impl(text: &str, pattern: &str) -> bool {
    let text_chars: Vec<char> = text.chars().collect();
    let pat_chars: Vec<char> = pattern.chars().collect();
    glob_match_steps(&text_chars, &pat_chars).0
}

/// Iterative char-slice glob matcher, with the number of matcher steps taken;
/// the count is what the MIK-8683 bound tests read.
///
/// `*` matches any run including empty, `?` exactly one char, anchored at
/// both ends, no escapes. Pattern and text must already be lowercased by the
/// caller.
///
/// It is iterative, with backtrack to the last star (MIK-8683; the old
/// recursion took about C(n+k, n) calls, 2.5e11 for 40 stars against an
/// 11-char name).
///
/// The bound, and why: `steps` counts every iteration of both loops. A phase
/// runs from one backtrack to the next. Within a phase every main-loop
/// iteration advances `pi` except the final mismatch, so a phase has at most
/// m+1 iterations. Each backtrack moves the star's text index forward by
/// one, and a later `*` replaces the remembered star only at the current
/// text index, which is never behind the old one, so that index never moves
/// back and there are at most n+1 phases. The trailing-star loop adds at most
/// m. Total `steps <= (n+1)(m+1) + m` for n = text chars and m = pattern
/// chars.
fn glob_match_steps(text: &[char], pattern: &[char]) -> (bool, u64) {
    let mut steps: u64 = 0;
    let mut ti: usize = 0;
    let mut pi: usize = 0;
    let mut star: Option<(usize, usize)> = None;
    while ti < text.len() {
        steps += 1;
        if pi < pattern.len() && pattern[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return (false, steps);
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        steps += 1;
        pi += 1;
    }
    (pi == pattern.len(), steps)
}

/// Check whether a tool matches a search query by server, name or description.
///
/// The `query` may contain multiple whitespace-separated words. A tool
/// matches if **any** query word (or any of its synonyms) appears
/// case-insensitively in the tool name, its description (including keyword
/// tags), or the name of the backend that serves it. The serving backend is
/// part of the haystack because a caller that knows which server it wants
/// otherwise has to guess a tool name to find that server's tools at all.
pub(crate) fn tool_matches_query(server: &str, tool: &Tool, query: &str) -> bool {
    let name_lower = tool.name.to_lowercase();
    let desc_lower = tool.description.as_deref().unwrap_or("").to_lowercase();
    let server_lower = server.to_lowercase();

    query.split_whitespace().any(|word| {
        word_matches_text(word, &name_lower)
            || word_matches_text(word, &desc_lower)
            || word_matches_text(word, &server_lower)
    })
}

/// Build suggestions from the tag index when a search returns zero results.
///
/// Finds tags that share a common prefix with any query word (length ≥ 3) or
/// that contain any query word as a substring. Returns at most 5 suggestions,
/// alphabetically sorted, with duplicates removed.
///
/// # Arguments
///
/// * `query` — the original (lowercased) search query
/// * `all_tags` — union of all keyword tags available across backends
pub(crate) fn build_suggestions(query: &str, all_tags: &[String]) -> Vec<String> {
    const MIN_PREFIX_LEN: usize = 3;
    const MAX_SUGGESTIONS: usize = 5;

    let words: Vec<&str> = query.split_whitespace().collect();

    let mut seen = std::collections::BTreeSet::new();

    for tag in all_tags {
        let tag_lower = tag.to_lowercase();
        let is_match = words.iter().any(|word| {
            // Substring: tag contains the word
            tag_lower.contains(*word)
            // Or: word is long enough and shares a common prefix with the tag
            || char_prefix(word, MIN_PREFIX_LEN)
                .is_some_and(|prefix| tag_lower.starts_with(prefix))
        });
        if is_match {
            seen.insert(tag_lower);
        }
    }

    seen.into_iter().take(MAX_SUGGESTIONS).collect()
}

/// Build a search match JSON object from a tool and server name.
///
/// Truncates description to 500 characters. When `chains_with` is non-empty,
/// a `"chains_with"` array is included to surface composition hints to the caller.
pub(crate) fn build_match_json(server: &str, tool: &Tool) -> Value {
    build_match_json_with_chains(server, tool, &[])
}

/// Build a search match JSON object with optional tool composition hints.
///
/// Like [`build_match_json`] but includes a `"chains_with"` field when the
/// capability declares downstream tools it commonly chains into.
pub(crate) fn build_match_json_with_chains(
    server: &str,
    tool: &Tool,
    chains_with: &[String],
) -> Value {
    let description = tool
        .description
        .as_deref()
        .unwrap_or("")
        .chars()
        .take(500)
        .collect::<String>();

    if chains_with.is_empty() {
        json!({
            "server": server,
            "tool": tool.name,
            "description": description
        })
    } else {
        json!({
            "server": server,
            "tool": tool.name,
            "description": description,
            "chains_with": chains_with
        })
    }
}

/// Build a Code Mode search match JSON object.
///
/// Like [`build_match_json`] but optionally includes the full `input_schema`
/// so that the agent can immediately construct valid `gateway_execute` calls
/// without a separate schema-fetch step.
///
/// The tool reference format is `"server:tool_name"` — matching the
/// `gateway_execute` `"tool"` parameter convention.
pub(crate) fn build_code_mode_match_json(server: &str, tool: &Tool, include_schema: bool) -> Value {
    let description = tool
        .description
        .as_deref()
        .unwrap_or("")
        .chars()
        .take(500)
        .collect::<String>();

    let tool_ref = format!("{server}:{}", tool.name);

    if include_schema {
        json!({
            "tool": tool_ref,
            "description": description,
            "input_schema": tool.input_schema
        })
    } else {
        json!({
            "tool": tool_ref,
            "description": description
        })
    }
}

/// Convert ranked `SearchResult` items to JSON.
///
/// Ranking diagnostics are included only when `explain` is true (MIK-7084).
pub(crate) fn ranked_results_to_json(ranked: Vec<SearchResult>, explain: bool) -> Vec<Value> {
    ranked
        .into_iter()
        .map(|r| {
            let ranking =
                explain.then(|| crate::gateway::search_disclosure::ranking_debug_object(&r));
            let mut value = json!({
                "server": r.server,
                "tool": r.tool,
                "description": r.description,
                "score": r.score,
            });
            if let Some(ranking) = ranking
                && let Value::Object(ref mut map) = value
            {
                map.insert("ranking".to_string(), ranking);
            }
            value
        })
        .collect()
}

/// Build the final search response JSON.
///
/// `total_found` is the number of matches across ALL backends (before truncation).
/// `matches` may be truncated to the requested limit.
/// `suggestions` is only emitted (and only non-empty) when `matches` is empty —
/// callers should pass `&[]` when there are matches.
pub(crate) fn build_search_response(
    query: &str,
    matches: &[Value],
    total_found: usize,
    suggestions: &[String],
) -> Value {
    if matches.is_empty() && !suggestions.is_empty() {
        json!({
            "query": query,
            "matches": [],
            "total": 0,
            "total_available": total_found,
            "suggestions": suggestions
        })
    } else {
        json!({
            "query": query,
            "matches": matches,
            "total": matches.len(),
            "total_available": total_found
        })
    }
}

const DEFAULT_SEARCH_LIMIT: usize = 10;
const MAX_SEARCH_LIMIT: usize = 25;

/// Extract the search limit from arguments: 10 when absent or not an integer,
/// otherwise clamped to 1..=25 so discovery output stays bounded regardless of
/// backend count. Both search tools advertise this range in their schemas.
pub(crate) fn extract_search_limit(args: &Value) -> usize {
    let Some(limit) = args.get("limit") else {
        return DEFAULT_SEARCH_LIMIT;
    };
    if limit.as_i64().is_some_and(|n| n < 1) {
        return 1;
    }
    // Any other integer reads as u64; one that does not fit usize is above the cap.
    limit.as_u64().map_or(DEFAULT_SEARCH_LIMIT, |n| {
        usize::try_from(n).map_or(MAX_SEARCH_LIMIT, |n| n.clamp(1, MAX_SEARCH_LIMIT))
    })
}

/// Extract a required string parameter from JSON arguments.
pub(crate) fn extract_required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    extract_optional_str(args, key)
        .ok_or_else(|| Error::json_rpc(INVALID_PARAMS, format!("Missing '{key}' parameter")))
}

/// Parse and validate tool invocation arguments.
///
/// Handles both JSON objects and stringified JSON objects (OpenAI-style).
/// Returns an error if arguments are neither.
pub(crate) fn parse_tool_arguments(args: &Value) -> Result<Value> {
    parse_tool_arguments_cow(args).map(std::borrow::Cow::into_owned)
}

/// The required string `key` for a call that is refused without it. On a
/// refusal the decision is noted as `syntax` first, so the call's record
/// says why it was turned away instead of `unrecorded`.
///
/// Rule (FAMILY.3, refusal-kinds ticket): use this wherever a missing string
/// ends the call. Code that only looks a string up, and carries on without
/// it, keeps [`extract_required_str`].
pub(crate) fn refuse_missing_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    use crate::security::decision_record::DecisionKind;
    extract_required_str(args, key).map_err(|missing| {
        crate::gateway::meta_mcp::invoke::audit::noted((missing, (DecisionKind::Syntax, None)))
    })
}

/// [`parse_tool_arguments`] without copying an object that is already there
/// (MIK-8014): borrowed when `arguments` is an object, owned only when it had
/// to be built (absent, or a JSON string parsed into an object).
pub(crate) fn parse_tool_arguments_cow(args: &Value) -> Result<std::borrow::Cow<'_, Value>> {
    let arguments = match args.get("arguments") {
        None => std::borrow::Cow::Owned(json!({})),
        // Accept OpenAI-style tool arguments passed as a JSON string.
        Some(Value::String(raw)) => {
            std::borrow::Cow::Owned(serde_json::from_str(raw).map_err(|e| {
                Error::json_rpc(
                    INVALID_PARAMS,
                    format!("Invalid 'arguments' JSON string: {e}"),
                )
            })?)
        }
        Some(present) => std::borrow::Cow::Borrowed(present),
    };

    if !arguments.is_object() {
        return Err(Error::json_rpc(
            INVALID_PARAMS,
            "Invalid 'arguments': expected object or JSON object string",
        ));
    }

    Ok(arguments)
}

pub(crate) fn build_stats_response(snapshot: &StatsSnapshot, tools_known: bool) -> Value {
    json!({
        "invocations": snapshot.invocations,
        "cache_hits": snapshot.cache_hits,
        "cache_hit_rate": format!("{:.1}%", snapshot.cache_hit_rate * 100.0),
        "tools_discovered": snapshot.tools_discovered,
        "tools_available": snapshot.tools_available,
        "tools_known": tools_known,
        "top_tools": &snapshot.top_tools[..snapshot.top_tools.len().min(crate::stats::TOP_TOOLS)],
        "total_cached_tokens": snapshot.total_cached_tokens,
        "cached_tokens_by_server": snapshot.cached_tokens_by_server
    })
}

/// Build the kill-switch / error-budget status entry for a single server.
///
/// Returned object shape:
/// ```json
/// {
///   "server": "my-backend",
///   "killed": false,
///   "error_rate": "12.5%",
///   "window": { "successes": 7, "failures": 1 }
/// }
/// ```
pub(crate) fn build_server_safety_status(
    server: &str,
    killed: bool,
    error_rate: f64,
    successes: usize,
    failures: usize,
) -> Value {
    json!({
        "server": server,
        "killed": killed,
        "error_rate": format!("{:.1}%", error_rate * 100.0),
        "window": {
            "successes": successes,
            "failures": failures
        }
    })
}

/// Build a JSON representation of circuit-breaker stats for a single backend.
///
/// Returned object shape:
/// ```json
/// {
///   "server": "my-backend",
///   "state": "open",
///   "trips_count": 3,
///   "last_trip_ms": 1717000000000,
///   "retry_after_ms": 29500,
///   "current_failures": 5,
///   "failure_threshold": 5
/// }
/// ```
///
/// `last_trip_ms` is null when the trip could not be dated or the breaker
/// never tripped (MIK-8202 P4b).
pub(crate) fn build_circuit_breaker_stats_json(server: &str, stats: &CircuitBreakerStats) -> Value {
    json!({
        "server": server,
        "state": stats.state.as_str(),
        "trips_count": stats.trips_count,
        "last_trip_ms": stats.last_trip_ms,
        "retry_after_ms": stats.retry_after_ms,
        "current_failures": stats.current_failures,
        "failure_threshold": stats.failure_threshold
    })
}

/// Wrap a successful tool result `Value` into a `JsonRpcResponse`.
///
/// When `has_output_schema` is `true`, the response includes `structuredContent`
/// with the raw JSON value, as required by the MCP spec (2025-06-18) for tools
/// that declare an `outputSchema`. The text `content` is always included as a
/// fallback for clients that don't support structured output.
///
/// A payload that says `isError: true` (a failed dispatch with its recovery
/// hint, or a backend's own tool error) keeps that flag on the outer result:
/// MCP reports a tool-execution failure there, where the model reads it.
pub(crate) fn wrap_tool_success(
    id: RequestId,
    content: &Value,
    has_output_schema: bool,
) -> JsonRpcResponse {
    let result = ToolsCallResult {
        content: vec![Content::Text {
            text: serde_json::to_string_pretty(content).unwrap_or_default(),
            annotations: None,
        }],
        structured_content: if has_output_schema {
            Some(content.clone())
        } else {
            None
        },
        is_error: content.get("isError") == Some(&Value::Bool(true)),
    };
    JsonRpcResponse::success_serialized(id, result)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(tp4)]
#[cfg(test)]
#[path = "meta_mcp_helpers_tests.rs"]
mod tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "meta_mcp_helpers_chain_tests.rs"]
mod chain_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "meta_mcp_helpers_glob_tests.rs"]
mod glob_tests;
