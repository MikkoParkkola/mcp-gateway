// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `initialize` handshake and `server/discover` builders for Meta-MCP:
//! advertised extensions, server capabilities, and the discovery preamble.
//!
//! Re-exported from [`super::meta_mcp_helpers`], so callers keep one import.

use serde_json::Value;

use crate::gateway::meta_mcp_tool_defs::{MetaToolExposure, ToolTotal};
use crate::protocol::{
    Info, InitializeResult, PromptsCapability, ResourcesCapability, ServerCapabilities,
    ToolsCapability,
};

/// Extensions advertised by `initialize`, to a peer that declared `era`.
///
/// **This conditional is a design event** (`development-process.md` §P3): the
/// release ruling of 2026-09-07 said BUILD the mechanism for the task
/// extension requirement, and said nothing about serving it conditionally. The
/// era key is a decision made during implementation, it changes what the task
/// extension criterion asserts, and it touches an observable contract, so it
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
/// to this caller (F24).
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
/// * `exposure`     — the meta-tools this session is shown; no other is named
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
    use std::fmt::Write as _;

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
    let search = exposure.search_tool();
    let call = exposure.call_example("X", "Y");
    let list_tools = exposure.is_exposed("gateway_list_tools");
    let list_servers = exposure.is_exposed("gateway_list_servers");

    if let Some(search) = search {
        let _ = writeln!(
            out,
            "Use {search} FIRST to find relevant tools by keyword before invoking."
        );
    }
    out.push_str("Tool schemas are not listed directly so the prompt stays compact.\n");

    if search.is_some() || call.is_some() {
        out.push_str("\nDiscovery pattern:\n");
        if let Some(search) = search {
            let _ = writeln!(
                out,
                "1. {search}(query=\"your keyword\") -- find tools matching your need"
            );
        }
        if let Some(call) = call {
            let _ = writeln!(out, "2. {call} -- call the tool");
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
