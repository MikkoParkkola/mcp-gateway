# Architecture

`mcp-gateway` v4.0.0 -- Rust, dynamic tool counts across backends.

## System Overview

The gateway sits between LLM clients (Claude Code, Cursor, etc.) and multiple MCP tool servers. Instead of loading all tool definitions into context (thousands of tokens), clients connect to the gateway and use a small set of **meta-tools** to discover and invoke tools on demand. The README's 93% figure is a schema-only first-request model; completed-task results also count discovery turns and responses.

```
                            +-----------------------+
   LLM Client ──POST /mcp──▶  mcp-gateway           │
   (Claude Code)            │                       │
                            │  MetaMcp              │
                            │   ├─ SearchRanker     │
                            │   ├─ KillSwitch       │
                            │   ├─ IdempotencyCache │
                            │   ├─ ResponseCache    │
                            │   └─ TransitionTracker│
                            │                       │
                            │  BackendRegistry      │
                            │   ├─ stdio backends   │──▶ MCP servers (processes)
                            │   ├─ HTTP backends    │──▶ MCP servers (remote)
                            │   └─ CapabilityBackend│──▶ REST APIs (direct)
                            +-----------------------+
```

The gateway exposes a single HTTP endpoint (`/mcp`) that speaks MCP JSON-RPC. Clients discover backends via `gateway_search_tools`, then invoke them via `gateway_invoke`. The gateway handles routing, caching, failsafes, and lifecycle management internally.

## Routing Boundary

`mcp-gateway` has two MCP-facing responsibilities:

1. **Client -> server tool and capability routing** -- `gateway_invoke` and the other meta-tools route MCP traffic to backend MCP servers plus capability-backed REST APIs.
2. **Server -> client capability proxying** -- when a backend emits MCP methods such as `sampling/createMessage`, `elicitation/create`, or `roots/list`, the gateway forwards that JSON-RPC request back to connected clients and relays the response.

The gateway does **not** expose a general OpenAI/Anthropic chat-completions or embeddings API of its own. If a backend or capability happens to call an LLM provider internally, that is still a backend implementation detail, not the gateway's primary routing surface.

This is why `src/gateway/meta_mcp/prompt_cache.rs` exists even though the project is not an LLM gateway: `gateway_invoke` sometimes needs to derive or preserve `_meta.prompt_cache_key` for OpenAI-compatible backends/capabilities so their own prefix-cache behavior survives the Meta-MCP hop. If that concern grows beyond Meta-MCP invocation, the long-term home is a backend-adapter layer rather than the core gateway router.

## Meta-Tools

The gateway advertises 9 to 17 meta-tools to connecting clients. Nine are unconditional; the other eight are each listed only where the gateway holds the thing that lets them answer, so a tool that would return "not configured" is not spent on context. A default HTTP deployment reaches 11 — the nine plus `gateway_reload_config` and `gateway_webhook_status`; stdio reaches 10, having no webhook registry. The table below is the derivation: count the `yes` rows for the floor.

Every count here is what an **admin** caller is shown. `gateway_kill_server`, `gateway_revive_server`, `gateway_reload_config` and `gateway_reload_capabilities` are withheld from a caller without admin standing (`ADMIN_META_TOOLS`, `src/gateway/router/authorization.rs`), so the same deployments serve 6, 7 and 13. Gating is disclosure only: every one of the seventeen names still dispatches, and an ungated caller invoking a gated tool gets a refusal that says what to configure rather than "no such tool".

When `code_mode.enabled` is set, this whole set is replaced by two tools, `gateway_search` and `gateway_execute`.

| Tool | Always | Purpose |
|------|--------|---------|
| `gateway_list_servers` | yes | List all registered backends with status and circuit state |
| `gateway_list_tools` | yes | List tools from one backend (or all). Uses cached tool lists |
| `gateway_search_tools` | yes | Keyword search across all backends with ranked results |
| `gateway_invoke` | yes | Call any tool on any backend. Handles caching, idempotency, kill switch |
| `gateway_kill_server` | yes | Operator kill switch: immediately disable routing to a backend |
| `gateway_revive_server` | yes | Re-enable a killed backend and reset its error budget |
| `gateway_list_disabled_capabilities` | yes | List capabilities auto-disabled for a high error rate |
| `gateway_set_state` | yes | Transition the session to a new workflow state |
| `gateway_reload_capabilities` | yes | Re-read capability YAML files and rebuild the registry |
| `gateway_reload_config` | if a reload context is attached | Reload `config.yaml` from disk without restarting. Needs a config path, which both transports have when started from a file |
| `gateway_webhook_status` | if a webhook registry is attached | Delivery counters for the webhook push pipeline. HTTP transports only; stdio has no registry |
| `gateway_get_stats` | if `meta_mcp.expose_stats_tool` | Usage stats: invocations, cache hits, top tools, and discovery counts. Opt-in rather than collector-presence: `serve` always attaches a collector, so its presence never gated anything |
| `gateway_cost_report` | if a cost registry is attached | Current session and API-key spend. Requires the `cost-governance` feature and budgets or tool costs configured |
| `gateway_run_playbook` | if at least one playbook is registered | Execute a multi-step playbook as a single call. An empty engine has nothing to name |
| `gateway_set_profile` | if a routing profile is configured | Switch the active routing profile for this session. Refused on MCP 2026-07-28, which has no sessions |
| `gateway_get_profile` | if a routing profile is configured | Show the active routing profile and what it allows or denies. Refused on MCP 2026-07-28, which has no sessions |
| `gateway_list_profiles` | if a routing profile is configured | List available routing profiles |

Defined in `src/gateway/meta_mcp_tool_defs.rs`, function `build_meta_tools()`; the gate struct beside it, `MetaToolGates`, is the machine-readable form of the Always column.

## Tool Discovery Resolution Order

When `gateway_search_tools` receives a query, the full pipeline is:

```mermaid
flowchart TD
    A["Client query: 'batch research'"] --> B["Lowercase + split whitespace"]
    B --> C["For each backend: collect all tools"]
    C --> D["tool_matches_query() per tool"]
    D --> E["Match: name substring OR description substring"]
    E --> F["Synonym expansion (expand_synonyms)"]
    F --> G["Collect ALL matches across ALL backends"]
    G --> H["SearchRanker::rank()"]
    H --> I["score_text_relevance() per match"]
    I --> J["Usage boost: score * (1 + log2(uses+1) * 0.15)"]
    J --> K["Sort descending by final score"]
    K --> L["Truncate to limit (default 10)"]
    L --> M["annotate_differential()"]
    M --> N["Return results + suggestions if empty"]
```

### Matching (`tool_matches_query`, `meta_mcp_helpers.rs:367`)

A tool matches if **any** query word (or any of its synonyms) appears case-insensitively in the tool name or description. Multi-word queries use OR semantics for matching, but AND semantics score higher during ranking.

### Scoring tiers (`score_text_relevance`, `ranking.rs:175`)

Text relevance is scored in discrete tiers:

| Score | Condition |
|-------|-----------|
| 15 | All query words found in tool name |
| 10+2N | All N words found in name+description combined |
| 10 | Exact single-word name match |
| 6+2N | N words match `[keywords: ...]` tags |
| 4+2N | N words match `[schema: ...]` field names |
| 3+2M | M of N words found (partial) |
| 6 | Single word matches a schema field |
| 5 | Name contains query as substring |
| 2 | Description contains query as substring |

Synonym-expanded matches apply a 0.8x multiplier. Schema matches are never synonym-discounted.

### Usage boost (`SearchRanker::rank`, `ranking.rs:383`)

Final score = `text_relevance * (1 + log2(usage_count + 1) * 0.15)`

Usage is multiplicative: it amplifies good matches but cannot promote irrelevant tools.

### Keyword auto-tagging (`autotag.rs`)

MCP backend tools lack the `[keywords: ...]` tags that capability tools carry. `enrich_description()` auto-extracts up to 7 keywords from a tool's description: tokenize on non-alphabetic boundaries, lowercase, filter stopwords and short words, sort by descending length, truncate. Idempotent -- already-tagged descriptions pass through unchanged.

### Differential descriptions (`gateway/differential.rs`)

When search results contain multiple tools from the same "family" (same server + same `snake_case` prefix, e.g. `gmail_search`, `gmail_send`, `gmail_batch_modify`), the `annotate_differential()` function computes what makes each tool unique by removing words shared across all family members. The `differential_description` field is appended alongside the original `description`.

### Zero-result suggestions (`meta_mcp_helpers.rs:396`)

When no tools match, `build_suggestions()` scans all keyword tags for prefix or substring overlap with the query and returns up to 5 sorted suggestions.

## Server Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Registered: Gateway::new() registers backend
    Registered --> WarmStarting: tokio::spawn warm-start task
    WarmStarting --> Active: backend.start() + get_tools() succeeds
    WarmStarting --> WarmStarting: transient failure, retried with backoff
    WarmStarting --> Failed: permanent failure, retries stop
    Failed --> Active: manual retry via gateway_list_tools(server=X)

    Active --> CircuitOpen: failure_threshold exceeded
    CircuitOpen --> HalfOpen: reset_timeout elapses
    HalfOpen --> Active: success_threshold reached
    HalfOpen --> CircuitOpen: failure in half-open

    Active --> Killed: KillSwitch::kill() or error budget auto-kill
    Killed --> Active: KillSwitch::revive() (resets error budget)

    Active --> HealthCheckFailed: ping fails
    HealthCheckFailed --> Active: next ping succeeds
```

### Registration (`gateway/server.rs:48`)

`Gateway::new()` iterates `config.enabled_backends()`, creates `Backend` instances with transport config and failsafe settings, registers them in `BackendRegistry`.

### Warm-start (`gateway/server/warmstart.rs`)

A spawned task connects each backend and prefetches its tool list into cache. If `config.meta_mcp.warm_start` is empty, ALL backends are warmed. An attempt that fails because the backend is not ready yet is retried automatically until the tool cache is populated: gaps double from 2s up to 30s for the first 180s, then settle at 60s. A failure the transport classifies as permanent stops the retries, and that backend then needs a manual `gateway_list_tools(server=X)`.

### Health check (`gateway/server.rs:397`)

A periodic task sends `ping` to every running backend at `health_config.interval`. Failures are logged but do not directly kill the backend (the circuit breaker and error budget handle that).

### Circuit breaker (`failsafe/circuit_breaker.rs`)

Per-backend `CircuitBreaker` with three states: `Closed` (allowing), `Open` (blocking), `HalfOpen` (testing). Configured via `failure_threshold`, `success_threshold`, `reset_timeout`. The `Failsafe` wrapper (`failsafe/mod.rs`) combines circuit breaker, rate limiter, retry policy, and health tracker.

### Kill switch (`kill_switch.rs`)

`KillSwitch` provides two mechanisms sharing a single `DashSet<String>` of killed server names:

1. **Operator control** -- `kill(server)` / `revive(server)`, exposed as meta-tools.
2. **Error budget** -- sliding-window error-rate tracker (`BudgetWindow`). When a backend's error rate exceeds `ErrorBudgetConfig::threshold` (default 0.5) within the window (default 100 calls / 5 minutes), it is auto-killed. An 80% warning is logged before the threshold is reached. `revive()` resets the window.

## Request Flow

```mermaid
sequenceDiagram
    participant C as LLM Client
    participant R as Router
    participant M as MetaMcp
    participant KS as KillSwitch
    participant IC as IdempotencyCache
    participant RC as ResponseCache
    participant B as Backend

    C->>R: POST /mcp {tools/call: gateway_invoke}
    R->>R: Auth middleware + input sanitization
    R->>R: Acquire inflight semaphore permit
    R->>M: handle_tools_call("gateway_invoke", args, session_id)
    M->>M: Parse server, tool, arguments
    M->>KS: is_killed(server)?
    alt server killed
        KS-->>M: true
        M-->>C: Error: "disabled by operator kill switch"
    end
    M->>IC: enforce(idempotency_key)
    alt cached result
        IC-->>M: GuardOutcome::CachedResult
        M-->>C: Cached response
    else in-flight
        IC-->>M: Error 409
        M-->>C: Duplicate request error
    else proceed
        IC-->>M: GuardOutcome::Proceed (marked in-flight)
    end
    M->>RC: cache.get(server:tool:args_hash)?
    alt cache hit
        RC-->>M: cached value
        M-->>C: Cached response + predictions
    end
    M->>M: Record stats + ranker usage
    M->>B: dispatch_to_backend(server, tool, arguments)
    B-->>M: result or error
    M->>KS: record_success/record_failure (error budget)
    alt failure triggers auto-kill
        KS->>KS: killed.insert(server)
    end
    M->>RC: cache.set(key, result, ttl)
    M->>IC: mark_completed(key, result)
    M->>M: record_and_predict(session_id, tool_key)
    M-->>C: Result + predicted_next[]
```

### Session tracking

Each SSE connection gets a `Mcp-Session-Id` header. The `session_id` is forwarded to `invoke_tool` for per-session transition tracking.

### Server-to-client capability proxying

Backends can initiate MCP requests that must be satisfied by the connected client, not by the gateway itself. Today that flow covers:

- `sampling/createMessage` for client-side LLM completions
- `elicitation/create` for structured user-input prompts
- `roots/list` and `notifications/roots/list_changed` for client root exposure

`gateway/proxy.rs` manages that bridge. It forwards the JSON-RPC request over the active SSE session(s), tracks in-flight request IDs for the bidirectional methods, and relays the eventual client response back to the waiting backend call. The gateway coordinates the transport, but the connected client remains the executor for these capabilities.

### Idempotency (`idempotency.rs`)

Three-state machine: `InFlight(Instant)` -> `Completed(Value, Instant)`, or removed on failure. Key derivation: `SHA-256(server:tool || \0 || canonical_json(arguments))`. TTLs: in-flight 5 minutes, completed 24 hours. Background cleanup task evicts stale entries.

### Transition tracking (`transition.rs`)

`TransitionTracker` learns `tool_A -> tool_B` transition frequencies across sessions. After each successful invocation, `predict_next(tool, 0.30, 3)` returns candidates with >= 30% confidence and >= 3 observations. Predictions are appended as `predicted_next` in the response JSON.

## Failure Cascade Behavior

```mermaid
flowchart LR
    F["Backend call fails"] --> CB["Circuit breaker records failure"]
    CB --> EB["Error budget records failure"]
    EB --> C1{"error_rate >= threshold?"}
    C1 -- "no" --> W{"error_rate >= 80% of threshold?"}
    W -- "yes" --> WL["WARN: approaching auto-kill"]
    W -- "no" --> Done["Return error to caller"]
    C1 -- "yes" --> AK["Auto-kill: server added to killed set"]
    AK --> LOG["WARN: error budget exhausted"]
    AK --> Block["All subsequent gateway_invoke calls rejected"]
    Block --> OP["Operator must call gateway_revive_server"]
    OP --> Reset["Error budget window cleared, server re-enabled"]
```

The circuit breaker and error budget operate at different granularities:

- **Circuit breaker** (`failsafe/circuit_breaker.rs`): per-backend, configured per-backend via `FailsafeConfig`. Operates at the transport level -- blocks requests to a backend whose connection is failing. Resets automatically after `reset_timeout`.
- **Error budget** (`kill_switch.rs`): per-backend sliding window at the gateway level. Tracks business-logic failures (tool errors, not just transport). Requires manual `gateway_revive_server` to recover.

On dispatch failure, the idempotency entry is removed (`idem_cache.remove(key)`) so the call becomes retryable.

## Module Map

| Module | Path | Description |
|--------|------|-------------|
| `autotag` | `src/autotag.rs` | Auto-extracts keyword tags from MCP tool descriptions for search indexing |
| `backend` | `src/backend/` | Backend connection management, tool/resource/prompt caching, transport dispatch |
| `cache` | `src/cache.rs` | TTL-based response cache with SHA-256 keying and max-size eviction |
| `capability` | `src/capability/` | YAML-defined REST API tools: definition, parsing, execution, schema validation, hot-reload |
| `cli` | `src/cli.rs` | Clap-based CLI: subcommands for serve, validate, discover, capability management |
| `config` | `src/config.rs` | Figment-based configuration from YAML + env vars |
| `discovery` | `src/discovery/` | Auto-discovery of MCP servers from common config locations and running processes |
| `error` | `src/error.rs` | Unified error types with JSON-RPC error code mapping |
| `failsafe` | `src/failsafe/` | Circuit breaker, rate limiter, retry policy, health tracker per backend |
| `gateway` | `src/gateway/` | HTTP server, router, Meta-MCP handler, streaming, webhooks, auth, differential |
| `gateway/meta_mcp/prompt_cache` | `src/gateway/meta_mcp/prompt_cache.rs` | OpenAI-compatible prompt-cache key derivation and stable tool ordering for compatible backends/capabilities invoked through Meta-MCP |
| `gateway/proxy` | `src/gateway/proxy.rs` | Proxies server-to-client MCP capabilities (`sampling/createMessage`, `elicitation/create`, `roots/list`) back to connected clients |
| `idempotency` | `src/idempotency.rs` | Prevents duplicate side effects on LLM retries via SHA-256 keyed state machine |
| `kill_switch` | `src/kill_switch.rs` | Operator kill switch + per-backend sliding-window error budget with auto-kill |
| `oauth` | `src/oauth/` | OAuth 2.0 Authorization Code + PKCE flow for backend authentication |
| `playbook` | `src/playbook.rs`, `src/playbook/` | Multi-step tool chains: YAML-defined, variable interpolation, error strategies |
| `protocol` | `src/protocol/` | MCP JSON-RPC types. The handshake negotiates 2024-11-05 through 2025-11-25; 2026-07-28 (`MODERN_VERSIONS`) is served only on the stateless `POST /mcp` path |
| `ranking` | `src/ranking.rs` | Search scoring: text relevance tiers, synonym expansion, usage-based boost, persistence |
| `registry` | `src/registry.rs` | Community capability registry: discovery and installation from local/GitHub sources |
| `secrets` | `src/secrets.rs` | Credential resolution: `{keychain.SERVICE}`, `{env.VAR}`, `{oauth:provider}` |
| `security` | `src/security/` | Input sanitization (XSS), SSRF URL validation, tool access policy enforcement |
| `stats` | `src/stats.rs` | Usage statistics: invocations, cache hits, per-tool counts, and discovery counts |
| `transform` | `src/transform.rs`, `src/transform/` | Response transform pipeline: field selection, stripping noise from API responses |
| `transition` | `src/transition.rs` | Session-scoped tool sequence learning and predictive next-tool suggestions |
| `transport` | `src/transport/` | MCP transport implementations: stdio (process spawn), HTTP (Streamable HTTP + SSE) |
| `validator` | `src/validator/` | MCP server design validator: checks agent-UX compliance against best practices |

## Key Data Structures

### `MetaMcp` (`gateway/meta_mcp.rs:51`)

Central request handler. Holds `Arc` references to all subsystems:

```rust
pub struct MetaMcp {
    backends: Arc<BackendRegistry>,              // MCP server connections
    capabilities: RwLock<Option<Arc<CapabilityBackend>>>,  // Direct REST API tools
    cache: Option<Arc<ResponseCache>>,           // Response cache for invoke
    idempotency_cache: Option<Arc<IdempotencyCache>>,      // Dedup LLM retries
    stats: Option<Arc<UsageStats>>,              // Usage tracking
    ranker: Option<Arc<SearchRanker>>,           // Usage-weighted search ranking
    transition_tracker: RwLock<Option<Arc<TransitionTracker>>>,  // Predictive prefetch
    playbook_engine: RwLock<PlaybookEngine>,     // Multi-step tool chains
    kill_switch: Arc<KillSwitch>,                // Operator disable + error budget
    error_budget_config: RwLock<ErrorBudgetConfig>,  // Auto-kill thresholds
    webhook_registry: RwLock<Option<Arc<..>>>,   // Inbound webhook routing
    log_level: RwLock<LoggingLevel>,             // Gateway-wide log level
}
```

### `KillSwitch` (`kill_switch.rs:32`)

Lock-free concurrent reads via `DashSet` (checked on every `gateway_invoke`). Per-backend `BudgetWindow` tracks success/failure in a `VecDeque<(Instant, bool)>` with size cap and time-based eviction.

```rust
pub struct KillSwitch {
    killed: DashSet<String>,                          // O(1) is_killed() check
    budgets: DashMap<String, Arc<Mutex<BudgetWindow>>>,  // Sliding window per backend
}
```

### `IdempotencyCache` (`idempotency.rs:91`)

`DashMap<String, IdempotencyState>` where state is `InFlight(Instant)` or `Completed(Value, Instant)`. Key derivation via `SHA-256(tool_name + \0 + canonical_json(args))`. Background cleanup task via `spawn_cleanup_task()`.

### `TransitionTracker` (`transition.rs:54`)

Double-keyed `DashMap`: outer key = "from_tool", inner key = "to_tool", value = `AtomicU64` count. Per-session last-tool tracked separately. Predictions require both minimum count (3) and minimum confidence (30%). Persisted to `~/.mcp-gateway/transitions.json` on shutdown.

### `SearchRanker` (`ranking.rs:328`)

`DashMap<String, AtomicU64>` of usage counts keyed by `"server:tool"`. Persisted to `~/.mcp-gateway/usage.json`. Loaded on startup, saved on graceful shutdown.

### `SchemaValidator` (`capability/schema_validator.rs`)

Validates LLM-supplied arguments against capability YAML schemas before HTTP dispatch. Five-step pipeline: required params, unknown params, type validation with coercion (string-to-int, string-to-bool), enum values, string/numeric constraints. Error messages are structured for LLM consumption.

### `ResponseCache` (`cache.rs`)

`DashMap<String, CachedResponse>` with per-entry TTL. Keys computed from `SHA-256(server:tool:canonical_args)`. Each of the two instances holds at most `max_entries` answers and 64 MiB; at either limit the expired answers go first, then the oldest eighth. Expired answers are also freed every 60 s. Atomic hit/miss/eviction counters.

## Persistence

| Data | File | Loaded | Saved |
|------|------|--------|-------|
| Search ranking usage counts | `~/.mcp-gateway/usage.json` | Startup | Graceful shutdown |
| Transition frequencies | `~/.mcp-gateway/transitions.json` | Startup | Graceful shutdown |

Both use JSON serialization. The transition tracker's `load()` merges with in-memory state, allowing hot-reload without losing in-flight session data.

## Configuration

Loaded via Figment (`config.rs`): YAML file + environment variable overrides. Key sections:

- `server` -- host, port, shutdown timeout
- `backends` -- map of backend name to transport config (stdio command or HTTP URL)
- `meta_mcp` -- enabled, warm_start list, cache TTL
- `failsafe` -- circuit breaker, rate limit, retry, health check settings
- `capabilities` -- enabled, directories, backend name
- `playbooks` -- enabled, directories
- `webhooks` -- enabled, base path
- `auth` -- bearer token, API keys
- `security` -- sanitize_input, ssrf_protection, tool_policy
- `cache` -- enabled, default_ttl, max_entries
- `streaming` -- enabled, auto_subscribe backends

## Graceful Shutdown

1. SIGINT/SIGTERM received
2. Broadcast shutdown signal to health check and idle checker tasks
3. The HTTP listener (plain or mTLS) refuses new connections and gives open requests
   the grace left after the stop budget's reserves, then cancels the rest
   (`gateway/server/listener.rs`, `gateway/stop_budget.rs`)
4. Save ranker usage data and transition tracking data to disk
5. Drain in-flight requests: acquire all 10,000 semaphore permits, within what is left to the post-listener deadline
6. Stop all backends (`BackendRegistry::stop_all_by`), by the budget's backend deadline
   Each stdio backend ends with its descendants: before its group kill, the descendant sweep
   (`transport/stdio_sweep.rs`, with a `/proc`+pidfd table on Linux and a libproc table on macOS)
   freezes, verifies and kills every process still attached to it by parent pid, ordinary and
   hurried stops alike (ADR-030 for the macOS table's `unsafe`).

`config.server.shutdown_timeout` is the total of steps 3 to 6, counted from the signal; no
step starts a timeout of its own. An HTTP gateway whose value is below 13 s refuses to start.

Implemented in `gateway/server/mod.rs` (`Gateway::run`) and `gateway/server/listener.rs`.

## Dependencies

Runtime: `axum` (HTTP), `tokio` (async), `reqwest` (HTTP client), `tower` (middleware), `serde_json` (serialization), `dashmap` (concurrent maps), `parking_lot` (fast locks), `governor` (rate limiting), `notify` (file watching for hot-reload), `figment` (config), `sha2`/`hmac` (hashing/signatures).

`unsafe` code is denied (`#![deny(unsafe_code)]`) except in the scoped modules `src/unsafe_allowlist_tests.rs` pins (ADR-016, ADR-028, ADR-030).
