# 4.0 user-facing surface: inventory and classification

Ticket: MIK-8044, piece P1. Scope file: `.git/lead-decisions/scoping/surface-tightening.json`.

The operator asked for a tight public surface: anything a normal user does not need to set up or run the
gateway becomes internal, and the gateway decides what it can decide on its own. This document lists every
item on the five surfaces a user can touch, gives each one a class, and says what happens to an existing
user of anything that is not kept. Pieces P2 to P6 implement it; nothing here changes code.

`python3 scripts/release/check_surface_inventory.py` extracts four surfaces (config, env, routes, lib) from the
source and fails when any item is missing from the tables below, is listed twice, carries no valid class, has no
migration story, or no longer exists. `--summary` prints the counts. The check runs in CI through
`scripts/release/test_check_surface_inventory.py`.

The cli table: membership is `tests/cli_surface_inventory.rs` only. It walks the `Command` clap builds, so a
flag no source pattern models still needs a row; it runs in CI's all-features test job, not in the cargo-free
pre-push step. Row format is unchanged for all tables, cli included: the Python check still fails a cli row with
no valid class, no reason, no migration story, a second row for the same item, or a defined-at path outside
`src/cli/`.

What the Python check guards against: a contributor adding a config key, variable, route or crate-root
item in the forms this codebase uses (serde derives, axum `route`/`nest` calls in either
call form, `pub` items in `src/lib.rs`, `#[macro_export]` macros in any module the library compiles) without classifying it. It reads
source text, not compiled types, so it is not a proof against code written to evade it; a construct it
cannot read is added to the extractor, with a planted-source test, when the codebase first uses it.

## Classes

| Class | Meaning | What the user sees in 4.0 |
|---|---|---|
| KEEP | A normal user needs it to set up or run the gateway. | Documented in the user reference. |
| AUTO | The gateway derives or tunes it. Each row names the derivation. | Gone from the reference. Unset, the gateway derives it; a set value stays honoured as a hidden key. |
| INTERNAL | Crate-private, hidden, a fixed default, or dev/test-only. | Gone from the reference. A config key or variable becomes a hidden key: still read and validated, so nothing an operator set stops applying, and `doctor` lists it when set. Doctor in a release build stays silent about the debug-only test hooks, which such a build neither reads nor compiles in. A command is hidden from `--help`; a route stays mounted and leaves the reference; a lib item leaves docs.rs. |
| REMOVE | Dead or redundant. | Refused with a message naming the replacement; `upgrade` deletes it. |

So in 4.0 no config key or variable that a 3.x user set stops applying unless it already had no effect
(REMOVE). The surface shrinks where users meet it: the reference, `init`, the examples and `--help`.
A variable only a test script or an example reads is documented as such; nothing changes in the binary.

## Who is a normal user

The evidence for "needs it" is what the gateway's own setup paths write and what the user docs tell a user
to set:

- `mcp-gateway init` (src/commands/mod.rs:133): `server.host`, `server.port`, `auth.enabled`,
  `auth.bearer_token`, `auth.single_user`, `auth.public_paths`, `security.transparency_log.enabled`,
  `meta_mcp.enabled`, `meta_mcp.cache_tools`, `meta_mcp.cache_ttl`, `capabilities.enabled`,
  `capabilities.directories`, `backends`.
- QUICKSTART.md, README.md, gateway.example.yaml for the single-user path.
- TEAM_DEPLOYMENT.md, MULTI_USER.md, OAUTH_CONFIG.md, SECURITY_POSTURE.md, WEBHOOKS.md, EVENTS.md,
  CODE_MODE.md, control_plane.md and OWASP_AGENTIC_AI_COMPLIANCE.md for the documented deployment shapes.

Three of the `init` keys are not needed: `meta_mcp.enabled` and `meta_mcp.cache_ttl` restate defaults,
and `meta_mcp.cache_tools` is read by nothing (MIK-8064). In 4.0 `init` writes KEEP keys only, and only
where the value differs from the default or is a credential.

## Rules the classification follows

1. **Security controls keep their behaviour.** A control that is opt-in stays reachable, so its switch
   and its policy lists stay KEEP. Its thresholds, windows and per-principal caps become hidden keys.
   No default changes.
2. **Security opt-outs stay explicit.** `server.allow_unauthenticated_network_bind`,
   `server.cleartext_http`, `backends.<name>.passthrough`, `allow_flagged_tools`,
   `allow_cleartext_credentials` and `input_schema_enforcement` are KEEP. Hiding an opt-out would turn a
   deliberate operator decision into a silent one.
3. **Operator intent is KEEP; tuning is not.** Endpoints, credentials, identities, allow and deny lists,
   budgets, feature switches and sandbox resource limits (`runtime.profiles.<name>.resources`,
   `restart`) carry information only the operator has. Retry, breaker, cache, buffer,
   queue, TTL, poll and capacity numbers do not: they become INTERNAL (hidden keys). Retention and
   eviction policies (audit rotation, dead-letter retention) are operator intent and stay KEEP.
   "Budget" in this rule means a guard or cost budget, not store capacity. A feature switch is a key that turns a
   mechanism on or off (`enabled`, `action`, a source toggle); it is KEEP, unless its feature's own configuration decides it (a presence-derived switch, rule 4), which makes it AUTO. A hidden key that refuses a
   request names itself and `mcp-gateway doctor` in the error, so it stays findable where it bites (P2).
4. **AUTO only with a concrete derivation**, each one becomes P2 work with a red-then-green test. Where
   the gateway already derives the value (transport detection, protocol negotiation) AUTO is cheap;
   elsewhere the row says what to build.
5. **State locations stay KEEP.** Deployments put state on chosen volumes; the Helm chart writes the
   audit log to its own persistent volume, apart from the ephemeral HOME.
6. **The env overlay follows the config key.** `MCP_GATEWAY_<SECTION>__<KEY>` stays as the container form
   of any KEEP key; an overlay naming a non-KEEP key gets the key's treatment.
7. **The library is not a product surface.** README documents no library use and no crate in the
   workspace depends on it. Every crate-root item becomes INTERNAL by hiding it in place:
   `#[doc(hidden)] pub` at its unchanged path, so the binary, the integration tests and the benches build
   as before, docs.rs lists nothing, and no path carries a stability promise. The crate doc says so.
   `scripts/release/check_surface_inventory.py` fails on any crate-root item that is neither hidden nor in
   its empty `LIB_KEEP`, and refuses what it does not model: a `macro_export` token anywhere (`cfg_attr` included),
   a conditional module path, a root `extern` block, a root inline module or a root `include!`. That check is
   lexical; `.github/workflows/rustdoc.yml` is the compiler-backed gate (the crate page must list no item)
   (MIK-8044.SURF.5).

## Decisions by area

Generated from the tables at the end; each row there carries the reason and migration.

### config

| Area | KEEP | AUTO | INTERNAL, hidden but honoured | INTERNAL | REMOVE |
|---|---|---|---|---|---|
| `_*` | 1 |  |  |  |  |
| `accounts` | 45 | `schema_version` | `adapters[].clock_skew_seconds`; `adapters[].max_lifetime_seconds`; `limits`; `limits.authority_bytes`; `limits.journeys_created_per_minute`; `limits.journeys_per_user`; `limits.journeys_total`; `limits.starts_per_minute_per_user`; `limits.store_entries` |  |  |
| `agent_auth` | 10 |  |  |  |  |
| `auth` | 16 |  | `client_circuit_breaker.failure_threshold`; `client_circuit_breaker.reset_timeout`; `client_circuit_breaker.success_threshold`; `dashboard_session`; `dashboard_session.absolute_timeout_secs`; `dashboard_session.idle_timeout_secs` |  | `api_keys[].key`; `client_circuit_breaker.enabled` |
| `backends` | 42 | `<name>.oauth.enabled`; `<name>.oauth.token_refresh_buffer_secs`; `<name>.protocol_version`; `<name>.streamable_http` | `<name>.a2a_agent_card_path`; `<name>.max_frame_bytes` | `<name>.http_url`; `<name>.ws_url` | `<name>.circuit_breaker`; `<name>.idle_timeout` |
| `cache` | 1 |  | `default_ttl`; `max_entries` |  | `enabled` |
| `capabilities` | 12 |  | `files.downloads_quota_bytes`; `name` |  | `stale_check_secs` |
| `code_mode` | 2 |  |  |  |  |
| `control_plane` | 11 | `export.enabled` | `export.max_batch`; `export.poll_interval_secs` |  |  |
| `cost_governance` | 11 | `enabled` |  |  | `currency` |
| `default_routing_profile` | 1 |  |  |  |  |
| `env_files` | 1 |  |  |  |  |
| `environment` | 1 |  |  |  |  |
| `error_budget` | 11 |  |  |  |  |
| `events` | 12 | `enabled` | `dead_letter_max_bytes`; `dead_letter_max_records`; `default_ttl`; `max_in_flight`; `max_outbox`; `max_outbox_per_subscription`; `max_subscriptions`; `max_subscriptions_per_principal`; `max_ttl`; `max_verified_tail`; `max_verified_tail_per_principal`; `min_ttl`; `queue_depth`; `rate_limit_per_subscription`; `rate_limit_per_subscription.burst`; `rate_limit_per_subscription.per_minute`; `retry_base`; `retry_max_attempts`; `retry_window`; `schedule`; `schedule.max_timers`; `schedule.max_timers_per_principal`; `secret_rotation_grace`; `seen_max_per_route`; `suspend_min_attempts`; `suspend_window`; `verification_per_host_per_minute`; `verified_tail_ttl`; `watch`; `watch.max_pollers`; `watch.max_pollers_per_principal` |  |  |
| `failsafe` | 8 |  | `circuit_breaker.failure_threshold`; `circuit_breaker.reset_timeout`; `circuit_breaker.success_threshold`; `health_check.interval`; `health_check.timeout`; `retry.initial_backoff`; `retry.max_attempts`; `retry.max_backoff`; `retry.multiplier` |  | `circuit_breaker.enabled`; `rate_limit.enabled`; `retry.enabled` |
| `idempotency` | 4 |  |  |  |  |
| `key_server` | 20 | `oidc[].auto_discover` | `cleanup_interval_secs`; `max_oidc_token_age_secs`; `max_tokens_per_identity`; `token_ttl_secs` |  |  |
| `marketplace` |  |  |  |  | `marketplace` |
| `meta_mcp` | 8 |  | `cache_ttl`; `prompts_resources_fetch_timeout`; `projection_mode` |  | `cache_tools` |
| `mtls` | 20 |  |  |  |  |
| `playbooks` | 2 | `enabled` |  |  |  |
| `routing_profiles` | 6 |  |  |  |  |
| `runtime` | 30 |  |  |  |  |
| `security` | 119 |  | `firewall.anomaly_min_observations`; `firewall.anomaly_threshold`; `firewall.collusion.common_principals`; `firewall.collusion.min_matches`; `firewall.collusion.window_secs`; `firewall.memory_poisoning.max_entry_size_bytes`; `message_signing.replay_window` |  | `signature_chain.max_links` |
| `server` | 11 |  | `max_body_size`; `shutdown_timeout` |  | `protocol_revision_window`; `request_timeout`; `ws_port` |
| `streaming` | 3 |  | `buffer_size`; `keep_alive_interval`; `session_reaper_interval`; `session_ttl` |  |  |
| `tasks` | 3 |  | `default_ttl_ms`; `expiry_interval`; `logical_budget_bytes`; `max_per_principal`; `max_record_bytes`; `max_records`; `max_workers`; `poll_interval_ms` |  |  |
| `undo` | 8 |  |  |  |  |
| `webhooks` | 4 |  | `rate_limit` |  |  |
| `x-*` | 1 |  |  |  |  |

### cli

| Area | KEEP | AUTO | INTERNAL, hidden but honoured | INTERNAL | REMOVE |
|---|---|---|---|---|---|
| `(global)` | 10 |  | `mcp-gateway --protocol-revision-window` |  |  |
| `accounts` | 13 |  |  |  |  |
| `add` | 17 |  |  |  | `mcp-gateway add --config`; `mcp-gateway add -c` |
| `api` | 14 |  |  |  |  |
| `audit` | 31 |  |  |  |  |
| `backends` | 27 |  |  |  |  |
| `cap` | 79 |  |  |  |  |
| `config` | 18 |  |  |  |  |
| `dashboard-link` | 10 |  |  |  |  |
| `discovery` | 22 |  |  |  |  |
| `doctor` | 13 |  |  |  |  |
| `events` | 17 |  |  |  |  |
| `get` | 9 |  |  |  | `mcp-gateway get --config`; `mcp-gateway get -c` |
| `hash-key` | 5 |  |  |  |  |
| `help` | 1 |  |  |  |  |
| `identity` | 39 |  |  |  |  |
| `import` | 23 |  |  |  |  |
| `init` | 7 |  |  |  |  |
| `kubernetes` |  |  |  | `mcp-gateway kubernetes`; `mcp-gateway kubernetes --help`; `mcp-gateway kubernetes -h`; `mcp-gateway kubernetes apply-plan`; `mcp-gateway kubernetes apply-plan --approve-apply`; `mcp-gateway kubernetes apply-plan --execute`; `mcp-gateway kubernetes apply-plan --format`; `mcp-gateway kubernetes apply-plan --help`; `mcp-gateway kubernetes apply-plan --namespace`; `mcp-gateway kubernetes apply-plan -f`; `mcp-gateway kubernetes apply-plan -h`; `mcp-gateway kubernetes apply-plan -n`; `mcp-gateway kubernetes apply-plan <RESOURCES>`; `mcp-gateway kubernetes controller`; `mcp-gateway kubernetes controller --cycles`; `mcp-gateway kubernetes controller --format`; `mcp-gateway kubernetes controller --help`; `mcp-gateway kubernetes controller --interval-seconds`; `mcp-gateway kubernetes controller --namespace`; `mcp-gateway kubernetes controller --watch`; `mcp-gateway kubernetes controller -f`; `mcp-gateway kubernetes controller -h`; `mcp-gateway kubernetes controller -n`; `mcp-gateway kubernetes controller <RESOURCES>`; `mcp-gateway kubernetes help`; `mcp-gateway kubernetes plan`; `mcp-gateway kubernetes plan --format`; `mcp-gateway kubernetes plan --help`; `mcp-gateway kubernetes plan --namespace`; `mcp-gateway kubernetes plan -f`; `mcp-gateway kubernetes plan -h`; `mcp-gateway kubernetes plan -n`; `mcp-gateway kubernetes plan <RESOURCES>` |  |
| `list` | 9 |  |  |  | `mcp-gateway list --config`; `mcp-gateway list -c` |
| `migrate` | 17 |  |  |  |  |
| `provenance` | 16 |  |  |  |  |
| `ranking` |  |  |  | `mcp-gateway ranking`; `mcp-gateway ranking --help`; `mcp-gateway ranking -h`; `mcp-gateway ranking eval`; `mcp-gateway ranking eval --format`; `mcp-gateway ranking eval --help`; `mcp-gateway ranking eval -f`; `mcp-gateway ranking eval -h`; `mcp-gateway ranking eval <FILE>`; `mcp-gateway ranking help` |  |
| `registry` | 12 |  |  |  |  |
| `remove` | 11 |  |  |  | `mcp-gateway remove --config`; `mcp-gateway remove -c` |
| `runtime` |  |  |  | `mcp-gateway runtime`; `mcp-gateway runtime --help`; `mcp-gateway runtime -h`; `mcp-gateway runtime compile`; `mcp-gateway runtime compile --both`; `mcp-gateway runtime compile --help`; `mcp-gateway runtime compile -h`; `mcp-gateway runtime compile <DESCRIPTOR>`; `mcp-gateway runtime help` |  |
| `serve` | 4 |  |  |  |  |
| `setup` | 22 |  |  |  |  |
| `skills` | 38 | `mcp-gateway skills generate --capabilities`; `mcp-gateway skills generate -C` |  |  |  |
| `stats` | 7 |  |  |  |  |
| `tls` | 35 |  |  |  |  |
| `tool` | 26 | `mcp-gateway tool completions --capabilities`; `mcp-gateway tool completions -C`; `mcp-gateway tool inspect --capabilities`; `mcp-gateway tool inspect -C`; `mcp-gateway tool invoke --capabilities`; `mcp-gateway tool invoke -C`; `mcp-gateway tool list --capabilities`; `mcp-gateway tool list -C` |  |  |  |
| `trust` |  |  |  | `mcp-gateway trust`; `mcp-gateway trust --help`; `mcp-gateway trust -h`; `mcp-gateway trust generate`; `mcp-gateway trust generate --capabilities`; `mcp-gateway trust generate --format`; `mcp-gateway trust generate --help`; `mcp-gateway trust generate --output`; `mcp-gateway trust generate -C`; `mcp-gateway trust generate -f`; `mcp-gateway trust generate -h`; `mcp-gateway trust generate -o`; `mcp-gateway trust help`; `mcp-gateway trust inspect`; `mcp-gateway trust inspect --capabilities`; `mcp-gateway trust inspect --format`; `mcp-gateway trust inspect --help`; `mcp-gateway trust inspect -C`; `mcp-gateway trust inspect -f`; `mcp-gateway trust inspect -h`; `mcp-gateway trust inspect <NAME>`; `mcp-gateway trust lab`; `mcp-gateway trust lab --help`; `mcp-gateway trust lab -h`; `mcp-gateway trust lab evaluate`; `mcp-gateway trust lab evaluate --active-fixtures`; `mcp-gateway trust lab evaluate --baseline`; `mcp-gateway trust lab evaluate --baseline-id`; `mcp-gateway trust lab evaluate --baseline-registry`; `mcp-gateway trust lab evaluate --capabilities`; `mcp-gateway trust lab evaluate --certification-score`; `mcp-gateway trust lab evaluate --enforce`; `mcp-gateway trust lab evaluate --execute-active-fixtures`; `mcp-gateway trust lab evaluate --format`; `mcp-gateway trust lab evaluate --help`; `mcp-gateway trust lab evaluate --minimum-score`; `mcp-gateway trust lab evaluate --runtime-image`; `mcp-gateway trust lab evaluate --runtime-provider-plan`; `mcp-gateway trust lab evaluate --update-baseline-registry`; `mcp-gateway trust lab evaluate --write-baseline`; `mcp-gateway trust lab evaluate -C`; `mcp-gateway trust lab evaluate -f`; `mcp-gateway trust lab evaluate -h`; `mcp-gateway trust lab evaluate <NAME>`; `mcp-gateway trust lab help`; `mcp-gateway trust validate`; `mcp-gateway trust validate --capabilities`; `mcp-gateway trust validate --file`; `mcp-gateway trust validate --format`; `mcp-gateway trust validate --help`; `mcp-gateway trust validate --strict`; `mcp-gateway trust validate -C`; `mcp-gateway trust validate -f`; `mcp-gateway trust validate -h` |  |
| `undo` | 37 |  |  |  |  |
| `upgrade` | 5 |  |  |  |  |
| `validate` | 7 | `mcp-gateway validate --no-color` |  |  |  |

### env

| Area | KEEP | AUTO | INTERNAL, hidden but honoured | INTERNAL | REMOVE |
|---|---|---|---|---|---|
| `env` | 20 | `MCP_GATEWAY_CAPABILITIES` | `MCP_GATEWAY_PROTOCOL_REVISION_WINDOW` | `MCP_GATEWAY_KIND_CLUSTER`; `MCP_GATEWAY_KIND_KEEP`; `MCP_GATEWAY_KIND_NAMESPACE`; `MCP_GATEWAY_MUTANT`; `MCP_GATEWAY_MUTANT_CHILD`; `MCP_GATEWAY_ROLLOUT_TIMEOUT`; `MCP_GATEWAY_RUNTIME_DOCKER_IMAGE`; `MCP_GATEWAY_RUNTIME_DOCKER_RESTART_IMAGE`; `MCP_GATEWAY_RUNTIME_DOCKER_SMOKE`; `MCP_GATEWAY_TEST_CLOCK`; `MCP_GATEWAY_TEST_ERA_PROBE_CAP_MS`; `MCP_GATEWAY_TEST_HOLD_CAPABILITY_SCAN`; `MCP_GATEWAY_TEST_HOME_DIR`; `MCP_GATEWAY_TEST_PAUSE_AT_PUBLISHED`; `MCP_GATEWAY_TEST_TRUST_CA` |  |

### routes

INTERNAL routes stay mounted with the answers they give today: admin-only routes refuse a
non-admin, control-plane reads serve the Auditor, `/ui/api/status` gives a non-admin the redacted
counts, and `/sse` answers 410 Gone pointing to `POST /mcp` (MIK-8044.SURF.4b).
`tests/webui_management_tests/internal_routes.rs` pins each one per route, method and caller.

| Area | KEEP | AUTO | INTERNAL, hidden but honoured | INTERNAL | REMOVE |
|---|---|---|---|---|---|
| `/.well-known` | 2 |  |  |  |  |
| `/accounts` | 9 |  |  |  |  |
| `/api` | 1 |  |  |  |  |
| `/auth` | 3 |  |  |  |  |
| `/dashboard` | 3 |  |  |  |  |
| `/health` | 1 |  |  |  |  |
| `/livez` | 1 |  |  |  |  |
| `/mcp` | 2 |  |  |  |  |
| `/metrics` | 1 |  |  |  |  |
| `/readyz` | 1 |  |  |  |  |
| `/sse` |  |  |  | `/sse` |  |
| `/ui` | 3 |  |  | `/ui/api/activity`; `/ui/api/activity/export`; `/ui/api/activity/{id}`; `/ui/api/backends`; `/ui/api/backends/{name}`; `/ui/api/backends/{name}/revive`; `/ui/api/backends/{name}/signin`; `/ui/api/backends/{name}/signin/confirm`; `/ui/api/capabilities`; `/ui/api/capabilities/{name}`; `/ui/api/capabilities/{name}/validate`; `/ui/api/config`; `/ui/api/config/history`; `/ui/api/config/restore`; `/ui/api/control-plane`; `/ui/api/control-plane/decisions`; `/ui/api/control-plane/export-status`; `/ui/api/control-plane/grants`; `/ui/api/control-plane/policies`; `/ui/api/costs`; `/ui/api/costs/settings`; `/ui/api/dashboard-link`; `/ui/api/decisions`; `/ui/api/decisions/count`; `/ui/api/decisions/{id}/resolve`; `/ui/api/discovery`; `/ui/api/discovery/adopt`; `/ui/api/events/dead-letters`; `/ui/api/events/dead-letters/replay`; `/ui/api/events/dead-letters/{id}/replay`; `/ui/api/events/held`; `/ui/api/events/leases`; `/ui/api/gateway`; `/ui/api/gateway/health`; `/ui/api/gateway/restart`; `/ui/api/import/openapi`; `/ui/api/import/openapi/preview`; `/ui/api/keys`; `/ui/api/keys/{name}`; `/ui/api/key-server/audit/lookup-email`; `/ui/api/markers`; `/ui/api/metrics/series`; `/ui/api/overview`; `/ui/api/policies`; `/ui/api/previews`; `/ui/api/refusals`; `/ui/api/registry`; `/ui/api/registry/search`; `/ui/api/reload`; `/ui/api/settings`; `/ui/api/settings/diff`; `/ui/api/settings/secrets/unused`; `/ui/api/settings/secrets/unused/{name}`; `/ui/api/status`; `/ui/api/stream`; `/ui/api/tools`; `/ui/api/tools/call`; `/ui/api/undo`; `/ui/assets/{file}` |  |
| `config-driven` | 3 |  |  |  |  |

Response-code changes from backend secret references (ADR-028). Only the new condition changes; every other answer of these routes is unchanged:

| Route | Condition | Before | After |
|---|---|---|---|
| `POST /ui/api/backends` | a whole `env:`, `file:` or `keychain:` value in `env` or `headers` that does not resolve | 201, the text written as the value | 422, nothing written |
| `PATCH /ui/api/backends/{name}` | the same, in the updated backend | 200, the text written | 422, nothing written |

### lib

| Area | KEEP | AUTO | INTERNAL, hidden but honoured | INTERNAL | REMOVE |
|---|---|---|---|---|---|
| `lib` |  |  |  | 52 |  |

Two items are `pub` beyond the module items above, both for backend secret references (ADR-028), under the `#[doc(hidden)]` `config` module:
- `mcp_gateway::config::BackendConfig::check_secret_references`, the pre-write reference check. It is `pub` only for the binary's two writers of `backends`, `discover --write` and the setup import, and it returns to `pub(crate)` once no binary-side writer of `backends` remains.
- `mcp_gateway::config::secret_slot(&str) -> String`, the display projection: a reference as written, an empty value as `<empty>`, anything else as `<set>`. It is pure. `mcp-gateway get`, `doctor` and the web UI's config read use it. Configuration history is to use it too, in a separate change.

One item is `pub` for integration tests only, under the `#[doc(hidden)]` `gateway::test_helpers` module, and is INTERNAL:
- `mcp_gateway::gateway::test_helpers::config_dir() -> Option<PathBuf>` (not on macOS), exactly what the crate's own config-directory lookup returns. The discovery test uses it to prove the lookup routes to a private home before it scans anything there. No stability promise; no logic of its own.


## Findings filed on the way (0-bug rule)

| Ticket | Finding |
|---|---|
| MIK-8063 | An `a2a_url` backend loads but can never start: nothing outside `src/a2a` builds an `A2aProvider`, and `Backend::start` returns an error (src/backend/lifecycle.rs:487). `a2a_agent_card_path` is read by nothing. |
| MIK-8064 | `meta_mcp.cache_tools` is read by nothing; `init` writes it. |

## Pending and held items

| Item | Decision |
|---|---|
| A2A | Operator decision 2026-10-07: the outbound A2A bridge is finished for 4.0 (MIK-8063). `backends.<name>.a2a_url` is KEEP; `a2a_agent_card_path` is a hidden key defaulting to the spec's well-known path; the `a2a` module and default feature stay. Inbound A2A is out of scope. |
| A2A card path default | Done in MIK-8063 PR1 (#3401): A2A 1.0 is pinned, and the card is read from `/.well-known/agent-card.json` unless `a2a_agent_card_path` is set. |
| `meta_mcp.cache_tools` | REMOVE (MIK-8064). |
| `cap import --auth-key` bare NAME form | Breaking-removal candidate for the operator's removal pass (decided 2026-11-20); not classed REMOVE, which this table reserves for a form with no effect, since the resolver still reads it. An all-caps value is read as an environment variable name, so a real secret typed in capitals is written into the capability YAML as a "name"; `env:NAME` says the same without the ambiguity. Shipped in v3.5.2, so removing it breaks working scripts. |
| `error_budget` and its sub-keys | Amended 2026-10-11 (lead ruling, MIK-8044.SURF.2 P4): INTERNAL to KEEP. GH #475 asked for these tuning options in YAML, and the public close-out of #475 says the `error_budget:` section ships in 4.0.0, documented in docs/DEPLOYMENT.md. Hiding them would withdraw a documented, user-requested feature. If MIK-8385 adds a tier column, they are ADVANCED. |
| Capability `trawl_extract` and the `cisco_scanner` operation `scan_mcp_server` | Held until 4.1 (MIK-7788): the gateway cannot confine where these tools connect. Capability files are outside the five surfaces, so they have no table row. Class INTERNAL: the definitions stay in the tree, refuse to run and are not offered to clients; they leave the user docs until 4.1. |

## The minimal setup after 4.0

```yaml
server:
  port: 39400
auth:
  enabled: true
  bearer_token: "<generated by init>"
  single_user: true
  public_paths: ["/health", "/mcp"]
security:
  transparency_log:
    enabled: true   # required while auth is on
backends:
  my-server:
    command: "npx -y @my/mcp-server"
```

## Not covered here

- The MCP wire protocol and capability YAML files: defined by the MCP spec and the capability format.
- `crates/gateway-core`: a separate crate that does not depend on this one.
- Security control semantics and the web UI's look: excluded by the scope file.

## Library consumers

Every lib item becomes INTERNAL. crates.io lists no reverse dependencies for `mcp-gateway`
(checked 2026-10-07), so no published crate builds on the library.

## Surface: config

| Item | Class | Default | Reason | Migration | Defined at |
|---|---|---|---|---|---|
| `accounts` | KEEP | `type default` | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/config/mod.rs:153 |
| `accounts.adapters` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:223 |
| `accounts.adapters[].allowed_api_key_names` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:108 |
| `accounts.adapters[].clock_skew_seconds` | INTERNAL | `DEFAULT_CLOCK_SKEW_SECONDS` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/adapters.rs:112 |
| `accounts.adapters[].header` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:100 |
| `accounts.adapters[].hmac_secret_ref` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:105 |
| `accounts.adapters[].installation_id` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:98 |
| `accounts.adapters[].issuer` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:102 |
| `accounts.adapters[].kind` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:96 |
| `accounts.adapters[].max_lifetime_seconds` | INTERNAL | `DEFAULT_MAX_LIFETIME_SECONDS` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/adapters.rs:110 |
| `accounts.adapters[].session` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/adapters.rs:116 |
| `accounts.adapters[].session.cookie_name` | KEEP | `"token".to_string()` | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:49 |
| `accounts.adapters[].session.user_endpoint` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:46 |
| `accounts.authority_dir` | KEEP | — | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/personal_accounts/config.rs:201 |
| `accounts.current_key_id` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:203 |
| `accounts.deployment` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:198 |
| `accounts.descriptors` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:212 |
| `accounts.descriptors.<name>.authorization_endpoint` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:268 |
| `accounts.descriptors.<name>.authorize_extra` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:297 |
| `accounts.descriptors.<name>.authorize_extra.access_type` | KEEP | `type default` | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:63 |
| `accounts.descriptors.<name>.authorize_extra.include_granted_scopes` | KEEP | `type default` | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:67 |
| `accounts.descriptors.<name>.authorize_extra.prompt` | KEEP | `type default` | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:65 |
| `accounts.descriptors.<name>.client_id` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:275 |
| `accounts.descriptors.<name>.client_secret_ref` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:280 |
| `accounts.descriptors.<name>.external_strategy` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:294 |
| `accounts.descriptors.<name>.external_strategy.audience` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:235 |
| `accounts.descriptors.<name>.external_strategy.required` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:240 |
| `accounts.descriptors.<name>.external_strategy.session_mode` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:242 |
| `accounts.descriptors.<name>.external_strategy.strategy` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:233 |
| `accounts.descriptors.<name>.external_strategy.token_exchange_endpoint` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:246 |
| `accounts.descriptors.<name>.external_strategy.token_exchange_scope` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/identity_propagation/mod.rs:249 |
| `accounts.descriptors.<name>.issuer` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:266 |
| `accounts.descriptors.<name>.mode` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:259 |
| `accounts.descriptors.<name>.provider` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:262 |
| `accounts.descriptors.<name>.redirect_uri` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:282 |
| `accounts.descriptors.<name>.resource` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:264 |
| `accounts.descriptors.<name>.revocation_endpoint` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:273 |
| `accounts.descriptors.<name>.scopes` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:284 |
| `accounts.descriptors.<name>.send_resource_parameter` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:286 |
| `accounts.descriptors.<name>.token_endpoint` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:270 |
| `accounts.enabled` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:196 |
| `accounts.hosted` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:227 |
| `accounts.hosted.public_origin` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:34 |
| `accounts.hosted.return_paths` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config/journey.rs:37 |
| `accounts.instance_id` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:199 |
| `accounts.keys` | KEEP | — | managed personal-account custody (MULTI_USER.md); strict schema `accounts.v1` | - | src/personal_accounts/config.rs:205 |
| `accounts.limits` | INTERNAL | — | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config.rs:214 |
| `accounts.limits.authority_bytes` | INTERNAL | `16_777_216` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:31 |
| `accounts.limits.journeys_created_per_minute` | INTERNAL | `120` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:41 |
| `accounts.limits.journeys_per_user` | INTERNAL | `8` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:36 |
| `accounts.limits.journeys_total` | INTERNAL | `1024` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:33 |
| `accounts.limits.starts_per_minute_per_user` | INTERNAL | `10` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:38 |
| `accounts.limits.store_entries` | INTERNAL | `10000` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/personal_accounts/config/limits.rs:28 |
| `accounts.schema_version` | AUTO | — | `accounts.v1` is the only accepted value; default it | shipped: unset defaults to `accounts.v1`; a set value is still read and refused unless it is `accounts.v1`, so `upgrade` leaves it (src/personal_accounts/config_tests.rs::an_omitted_schema_version_defaults_to_accounts_v1); see upgrading.d/3730.md | src/personal_accounts/config.rs:193 |
| `accounts.store_dir` | KEEP | — | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/personal_accounts/config.rs:200 |
| `agent_auth` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/mod.rs:135 |
| `agent_auth.agents` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:331 |
| `agent_auth.agents[].audience` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:363 |
| `agent_auth.agents[].client_id` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:338 |
| `agent_auth.agents[].hs256_secret` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:343 |
| `agent_auth.agents[].issuer` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:352 |
| `agent_auth.agents[].name` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:340 |
| `agent_auth.agents[].rs256_public_key` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:346 |
| `agent_auth.agents[].scopes` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:349 |
| `agent_auth.enabled` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/auth.rs:328 |
| `auth` | KEEP | `type default` | who may call the gateway | - | src/config/mod.rs:95 |
| `auth.api_keys` | KEEP | `Vec::new()` | who may call the gateway | - | src/config/features/auth.rs:25 |
| `auth.api_keys[].admin` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:98 |
| `auth.api_keys[].allowed_tools` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:91 |
| `auth.api_keys[].approved_by` | INTERNAL | — | written by the CLI key approval, never hand-authored | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/api_key.rs:126 |
| `auth.api_keys[].approved_by.digest_tag` | INTERNAL | — | machine-written approval record | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/api_key.rs:142 |
| `auth.api_keys[].approved_by.quota_principal` | INTERNAL | — | machine-written approval record | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/api_key.rs:140 |
| `auth.api_keys[].backends` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:87 |
| `auth.api_keys[].cli_host` | INTERNAL | — | reported by the CLI, display only, never trusted | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/api_key.rs:130 |
| `auth.api_keys[].denied_tools` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:95 |
| `auth.api_keys[].expires_at` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:77 |
| `auth.api_keys[].key` | REMOVE | — | legacy plaintext key, parsed only to be refused | refused at load naming `key_sha256`; `upgrade` replaces a literal key with its digest and names an `env:`/`file:`/`${}` value to fix by hand (tests/surf2_upgrade_removed_keys.rs); see upgrading.d/8044-2.md | src/config/features/api_key.rs:70 |
| `auth.api_keys[].key_sha256` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:74 |
| `auth.api_keys[].kind` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:101 |
| `auth.api_keys[].name` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:81 |
| `auth.api_keys[].previous_expires_at` | KEEP | — | end of a rotated key's grace; written by key rotation, absent on an unrotated key; goes INTERNAL once a rotate command writes it (keys lane follow-up) | - | src/config/features/api_key.rs:121 |
| `auth.api_keys[].previous_key_sha256` | KEEP | — | a rotated key's previous digest, accepted until previous_expires_at; written by key rotation; goes INTERNAL once a rotate command writes it (keys lane follow-up) | - | src/config/features/api_key.rs:117 |
| `auth.api_keys[].principal` | KEEP | — | keeps a rotated key's identity across digests; written by key rotation, derived when absent | - | src/config/features/api_key.rs:113 |
| `auth.api_keys[].rate_limit` | KEEP | — | who may call the gateway | - | src/config/features/api_key.rs:84 |
| `auth.bearer_token` | KEEP | `None` | who may call the gateway | - | src/config/features/auth.rs:22 |
| `auth.client_circuit_breaker` | KEEP | `None` | opt-in per-client circuit breaker | - | src/config/features/auth.rs:32 |
| `auth.client_circuit_breaker.enabled` | REMOVE | `true` | the section's presence is the switch (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it, but keeps it when it is the section's only key and says to write `client_circuit_breaker: {}`; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `auth.client_circuit_breaker.failure_threshold` | INTERNAL | `DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:54 |
| `auth.client_circuit_breaker.reset_timeout` | INTERNAL | `Duration::from_secs(DEFAULT_CIRCUIT_BREAKER_RESET_TIMEOUT_SE` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:59 |
| `auth.client_circuit_breaker.success_threshold` | INTERNAL | `DEFAULT_CIRCUIT_BREAKER_SUCCESS_THRESHOLD` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:56 |
| `auth.dashboard_session` | INTERNAL | `DashboardSessionConfig::default()` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/auth.rs:48 |
| `auth.dashboard_session.absolute_timeout_secs` | INTERNAL | `28_800` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/auth.rs:63 |
| `auth.dashboard_session.idle_timeout_secs` | INTERNAL | `1800` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/auth.rs:61 |
| `auth.enabled` | KEEP | `false` | who may call the gateway | - | src/config/features/auth.rs:18 |
| `auth.public_paths` | KEEP | `vec!["/health".to_string()]` | who may call the gateway | - | src/config/features/auth.rs:29 |
| `auth.single_user` | KEEP | `false` | who may call the gateway | - | src/config/features/auth.rs:45 |
| `backends` | KEEP | `type default` | how a user declares a backend and its credentials | - | src/config/mod.rs:105 |
| `backends.<name>.a2a_agent_card_path` | INTERNAL | `see impl Default` | unset: the A2A 1.0 well-known path `/.well-known/agent-card.json` on the origin of `a2a_url` (src/a2a/types.rs:14); an override only for a non-standard agent | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/backend_config.rs:270 |
| `backends.<name>.a2a_url` | KEEP | `see impl Default` | outbound A2A backend endpoint; operator decision 2026-10-07: the outbound bridge ships in 4.0 (MIK-8063) | - | src/config/backend_config.rs:270 |
| `backends.<name>.account` | KEEP | `None` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:99 |
| `backends.<name>.allow_cleartext_credentials` | KEEP | `false` | per-backend security opt-out; stays explicit | - | src/config/backend_config.rs:83 |
| `backends.<name>.allow_flagged_tools` | KEEP | `std::collections::BTreeMap::new()` | per-backend security opt-out; stays explicit | - | src/config/backend_config.rs:70 |
| `backends.<name>.allowed_tools` | KEEP | `None` | which tools a backend offers, to every caller; the grammar of an API key's `allowed_tools` (exact name or trailing `prefix*`); unset offers every tool | - | src/config/backend_config.rs:76 |
| `backends.<name>.chain_origins` | KEEP | `Vec::new()` | multi-user and provenance deployments (MULTI_USER.md) | - | src/config/backend_config.rs:104 |
| `backends.<name>.chain_signer` | KEEP | `None` | multi-user and provenance deployments (MULTI_USER.md) | - | src/config/backend_config.rs:106 |
| `backends.<name>.circuit_breaker` | REMOVE | — | retired in 4.0; never had an effect | a load error naming the key and `mcp-gateway upgrade`, which deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see upgrading.d/8044-2.md | src/config/strict_keys.rs:33 |
| `backends.<name>.command` | KEEP | `see impl Default` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:220 |
| `backends.<name>.cwd` | KEEP | `see impl Default` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:220 |
| `backends.<name>.description` | KEEP | `String::new()` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:16 |
| `backends.<name>.enabled` | KEEP | `true` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:18 |
| `backends.<name>.env` | KEEP | `HashMap::new()` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:45 |
| `backends.<name>.headers` | KEEP | `HashMap::new()` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:48 |
| `backends.<name>.http_url` | INTERNAL | `String::new()` | older spelling of the backend `url` key (P2c1); still read | hidden alias: still read and validated; `mcp-gateway upgrade` rewrites it as `url`; `doctor` names it | src/config/backend_config.rs:231 |
| `backends.<name>.identity_propagation` | KEEP | `None` | multi-user and provenance deployments (MULTI_USER.md) | - | src/config/backend_config.rs:92 |
| `backends.<name>.identity_propagation.audience` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:235 |
| `backends.<name>.identity_propagation.required` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:240 |
| `backends.<name>.identity_propagation.session_mode` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:242 |
| `backends.<name>.identity_propagation.strategy` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:233 |
| `backends.<name>.identity_propagation.token_exchange_endpoint` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:246 |
| `backends.<name>.identity_propagation.token_exchange_scope` | KEEP | — | multi-user and provenance deployments (MULTI_USER.md) | - | src/identity_propagation/mod.rs:249 |
| `backends.<name>.idle_timeout` | REMOVE | — | retired in 4.0; never had an effect | a load error naming the key and `mcp-gateway upgrade`, which deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see upgrading.d/8044-2.md | src/config/strict_keys.rs:28 |
| `backends.<name>.input_schema_enforcement` | KEEP | `InputSchemaEnforcement::Closed` | per-backend security opt-out; stays explicit | - | src/config/backend_config.rs:72 |
| `backends.<name>.max_frame_bytes` | INTERNAL | `None` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/backend_config.rs:41 |
| `backends.<name>.oauth` | KEEP | `None` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:51 |
| `backends.<name>.oauth.callback_host` | KEEP | — | a set loopback literal is what the redirect URI advertises; providers match it exactly | - | src/config/backend_config.rs:158 |
| `backends.<name>.oauth.callback_path` | KEEP | — | providers that pin an exact redirect URI (Slack, Figma) need it | - | src/config/backend_config.rs:169 |
| `backends.<name>.oauth.callback_port` | KEEP | — | providers that pin an exact redirect URI (Slack, Figma) need it | - | src/config/backend_config.rs:164 |
| `backends.<name>.oauth.client_id` | KEEP | — | how a user declares a backend and its credentials | - | src/config/backend_config.rs:147 |
| `backends.<name>.oauth.client_secret` | KEEP | — | how a user declares a backend and its credentials | - | src/config/backend_config.rs:151 |
| `backends.<name>.oauth.enabled` | AUTO | `true` | on when the backend has an oauth block; an explicit value wins | hidden key; see upgrading.d/9642.md | src/config/backend_config.rs:155 |
| `backends.<name>.oauth.scopes` | KEEP | — | how a user declares a backend and its credentials | - | src/config/backend_config.rs:144 |
| `backends.<name>.oauth.shared_account` | KEEP | — | how a user declares a backend and its credentials | - | src/config/backend_config.rs:183 |
| `backends.<name>.oauth.token_refresh_buffer_secs` | AUTO | `300` | unset: refresh at max(300 s, 10 % of the token lifetime) before expiry, today's 300 s as the floor | shipped: unset derives max(300 s, 10 % of the token lifetime); a set value is still read and bounded; hidden from the reference, `init` and examples; `doctor` lists it when set (src/oauth/client/tests.rs `an_unset_buffer_derives_from_the_token_lifetime`); see upgrading.d/8044-4.md | src/config/backend_config.rs:172 |
| `backends.<name>.owner` | KEEP | `None` | who looks after a server, shown in the web UI's server details (display only) | free text, trimmed when read; at most 200 characters, no control character; shown only on the admin `/ui/api/config`, never on `/ui/api/status` | src/config/backend_config.rs:21 |
| `backends.<name>.passthrough` | KEEP | `false` | per-backend security opt-out; stays explicit | - | src/config/backend_config.rs:65 |
| `backends.<name>.protocol_version` | AUTO | `None` | negotiated in `initialize` | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set; no UPGRADING item: the version was already negotiated in `initialize` before 4.0, and a set value still applies (tests: unset sends the default, `t12_an_unset_protocol_version_sends_the_default` src/transport/websocket_backend_tests.rs, and negotiates on a refusal, `a_status_refusal_naming_a_shared_version_negotiates_it` src/transport/http/tests/version_refusals.rs; set from gateway.yaml reaches the HTTP transport, `a_protocol_version_set_in_gateway_yaml_reaches_the_http_transport` src/gateway/server/tests/surf2_protocol_version_config.rs) | src/config/backend_config.rs:220 |
| `backends.<name>.runtime_profile` | KEEP | `None` | multi-user and provenance deployments (MULTI_USER.md) | - | src/config/backend_config.rs:86 |
| `backends.<name>.secrets` | KEEP | `Vec::new()` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:54 |
| `backends.<name>.secrets[].credential_type` | KEEP | `CredentialType::ApiKey` | how a user declares a backend and its credentials | - | src/secret_injection.rs:63 |
| `backends.<name>.secrets[].inject_as` | KEEP | — | how a user declares a backend and its credentials | - | src/secret_injection.rs:72 |
| `backends.<name>.secrets[].inject_key` | KEEP | — | how a user declares a backend and its credentials | - | src/secret_injection.rs:78 |
| `backends.<name>.secrets[].name` | KEEP | — | how a user declares a backend and its credentials | - | src/secret_injection.rs:59 |
| `backends.<name>.secrets[].tools` | KEEP | `vec!["*".to_string()]` | how a user declares a backend and its credentials | - | src/secret_injection.rs:83 |
| `backends.<name>.secrets[].value` | KEEP | — | how a user declares a backend and its credentials | - | src/secret_injection.rs:68 |
| `backends.<name>.signature_chain` | KEEP | `ChainMode::Off` | multi-user and provenance deployments (MULTI_USER.md) | - | src/config/backend_config.rs:102 |
| `backends.<name>.stop_when_idle_for` | KEEP | `None` | operator trades memory for cold starts per backend | - | src/config/backend_config.rs:35 |
| `backends.<name>.streamable_http` | AUTO | `None` | already detected at connect (POST first, SSE on 4xx) | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set; see UPGRADING 148 (tests: unset reaches both shapes, a streamable server exactly as a streamable pin, `an_unpinned_flavour_connects_exactly_as_a_streamable_pin` src/transport/http/tests/unpinned_flavour.rs, and a legacy SSE server, `add_url_still_reaches_a_legacy_sse_server` tests/add_url_transport_autodetect.rs; a set value is honoured, `explicit_streamable_false_is_honoured` tests/add_url_transport_autodetect.rs) | src/config/backend_config.rs:231 |
| `backends.<name>.timeout` | KEEP | `Duration::from_secs(30)` | how a user declares a backend and its credentials | - | src/config/backend_config.rs:43 |
| `backends.<name>.transport` | REMOVE | — | never read: `a2a_url`, `url`, `http_url`, `ws_url` or `command` picks the transport; earlier docs showed `transport: a2a` | refused at load with its reason; `mcp-gateway upgrade` deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see UPGRADING 162 | src/config/strict_keys.rs:38 |
| `backends.<name>.url` | KEEP | — | where to reach the backend; its scheme picks HTTP or WebSocket | - | src/config/config_file.rs:80 |
| `backends.<name>.ws_url` | INTERNAL | `see impl Default` | older spelling of the backend `url` key (P2c1); still read | hidden alias: still read and validated; `mcp-gateway upgrade` rewrites it as `url`; `doctor` names it | src/config/backend_config.rs:246 |
| `cache` | INTERNAL | `type default` | only hidden keys remain after `enabled` is removed | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/mod.rs:109 |
| `cache.default_ttl` | INTERNAL | `Duration::from_secs(DEFAULT_TTL_SECS)` | cache sizing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/cache.rs:24 |
| `cache.enabled` | REMOVE | `true` | the response cache is always on and stores only read-only annotated tools (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `cache.max_entries` | INTERNAL | `DEFAULT_MAX_ENTRIES` | cache sizing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/cache.rs:26 |
| `capabilities` | KEEP | `type default` | where REST capabilities come from and what they may touch | - | src/config/mod.rs:107 |
| `capabilities.directories` | KEEP | `vec!["capabilities".to_string()]` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:20 |
| `capabilities.egress_proxy` | KEEP | `None` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:30 |
| `capabilities.enabled` | KEEP | `true` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:16 |
| `capabilities.files` | KEEP | `FileRoots::default()` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:41 |
| `capabilities.files.downloads` | KEEP | `None` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:57 |
| `capabilities.files.downloads_quota_bytes` | INTERNAL | `DEFAULT_DOWNLOADS_QUOTA_BYTES` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/capability.rs:59 |
| `capabilities.files.projects` | KEEP | `None` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:55 |
| `capabilities.files.uploads` | KEEP | `None` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:53 |
| `capabilities.name` | INTERNAL | `"gateway".to_string()` | display name of the built-in capability backend; always `gateway` | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/capability.rs:18 |
| `capabilities.process_commands` | KEEP | `None` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:39 |
| `capabilities.process_commands[].args_prefix` | KEEP | — | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:110 |
| `capabilities.process_commands[].command` | KEEP | — | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:107 |
| `capabilities.process_execution` | KEEP | `ProcessExecution::Enabled` | where REST capabilities come from and what they may touch | - | src/config/features/capability.rs:34 |
| `capabilities.stale_check_secs` | REMOVE | `60` | the gateway re-checks the watched capability directories every 60 s by itself (MIK-8782) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `code_mode` | KEEP | `type default` | opt-in tool surfaces (CODE_MODE.md) | - | src/config/mod.rs:126 |
| `code_mode.enabled` | KEEP | `type default` | opt-in tool surfaces (CODE_MODE.md) | - | src/config/features/code_mode.rs:24 |
| `control_plane` | KEEP | `type default` | governance roles and SIEM export (control_plane.md) | - | src/config/mod.rs:141 |
| `control_plane.export` | KEEP | `type default` | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:32 |
| `control_plane.export.enabled` | AUTO | follows `sink_path` | on when a sink_path is configured; an explicit value wins | hidden key; see upgrading.d/9642.md | src/control_plane/export.rs:351 |
| `control_plane.export.max_batch` | INTERNAL | `LogExporter::DEFAULT_MAX_BATCH` | exporter cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/control_plane/export.rs:364 |
| `control_plane.export.poll_interval_secs` | INTERNAL | `15` | exporter cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/control_plane/export.rs:362 |
| `control_plane.export.sink_path` | KEEP | `"~/.mcp-gateway/export/siem.ndjson".to_string()` | governance roles and SIEM export (control_plane.md) | - | src/control_plane/export.rs:359 |
| `control_plane.role_mapping` | KEEP | `type default` | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:30 |
| `control_plane.role_mapping.rules` | KEEP | `type default` | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:74 |
| `control_plane.role_mapping.rules[].domain` | KEEP | — | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:91 |
| `control_plane.role_mapping.rules[].email` | KEEP | — | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:88 |
| `control_plane.role_mapping.rules[].group` | KEEP | — | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:85 |
| `control_plane.role_mapping.rules[].issuer` | KEEP | — | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:82 |
| `control_plane.role_mapping.rules[].role` | KEEP | — | governance roles and SIEM export (control_plane.md) | - | src/control_plane/role_mapping.rs:93 |
| `control_plane.store_dir` | KEEP | `type default` | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/control_plane/role_mapping.rs:39 |
| `cost_governance` | KEEP | `type default` | budgets and per-tool prices are operator inputs | - | src/config/mod.rs:145 |
| `cost_governance.alerts` | KEEP | `see impl Default` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:31 |
| `cost_governance.alerts[].action` | KEEP | — | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:124 |
| `cost_governance.alerts[].at_percent` | KEEP | — | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:122 |
| `cost_governance.alternatives` | KEEP | `None` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:42 |
| `cost_governance.budgets` | KEEP | `BudgetLimits::default()` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:29 |
| `cost_governance.budgets.daily` | KEEP | `type default` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:89 |
| `cost_governance.budgets.per_key` | KEEP | `type default` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:93 |
| `cost_governance.budgets.per_tool` | KEEP | `type default` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:91 |
| `cost_governance.currency` | REMOVE | — | informational only; every value is stored as USD | refused at load (`cost_governance.currency` was removed in 4.0); `upgrade` deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see upgrading.d/8044-2.md | src/config/strict_keys.rs:61 |
| `cost_governance.default_cost` | KEEP | `0.0` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:37 |
| `cost_governance.enabled` | AUTO | follows `budgets`, `tool_costs` | on when budgets or tool costs are configured; an explicit value wins | hidden key; see upgrading.d/9642.md | src/cost_accounting/config.rs:23 |
| `cost_governance.tool_costs` | KEEP | `HashMap::new()` | budgets and per-tool prices are operator inputs | - | src/cost_accounting/config.rs:34 |
| `default_routing_profile` | KEEP | `"default".to_string()` | per-session tool scoping | - | src/config/mod.rs:123 |
| `env_files` | KEEP | `type default` | loads secrets from files the user owns | - | src/config/mod.rs:91 |
| `environment` | KEEP | — | the operator's name for this gateway's environment, shown by the UI; nothing can infer it, and it applies on reload | - | src/config/mod.rs:111 |
| `error_budget` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/mod.rs:103 |
| `error_budget.capability` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:39 |
| `error_budget.capability.cooldown` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:57 |
| `error_budget.capability.min_samples` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:54 |
| `error_budget.capability.threshold` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:47 |
| `error_budget.capability.window_duration` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:52 |
| `error_budget.capability.window_size` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:49 |
| `error_budget.min_samples` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:37 |
| `error_budget.threshold` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:30 |
| `error_budget.window_duration` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:35 |
| `error_budget.window_size` | KEEP | `type default` | user-requested tuning, GH #475; documented per public commitment (amended 2026-10-11, was INTERNAL) | - | src/config/features/error_budget.rs:32 |
| `events` | KEEP | `type default` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/mod.rs:150 |
| `events.allow_no_expiry` | KEEP | `false` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:127 |
| `events.callback_allow_private` | KEEP | `Vec::new()` | SSRF exception list: operator intent | - | src/config/features/events.rs:166 |
| `events.cost_per_delivery_usd` | KEEP | `0.0` | price per delivery is an operator input to cost governance | - | src/config/features/events.rs:152 |
| `events.dead_letter_max_bytes` | INTERNAL | `256 * 1024 * 1024` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:162 |
| `events.dead_letter_max_records` | INTERNAL | `10_000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:160 |
| `events.dead_letter_retention` | KEEP | `Duration::from_secs(7 * 24 * 3600)` | record-retention policy, like audit rotation | - | src/config/features/events.rs:158 |
| `events.default_ttl` | INTERNAL | `Duration::from_secs(3600)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:119 |
| `events.enabled` | AUTO | follows `store_dir`, `sources` | on when a store or sources are configured; an explicit value wins | hidden key; see upgrading.d/9642.md | src/config/features/events.rs:110 |
| `events.max_in_flight` | INTERNAL | `32` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:135 |
| `events.max_outbox` | INTERNAL | `50_000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:137 |
| `events.max_outbox_per_subscription` | INTERNAL | `1000` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:139 |
| `events.max_subscriptions` | INTERNAL | `10_000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:129 |
| `events.max_subscriptions_per_principal` | INTERNAL | `100` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:131 |
| `events.max_ttl` | INTERNAL | `Duration::from_secs(24 * 3600)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:125 |
| `events.max_verified_tail` | INTERNAL | `10_000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:143 |
| `events.max_verified_tail_per_principal` | INTERNAL | `100` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:145 |
| `events.min_ttl` | INTERNAL | `Duration::from_secs(60)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:122 |
| `events.queue_depth` | INTERNAL | `1024` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:133 |
| `events.rate_limit_per_subscription` | INTERNAL | `EventsRateLimit::default()` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:150 |
| `events.rate_limit_per_subscription.burst` | INTERNAL | `10` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:22 |
| `events.rate_limit_per_subscription.per_minute` | INTERNAL | `60` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:20 |
| `events.retry_base` | INTERNAL | `Duration::from_secs(10)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:175 |
| `events.retry_max_attempts` | INTERNAL | `5` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:177 |
| `events.retry_window` | INTERNAL | `Duration::from_secs(15 * 60)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:181 |
| `events.schedule` | INTERNAL | `EventsScheduleConfig::default()` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:172 |
| `events.schedule.max_timers` | INTERNAL | `1000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:77 |
| `events.schedule.max_timers_per_principal` | INTERNAL | `20` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:79 |
| `events.secret_rotation_grace` | INTERNAL | `Duration::from_secs(600)` | security bound, caller-input limit or switch an operator may rely on; undocumented | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:155 |
| `events.seen_max_per_route` | INTERNAL | `100_000` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:141 |
| `events.sources` | KEEP | `EventsSourcesConfig::default()` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:168 |
| `events.sources.backend_notifications` | KEEP | `true` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:43 |
| `events.sources.operational` | KEEP | `false` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:41 |
| `events.sources.rest_watch` | KEEP | `false` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:48 |
| `events.sources.schedule` | KEEP | `false` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:50 |
| `events.sources.task_settled` | KEEP | `true` | MCP Events opt-in and which sources publish (EVENTS.md) | - | src/config/features/events.rs:45 |
| `events.store_dir` | KEEP | `"~/.mcp-gateway/events".to_string()` | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/config/features/events.rs:116 |
| `events.suspend_min_attempts` | INTERNAL | `100` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:186 |
| `events.suspend_window` | INTERNAL | `Duration::from_secs(60 * 60)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:184 |
| `events.verification_per_host_per_minute` | INTERNAL | `10` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:164 |
| `events.verified_tail_ttl` | INTERNAL | `Duration::from_secs(24 * 3600)` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:148 |
| `events.watch` | INTERNAL | `EventsWatchConfig::default()` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:170 |
| `events.watch.max_pollers` | INTERNAL | `100` | delivery, retry, TTL and capacity limits; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:58 |
| `events.watch.max_pollers_per_principal` | INTERNAL | `10` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/events.rs:60 |
| `failsafe` | KEEP | `type default` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/mod.rs:101 |
| `failsafe.circuit_breaker` | KEEP | `type default` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/features/failsafe.rs:38 |
| `failsafe.circuit_breaker.enabled` | REMOVE | `true` | the backend breaker is always on; `gateway_revive_server` and the health probe close it (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `failsafe.circuit_breaker.failure_threshold` | INTERNAL | `DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:54 |
| `failsafe.circuit_breaker.reset_timeout` | INTERNAL | `Duration::from_secs(DEFAULT_CIRCUIT_BREAKER_RESET_TIMEOUT_SE` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:59 |
| `failsafe.circuit_breaker.success_threshold` | INTERNAL | `DEFAULT_CIRCUIT_BREAKER_SUCCESS_THRESHOLD` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:56 |
| `failsafe.health_check` | KEEP | `type default` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/features/failsafe.rs:44 |
| `failsafe.health_check.enabled` | KEEP | `true` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/features/failsafe.rs:138 |
| `failsafe.health_check.interval` | INTERNAL | `Duration::from_secs(DEFAULT_HEALTH_CHECK_INTERVAL_SECS)` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:141 |
| `failsafe.health_check.timeout` | INTERNAL | `Duration::from_secs(DEFAULT_HEALTH_CHECK_TIMEOUT_SECS)` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:144 |
| `failsafe.rate_limit` | KEEP | `type default` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/features/failsafe.rs:42 |
| `failsafe.rate_limit.burst_size` | KEEP | `0` | set a rate limit's burst; unset is one second of the rate | - | src/config/features/failsafe.rs:113 |
| `failsafe.rate_limit.enabled` | REMOVE | `true` | a limit applies exactly when `requests_per_second` is above 0; `0` or unset means no limit | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8784.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `failsafe.rate_limit.requests_per_second` | KEEP | `0` | turn per-backend rate limiting on by setting a rate; `0` or unset means no limit | - | src/config/features/failsafe.rs:111 |
| `failsafe.retry` | KEEP | `type default` | turn a resilience mechanism on or off (non-idempotent backends turn retries off) | - | src/config/features/failsafe.rs:40 |
| `failsafe.retry.enabled` | REMOVE | `true` | retry follows the resend annotations, ADR-012; `max_attempts: 1` is the hatch (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `failsafe.retry.initial_backoff` | INTERNAL | `Duration::from_millis(DEFAULT_RETRY_INITIAL_BACKOFF_MS)` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:91 |
| `failsafe.retry.max_attempts` | INTERNAL | `DEFAULT_RETRY_MAX_ATTEMPTS` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:88 |
| `failsafe.retry.max_backoff` | INTERNAL | `Duration::from_secs(DEFAULT_RETRY_MAX_BACKOFF_SECS)` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:94 |
| `failsafe.retry.multiplier` | INTERNAL | `DEFAULT_RETRY_MULTIPLIER` | breaker, retry, rate-limit and health-check tuning; fixed defaults, per-backend `timeout` stays | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/failsafe.rs:96 |
| `idempotency` | KEEP | `type default` | operator declares read-only tools the admission gate may replay (ADR-012) | - | src/config/mod.rs:111 |
| `idempotency.read_only_tools` | KEEP | `type default` | operator declares read-only tools the admission gate may replay (ADR-012) | - | src/config/features/idempotency.rs:12 |
| `idempotency.read_only_tools[].server` | KEEP | — | operator declares read-only tools the admission gate may replay (ADR-012) | - | src/config/features/idempotency.rs:20 |
| `idempotency.read_only_tools[].tool` | KEEP | — | operator declares read-only tools the admission gate may replay (ADR-012) | - | src/config/features/idempotency.rs:22 |
| `key_server` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/mod.rs:132 |
| `key_server.admin_token` | KEEP | `None` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:65 |
| `key_server.audit_email_hmac_secret_ref` | KEEP | `None` | secret reference for the key that hashes emails in key-server audit records; an operator who supplies their own key must back it up with the data directory (UPGRADING) | - | src/config/features/key_server.rs:81 |
| `key_server.cleanup_interval_secs` | INTERNAL | `DEFAULT_CLEANUP_INTERVAL_SECS` | token-store hygiene; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/key_server.rs:55 |
| `key_server.delegated_bearer` | KEEP | `false` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:73 |
| `key_server.enabled` | KEEP | `false` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:43 |
| `key_server.max_oidc_token_age_secs` | INTERNAL | `DEFAULT_MAX_OIDC_TOKEN_AGE_SECS` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/key_server.rs:52 |
| `key_server.max_tokens_per_identity` | INTERNAL | `DEFAULT_MAX_TOKENS_PER_IDENTITY` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/key_server.rs:49 |
| `key_server.oidc` | KEEP | `Vec::new()` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:58 |
| `key_server.oidc[].allowed_domains` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:293 |
| `key_server.oidc[].audiences` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:290 |
| `key_server.oidc[].auto_discover` | AUTO | `true` | try OIDC discovery, then `{issuer}/.well-known/jwks.json`; `jwks_uri` still overrides both | shipped: derived discovery that cannot be reached falls back to `{issuer}/.well-known/jwks.json` for at most 300 s; a refused document or an explicit `discovery_url` never falls back; hidden key, still read (src/key_server/oidc_fallback_tests.rs); see upgrading.d/8044-4.md | src/config/features/key_server.rs:284 |
| `key_server.oidc[].discovery_url` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:278 |
| `key_server.oidc[].email_trusted` | KEEP | `false` | email-trust opt-in (GHSA-v6p4-fhpp-5mpc): only the operator knows whether a provider verifies the addresses it signs and users cannot edit them, and no token claim proves it, so nothing can automate it; Google is automated through `hd` and needs no opt-in | - | src/config/features/key_server.rs:474 |
| `key_server.oidc[].issuer` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:270 |
| `key_server.oidc[].jwks_uri` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:274 |
| `key_server.policies` | KEEP | `Vec::new()` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:61 |
| `key_server.policies[].match` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:301 |
| `key_server.policies[].match.domain` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:314 |
| `key_server.policies[].match.email` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:320 |
| `key_server.policies[].match.group` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:323 |
| `key_server.policies[].match.issuer` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:316 |
| `key_server.policies[].scopes` | KEEP | — | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:303 |
| `key_server.policies[].scopes.backends` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:332 |
| `key_server.policies[].scopes.rate_limit` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:338 |
| `key_server.policies[].scopes.tools` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/features/key_server.rs:335 |
| `key_server.token_ttl_secs` | INTERNAL | `DEFAULT_TOKEN_TTL_SECS` | lifetime of issued keys; a security window (rule 1) | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/key_server.rs:46 |
| `marketplace` | REMOVE | — | retired in 4.0; never had an effect | a load error naming the key and `mcp-gateway upgrade`, which deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see UPGRADING 145 | src/config/strict_keys.rs:53 |
| `meta_mcp` | KEEP | `type default` | section | - | src/config/mod.rs:97 |
| `meta_mcp.cache_tools` | REMOVE | `true` | read by nothing (MIK-8064); setting it has no effect | retired: loads and warns once with the reason (as `server.ws_port`); `init` and the examples drop it; `upgrade` deletes the line in its single rewrite pass, or names the key to delete by hand when that would change anything else; see UPGRADING 173 (tests: `retired_cache_tools_loads_and_warns_once` src/config/strict_keys_tests.rs; `upgrade_removes_the_retired_cache_tools_key`, `upgrade_names_a_cache_tools_key_it_cannot_remove`, `upgrade_removes_a_meta_mcp_block_that_held_only_cache_tools` src/commands/upgrade_url_keys_tests.rs) | src/config/strict_keys.rs |
| `meta_mcp.cache_ttl` | INTERNAL | `Duration::from_secs(300)` | catalogue freshness; fixed 300 s (the `init` value) | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/meta_mcp_config.rs:43 |
| `meta_mcp.enabled` | KEEP | `true` | the durable form of `--no-meta-mcp`; `false` runs as a plain proxy | - | src/config/meta_mcp_config.rs:38 |
| `meta_mcp.expose_stats_tool` | KEEP | `false` | README documents it as the switch for `gateway_get_stats` | - | src/config/meta_mcp_config.rs:98 |
| `meta_mcp.exposed_meta_tools` | KEEP | `Vec::new()` | operator picks which tools the client sees and which backends start eagerly | - | src/config/meta_mcp_config.rs:90 |
| `meta_mcp.projection_mode` | INTERNAL | `crate::projection::ProjectionMode::default()` | rollout switch for response projection; off unless a test sets it | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/meta_mcp_config.rs:75 |
| `meta_mcp.prompts_resources_fetch_timeout` | INTERNAL | `Duration::from_secs(10)` | aggregation wait bound. Per request: the backend's `timeout` (HTTP session recovery may add one re-initialization and resend); whole fetch: 10 s unless set. Not derived from the backend's `timeout`: a paged list can need several requests, each within it (MIK-8285) | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/meta_mcp_config.rs:56 |
| `meta_mcp.surfaced_tools` | KEEP | `Vec::new()` | operator picks which tools the client sees and which backends start eagerly | - | src/config/meta_mcp_config.rs:67 |
| `meta_mcp.surfaced_tools[].server` | KEEP | — | operator picks which tools the client sees and which backends start eagerly | - | src/config/meta_mcp_config.rs:28 |
| `meta_mcp.surfaced_tools[].tool` | KEEP | — | operator picks which tools the client sees and which backends start eagerly | - | src/config/meta_mcp_config.rs:30 |
| `meta_mcp.warm_start` | KEEP | `Vec::new()` | operator picks which tools the client sees and which backends start eagerly | - | src/config/meta_mcp_config.rs:59 |
| `mtls` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/config/mod.rs:129 |
| `mtls.ca_cert` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:54 |
| `mtls.crl_path` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:68 |
| `mtls.enabled` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:45 |
| `mtls.policies` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:75 |
| `mtls.policies[].allow` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:100 |
| `mtls.policies[].allow.backends` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:144 |
| `mtls.policies[].allow.tools` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:147 |
| `mtls.policies[].deny` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:104 |
| `mtls.policies[].deny.backends` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:144 |
| `mtls.policies[].deny.tools` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:147 |
| `mtls.policies[].match` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:96 |
| `mtls.policies[].match.any` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:136 |
| `mtls.policies[].match.cn` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:124 |
| `mtls.policies[].match.ou` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:127 |
| `mtls.policies[].match.san_dns` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:133 |
| `mtls.policies[].match.san_uri` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:130 |
| `mtls.require_client_cert` | KEEP | `true` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:62 |
| `mtls.server_cert` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:48 |
| `mtls.server_key` | KEEP | `type default` | transport and token identity for team deployments (MULTI_USER.md) | - | src/mtls/config.rs:51 |
| `playbooks` | KEEP | `type default` | opt-in tool surfaces (CODE_MODE.md) | - | src/config/mod.rs:113 |
| `playbooks.directories` | KEEP | `vec!["playbooks".to_string()]` | opt-in tool surfaces (CODE_MODE.md) | - | src/config/features/playbooks.rs:23 |
| `playbooks.enabled` | AUTO | follows the section | on when a playbooks section is present; an explicit value wins | hidden key; see upgrading.d/9642.md | src/config/features/playbooks.rs:17 |
| `routing_profiles` | KEEP | `type default` | per-session tool scoping | - | src/config/mod.rs:120 |
| `routing_profiles.<name>.allow_backends` | KEEP | `type default` | per-session tool scoping | - | src/routing_profile/mod.rs:58 |
| `routing_profiles.<name>.allow_tools` | KEEP | `type default` | per-session tool scoping | - | src/routing_profile/mod.rs:68 |
| `routing_profiles.<name>.deny_backends` | KEEP | `type default` | per-session tool scoping | - | src/routing_profile/mod.rs:63 |
| `routing_profiles.<name>.deny_tools` | KEEP | `type default` | per-session tool scoping | - | src/routing_profile/mod.rs:73 |
| `routing_profiles.<name>.description` | KEEP | `type default` | per-session tool scoping | - | src/routing_profile/mod.rs:53 |
| `runtime` | KEEP | `type default` | sandbox runtime profiles (opt-in) | - | src/config/mod.rs:138 |
| `runtime.availability` | KEEP | `RuntimeAvailability::default()` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/config/features/runtime.rs:23 |
| `runtime.availability.docker` | KEEP | `false` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:82 |
| `runtime.availability.kubernetes` | KEEP | `false` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:90 |
| `runtime.availability.launchd` | KEEP | `false` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:88 |
| `runtime.availability.local_process` | KEEP | `true` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:80 |
| `runtime.availability.podman` | KEEP | `false` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:84 |
| `runtime.availability.systemd` | KEEP | `false` | operator policy: which runtimes may run here (`local_process: false` is a sandbox opt-out no probe can infer) | - | src/runtime/provider.rs:86 |
| `runtime.default_provider` | KEEP | `RuntimeProviderKind::LocalProcess` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:21 |
| `runtime.profiles` | KEEP | `HashMap::new()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:25 |
| `runtime.profiles.<name>.data_class` | KEEP | `RuntimeDataClass::Internal` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:122 |
| `runtime.profiles.<name>.env_keys` | KEEP | `Vec::new()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:124 |
| `runtime.profiles.<name>.executable` | KEEP | `None` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:118 |
| `runtime.profiles.<name>.guarded_env_keys` | KEEP | `Vec::new()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:126 |
| `runtime.profiles.<name>.image` | KEEP | `None` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:120 |
| `runtime.profiles.<name>.mounts` | KEEP | `Vec::new()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:130 |
| `runtime.profiles.<name>.mounts[].mode` | KEEP | — | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:208 |
| `runtime.profiles.<name>.mounts[].source` | KEEP | — | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:204 |
| `runtime.profiles.<name>.mounts[].target` | KEEP | — | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:206 |
| `runtime.profiles.<name>.network_egress` | KEEP | `RuntimeNetworkEgress::None` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:128 |
| `runtime.profiles.<name>.network_egress.allowlist` | KEEP | — | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:231 |
| `runtime.profiles.<name>.privileged` | KEEP | `false` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:136 |
| `runtime.profiles.<name>.provider` | KEEP | `None` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:116 |
| `runtime.profiles.<name>.resources` | KEEP | `RuntimeResourcePolicy::default()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:132 |
| `runtime.profiles.<name>.resources.cpu_cores` | KEEP | `1` | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:241 |
| `runtime.profiles.<name>.resources.memory_mb` | KEEP | `512` | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:243 |
| `runtime.profiles.<name>.resources.timeout_secs` | KEEP | `60` | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:245 |
| `runtime.profiles.<name>.restart` | KEEP | `RuntimeRestartPolicy::default()` | sandbox runtime profiles (opt-in) | - | src/config/features/runtime.rs:134 |
| `runtime.profiles.<name>.restart.backoff_secs` | KEEP | `5` | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:276 |
| `runtime.profiles.<name>.restart.max_restarts` | KEEP | `2` | sandbox runtime profiles (opt-in) | - | src/runtime/provider.rs:274 |
| `secrets` | KEEP | `type default` | where secrets saved through the gateway are written (ADR-028) | - | src/config/mod.rs:143 |
| `secrets.store` | KEEP | `SecretStoreChoice::Auto` | the store for new UI secret saves: `auto`, `keychain` or `files` (ADR-028); an operator setting by ruling | - | src/config/features/secrets.rs:14 |
| `security` | KEEP | `type default` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/mod.rs:115 |
| `security.agent_identity` | KEEP | `AgentIdentityConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:642 |
| `security.agent_identity.allow_unverified_agent_identity` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:89 |
| `security.agent_identity.enabled` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:63 |
| `security.agent_identity.incomparable_proof_sources` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:132 |
| `security.agent_identity.known_agents` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:80 |
| `security.agent_identity.principal_labels` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:109 |
| `security.agent_identity.principal_labels[].id` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:246 |
| `security.agent_identity.principal_labels[].labels` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:249 |
| `security.agent_identity.principal_labels[].source` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:244 |
| `security.agent_identity.require_id` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/agent_identity.rs:66 |
| `security.caller_identity` | KEEP | `crate::security::caller_identity::CallerIdentityConfig::defa` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:657 |
| `security.caller_identity.authority` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:47 |
| `security.caller_identity.cloudflare_access` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:49 |
| `security.caller_identity.cloudflare_access.audiences` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:32 |
| `security.caller_identity.cloudflare_access.team_domain` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:30 |
| `security.caller_identity.mode` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:43 |
| `security.caller_identity.trusted_proxies` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/caller_identity.rs:45 |
| `security.claim_capture` | KEEP | `ClaimCaptureConfig::default()` | opt-in capture switch and its file (rule 1) | - | src/config/features/security.rs:672 |
| `security.claim_capture.enabled` | KEEP | `false` | opt-in capture switch and its file (rule 1) | - | src/config/features/security.rs:584 |
| `security.claim_capture.path` | KEEP | `"~/.mcp-gateway/claim-capture/claims.jsonl".to_string()` | opt-in capture switch and its file (rule 1) | - | src/config/features/security.rs:586 |
| `security.context_integrity` | KEEP | `ContextIntegrityConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:660 |
| `security.context_integrity.non_bypassable` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:548 |
| `security.context_integrity.preset` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:543 |
| `security.firewall` | KEEP | `crate::security::firewall::FirewallConfig::default()` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/config/features/security.rs:636 |
| `security.firewall.anomaly_block_threshold` | KEEP | `see impl Default` | a switch under rule 3: setting it turns anomaly blocking on (unset warns only) | - | src/security/firewall/config.rs:78 |
| `security.firewall.anomaly_detection` | KEEP | `see impl Default` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:30 |
| `security.firewall.anomaly_min_observations` | INTERNAL | `fn default_anomaly_min_observations` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/config.rs:81 |
| `security.firewall.anomaly_threshold` | INTERNAL | `fn default_anomaly_threshold` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/config.rs:57 |
| `security.firewall.audit_log` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:32 |
| `security.firewall.budget` | KEEP | `budget_guard::BudgetGuardConfig::default()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/config.rs:94 |
| `security.firewall.budget.enabled` | KEEP | `false` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/budget_guard.rs:52 |
| `security.firewall.budget.max_calls_per_window` | KEEP | `600` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/budget_guard.rs:54 |
| `security.firewall.budget.window_secs` | KEEP | `60` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/budget_guard.rs:56 |
| `security.firewall.collusion` | KEEP | `see impl Default` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/config.rs:108 |
| `security.firewall.collusion.action` | KEEP | `CollusionAction::Off` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:67 |
| `security.firewall.collusion.allowed_flows` | KEEP | `Vec::new()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:79 |
| `security.firewall.collusion.allowed_flows[].egress` | KEEP | — | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:59 |
| `security.firewall.collusion.allowed_flows[].source` | KEEP | — | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:57 |
| `security.firewall.collusion.common_principals` | INTERNAL | `params.common_principals` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/collusion_gate.rs:73 |
| `security.firewall.collusion.min_matches` | INTERNAL | `params.min_matches` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/collusion_gate.rs:71 |
| `security.firewall.collusion.non_egress` | KEEP | `Vec::new()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:77 |
| `security.firewall.collusion.sources` | KEEP | `Vec::new()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/collusion_gate.rs:75 |
| `security.firewall.collusion.window_secs` | INTERNAL | `params.window.as_secs()` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/collusion_gate.rs:69 |
| `security.firewall.credential_redaction` | KEEP | `true` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:28 |
| `security.firewall.enabled` | KEEP | `true` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:20 |
| `security.firewall.memory_poisoning` | KEEP | `memory_scanner::MemoryPoisoningConfig::default()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/config.rs:51 |
| `security.firewall.memory_poisoning.enabled` | KEEP | `true` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/memory_scanner.rs:56 |
| `security.firewall.memory_poisoning.max_entry_size_bytes` | INTERNAL | `10_240` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/firewall/memory_scanner.rs:60 |
| `security.firewall.memory_poisoning.scan_tools` | KEEP | `default_scan_tools()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/memory_scanner.rs:65 |
| `security.firewall.prompt_injection_detection` | KEEP | `true` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:26 |
| `security.firewall.rules` | KEEP | `Vec::new()` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:35 |
| `security.firewall.rules[].action` | KEEP | — | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:143 |
| `security.firewall.rules[].allowed_roots` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:165 |
| `security.firewall.rules[].except` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:161 |
| `security.firewall.rules[].except[].key` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:176 |
| `security.firewall.rules[].except[].server` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:170 |
| `security.firewall.rules[].except[].tool` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:173 |
| `security.firewall.rules[].keys` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:158 |
| `security.firewall.rules[].match` | KEEP | — | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:141 |
| `security.firewall.rules[].path_args` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:169 |
| `security.firewall.rules[].reason` | KEEP | — | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:146 |
| `security.firewall.rules[].scan` | KEEP | — | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:149 |
| `security.firewall.rules[].servers` | KEEP | `None` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:154 |
| `security.firewall.scan_requests` | KEEP | `true` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:22 |
| `security.firewall.scan_responses` | KEEP | `true` | firewall switches and per-tool rules (OWASP ASI controls) | - | src/security/firewall/config.rs:24 |
| `security.firewall.tenant_guard` | KEEP | `see impl Default` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/config.rs:88 |
| `security.firewall.tenant_guard.arg_keys` | KEEP | `Vec::new()` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/tenant_guard.rs:68 |
| `security.firewall.tenant_guard.cross_tenant_reads` | KEEP | `CrossTenantReads::Observe` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/tenant_guard.rs:71 |
| `security.firewall.tenant_guard.enabled` | KEEP | `false` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/tenant_guard.rs:60 |
| `security.firewall.tenant_guard.max_tenants_per_window` | KEEP | `3` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/tenant_guard.rs:62 |
| `security.firewall.tenant_guard.window_secs` | KEEP | `300` | opt-in OWASP ASI06/ASI10 guards: on/off and what they cover | - | src/security/firewall/tenant_guard.rs:64 |
| `security.hardened` | KEEP | `crate::security::posture::HardenedConfig::default()` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:611 |
| `security.hardened.private_backends` | KEEP | `type default` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/posture.rs:67 |
| `security.identity_grants` | KEEP | `IdentityGrantsConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:654 |
| `security.identity_grants.enabled` | KEEP | `false` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:460 |
| `security.identity_grants.fail_on_error` | KEEP | `true` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:465 |
| `security.identity_grants.path` | KEEP | `"~/.mcp-gateway/identity-grants.yaml".to_string()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:462 |
| `security.message_signing` | KEEP | `MessageSigningConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:639 |
| `security.message_signing.enabled` | KEEP | `false` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:162 |
| `security.message_signing.key_id` | KEEP | `"default".to_string()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:177 |
| `security.message_signing.previous_secret` | KEEP | `String::new()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:169 |
| `security.message_signing.replay_window` | INTERNAL | `300` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/security.rs:175 |
| `security.message_signing.require_nonce` | KEEP | `false` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:172 |
| `security.message_signing.shared_secret` | KEEP | `String::new()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:166 |
| `security.posture` | KEEP | `crate::security::posture::SecurityPosture::default()` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:608 |
| `security.provenance_stamping` | KEEP | `false` | opt-in provenance receipts on results (ASI04) | - | src/config/features/security.rs:668 |
| `security.record_principal_key` | KEEP | `None` | new in 4.0.0 (MIK-8697): keys credential principals in records (`who.principal`, credential owners); override only: unset (default) uses a generated per-data-dir `<data dir>/record-principal.key`; set for cross-replica correlation or values that survive data-dir loss; restart-only | - | src/config/features/security.rs:580 |
| `security.remote_server_signing` | KEEP | `RemoteServerSigningConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:663 |
| `security.remote_server_signing.backends` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:27 |
| `security.remote_server_signing.backends.<name>.issued_at` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:55 |
| `security.remote_server_signing.backends.<name>.issuer` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:53 |
| `security.remote_server_signing.backends.<name>.key_id` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:57 |
| `security.remote_server_signing.backends.<name>.signature` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:59 |
| `security.remote_server_signing.backends.<name>.subject` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:51 |
| `security.remote_server_signing.require_for_remote_backends` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:23 |
| `security.remote_server_signing.trusted_keys` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:25 |
| `security.remote_server_signing.trusted_keys.<name>.algorithm` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:34 |
| `security.remote_server_signing.trusted_keys.<name>.public_key` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/security/remote_provenance.rs:36 |
| `security.response_contract` | KEEP | `ResponseContractConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:651 |
| `security.response_contract.action_mode` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:435 |
| `security.response_contract.default_max_bytes` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:437 |
| `security.response_contract.enabled` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:433 |
| `security.response_contract.fail_closed` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:440 |
| `security.response_contract.tools` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:442 |
| `security.response_contract.tools.<name>.action_mode` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:406 |
| `security.response_contract.tools.<name>.forbidden_patterns` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:404 |
| `security.response_contract.tools.<name>.max_bytes` | KEEP | `type default` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:402 |
| `security.response_inspection` | KEEP | `ResponseInspectionConfig::default()` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:648 |
| `security.response_inspection.action_mode` | KEEP | `false` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:383 |
| `security.response_inspection.enabled` | KEEP | `true` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:379 |
| `security.sanitize_input` | KEEP | `true` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:613 |
| `security.signature_chain` | KEEP | `None` | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/security.rs:674 |
| `security.signature_chain.emit` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/signature_chain.rs:46 |
| `security.signature_chain.key_id` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/signature_chain.rs:43 |
| `security.signature_chain.max_links` | REMOVE | `8` | a constant 8 every hop agrees on (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `security.signature_chain.signing_key` | KEEP | — | opt-in security control (OWASP_AGENTIC_AI_COMPLIANCE.md); behaviour unchanged | - | src/config/features/signature_chain.rs:41 |
| `security.ssrf_protection` | KEEP | `true` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:615 |
| `security.tool_policy` | KEEP | `ToolPolicyConfig::default()` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:632 |
| `security.tool_policy.allow` | KEEP | `Vec::new()` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/policy.rs:50 |
| `security.tool_policy.default_action` | KEEP | `PolicyAction::Allow` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/policy.rs:47 |
| `security.tool_policy.deny` | KEEP | `Vec::new()` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/policy.rs:53 |
| `security.tool_policy.enabled` | KEEP | `true` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/policy.rs:45 |
| `security.tool_policy.log_denied` | INTERNAL | `true` | diagnostic logging, default on | hidden key: still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/security/policy.rs:57 |
| `security.tool_policy.use_default_deny` | KEEP | `true` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/security/policy.rs:55 |
| `security.transparency_log` | KEEP | `TransparencyLogConfig::default()` | audit-log signing key the operator owns | - | src/config/features/security.rs:645 |
| `security.transparency_log.enabled` | KEEP | unset: on with auth, off without | opt-in audit when auth is off; on by default with auth, and `false` with auth fails the load (MIK-8044 P2c2, src/config/features/security.rs:127) | - | src/config/features/security.rs:37 |
| `security.transparency_log.key_id` | KEEP | `"default".to_string()` | audit-log signing key the operator owns | - | src/config/features/security.rs:41 |
| `security.transparency_log.path` | KEEP | `"~/.mcp-gateway/transparency/transparency.jsonl".to_string()` | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/config/features/security.rs:39 |
| `security.transparency_log.rotation` | KEEP | `crate::security::audit_rotation_config::RotationConfig::defa` | audit retention and disk-full policy (`on_disk_full: refuse`) are compliance choices | - | src/config/features/security.rs:48 |
| `security.transparency_log.rotation.max_segment_age_secs` | KEEP | `0` | audit retention and disk-full policy (`on_disk_full: refuse`) are compliance choices | - | src/security/audit_rotation_config.rs:37 |
| `security.transparency_log.rotation.max_segment_bytes` | KEEP | `64 * 1024 * 1024` | audit retention and disk-full policy (`on_disk_full: refuse`) are compliance choices | - | src/security/audit_rotation_config.rs:35 |
| `security.transparency_log.rotation.on_disk_full` | KEEP | `OnDiskFull::ExpireOldest` | audit retention and disk-full policy (`on_disk_full: refuse`) are compliance choices | - | src/security/audit_rotation_config.rs:41 |
| `security.transparency_log.rotation.retain_segments` | KEEP | `12` | audit retention and disk-full policy (`on_disk_full: refuse`) are compliance choices | - | src/security/audit_rotation_config.rs:39 |
| `security.transparency_log.shared_secret` | KEEP | `String::new()` | audit-log signing key the operator owns; `${VAR}`, `env:`, `file:` or a literal, 32 bytes or more and not all zero while the log is on (MIK-8365) | - | src/config/features/security.rs:46 |
| `security.trust_configured_backends` | KEEP | `true` | security posture and tool policy (SECURITY_POSTURE.md) | - | src/config/features/security.rs:630 |
| `server` | KEEP | `type default` | where the gateway listens and how clients reach it | - | src/config/mod.rs:93 |
| `server.allow_unauthenticated_network_bind` | KEEP | `false` | security opt-out or credential; must stay an explicit operator decision | - | src/config/server_config.rs:65 |
| `server.cleartext_http` | KEEP | `CleartextHttp::Refuse` | security opt-out or credential; must stay an explicit operator decision | - | src/config/server_config.rs:87 |
| `server.cluster_domain` | KEEP | `None` | security opt-out or credential; must stay an explicit operator decision | - | src/config/server_config.rs:91 |
| `server.host` | KEEP | `"127.0.0.1".to_string()` | where the gateway listens and how clients reach it | - | src/config/server_config.rs:32 |
| `server.idempotency_key` | KEEP | `IdempotencyKeyMode::Optional` | operator policy: whether clients must send an idempotency key (ADR-012) | - | src/config/server_config.rs:68 |
| `server.max_body_size` | INTERNAL | `10 * 1024 * 1024` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/server_config.rs:42 |
| `server.metrics_token` | KEEP | `None` | security opt-out or credential; must stay an explicit operator decision | - | src/config/server_config.rs:77 |
| `server.modern_protocol` | KEEP | `true` | multi-replica deployments turn it off (DEPLOYMENT.md:181); it is also the protocol rollback switch | - | src/config/server_config.rs:30 |
| `server.port` | KEEP | `39400` | where the gateway listens and how clients reach it | - | src/config/server_config.rs:34 |
| `server.protocol_revision_window` | REMOVE | `ProtocolRevisionWindow::Off` | an operator instrument, switched by the hidden `--protocol-revision-window` flag or its env var (MIK-8783) | retired: loads and warns once with the reason; `upgrade` deletes it; see upgrading.d/8783.md (tests: src/config/retired_settings_tests.rs, tests/mik_8783_*.rs) | src/config/strict_keys.rs |
| `server.public_url` | KEEP | `None` | where the gateway listens and how clients reach it | - | src/config/server_config.rs:52 |
| `server.replicas` | KEEP | `1` | declared, not observable from inside a pod | - | src/config/server_config.rs:83 |
| `server.request_timeout` | REMOVE | — | retired in 4.0; never had an effect | a load error naming the key and `mcp-gateway upgrade`, which deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see UPGRADING 39 | src/config/strict_keys.rs:48 |
| `server.shutdown_timeout` | INTERNAL | `Duration::from_secs(30)` | safety limit with a fixed default; no user story needs it | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/server_config.rs:39 |
| `server.ws_port` | REMOVE | — | retired in 4.0; never had an effect | a load error naming the key and `mcp-gateway upgrade`, which deletes it (tests/c1_unrecognised_config_keys.rs, tests/surf2_upgrade_removed_keys.rs); see UPGRADING 34 | src/config/strict_keys.rs:42 |
| `streaming` | KEEP | `type default` | turn server-push streams off behind proxies that break SSE | - | src/config/mod.rs:99 |
| `streaming.auto_subscribe` | KEEP | `Vec::new()` | operator picks backends to subscribe for notifications | - | src/config/features/streaming.rs:31 |
| `streaming.buffer_size` | INTERNAL | `DEFAULT_BUFFER_SIZE` | stream plumbing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/streaming.rs:25 |
| `streaming.enabled` | KEEP | `true` | turn server-push streams off behind proxies that break SSE | - | src/config/features/streaming.rs:23 |
| `streaming.keep_alive_interval` | INTERNAL | `Duration::from_secs(DEFAULT_KEEP_ALIVE_SECS)` | stream plumbing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/streaming.rs:28 |
| `streaming.session_reaper_interval` | INTERNAL | `Duration::from_secs(DEFAULT_SESSION_REAPER_INTERVAL_SECS)` | stream plumbing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/streaming.rs:38 |
| `streaming.session_ttl` | INTERNAL | `Duration::from_secs(DEFAULT_SESSION_TTL_SECS)` | stream plumbing with fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/streaming.rs:35 |
| `tasks` | KEEP | `type default` | trusted recovery adapters are an operator trust decision | - | src/config/mod.rs:148 |
| `tasks.default_ttl_ms` | INTERNAL | `DEFAULT_TTL_MS` | task-store capacity and cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:37 |
| `tasks.expiry_interval` | INTERNAL | `Duration::from_secs(60)` | task-store capacity and cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:55 |
| `tasks.logical_budget_bytes` | INTERNAL | `DEFAULT_LOGICAL_BUDGET_BYTES` | security bound, caller-input limit or switch an operator may rely on; undocumented | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:51 |
| `tasks.max_per_principal` | INTERNAL | `DEFAULT_MAX_PER_PRINCIPAL` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:43 |
| `tasks.max_record_bytes` | INTERNAL | `DEFAULT_MAX_RECORD_BYTES` | security bound, caller-input limit or switch an operator may rely on; undocumented | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:49 |
| `tasks.max_records` | INTERNAL | `DEFAULT_MAX_RECORDS` | task-store capacity and cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:41 |
| `tasks.max_workers` | INTERNAL | `DEFAULT_MAX_WORKERS` | task-store capacity and cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:45 |
| `tasks.poll_interval_ms` | INTERNAL | `DEFAULT_POLL_INTERVAL_MS` | task-store capacity and cadence; fixed defaults | hidden key: a set value is still read and validated, so nothing an operator set stops applying; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/tasks.rs:39 |
| `tasks.recovery_adapters` | KEEP | `Vec::new()` | trusted recovery adapters are an operator trust decision | - | src/config/features/tasks.rs:58 |
| `tasks.store_dir` | KEEP | `"~/.mcp-gateway/tasks".to_string()` | state location; deployments put it on a chosen volume (the Helm chart puts the audit log on its own persistent volume) | - | src/config/features/tasks.rs:35 |
| `undo` | KEEP | — | the way back for agent writes (ADR-033) | - | src/config/mod.rs:209 |
| `undo.acknowledge` | KEEP | `irreversible` | when a caller must confirm a call that cannot be undone | - | src/config/features/undo.rs:43 |
| `undo.enabled` | KEEP | `false` | opt-in | - | src/config/features/undo.rs:41 |
| `undo.keep_for` | KEEP | `1h` | how long a write can be undone | - | src/config/features/undo.rs:46 |
| `undo.max_records` | KEEP | `1000` | how many writes are kept | - | src/config/features/undo.rs:48 |
| `undo.read_within` | KEEP | `10s` | how long a read may hold a write up | - | src/config/features/undo.rs:54 |
| `undo.rules` | KEEP | `{}` | ways back for tools that declare none, by `server:tool` | - | src/config/features/undo.rs:57 |
| `undo.settle` | KEEP | `10s` | how long after a lost answer the write may still land | - | src/config/features/undo.rs:51 |
| `webhooks` | KEEP | `type default` | inbound webhook receiver (WEBHOOKS.md) | - | src/config/mod.rs:117 |
| `webhooks.base_path` | KEEP | `DEFAULT_BASE_PATH.to_string()` | inbound webhook receiver (WEBHOOKS.md) | - | src/config/features/webhooks.rs:21 |
| `webhooks.enabled` | KEEP | `true` | inbound webhook receiver (WEBHOOKS.md) | - | src/config/features/webhooks.rs:19 |
| `webhooks.rate_limit` | INTERNAL | `DEFAULT_RATE_LIMIT` | security or abuse bound; an operator who set it relies on it | hidden key: still read and validated, so enforcement is unchanged; left out of the reference, `init` and examples; `doctor` lists it when set | src/config/features/webhooks.rs:25 |
| `webhooks.require_signature` | KEEP | `true` | inbound webhook receiver (WEBHOOKS.md) | - | src/config/features/webhooks.rs:23 |
| `_*` | KEEP | — | operator annotation key: loads at any mapping level and is never read | - | src/config/strict_keys.rs:75 |
| `x-*` | KEEP | — | operator annotation key: loads at any mapping level and is never read | - | src/config/strict_keys.rs:75 |

## Surface: cli

| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `mcp-gateway` | KEEP | the binary | - | src/cli/mod.rs:171 |
| `mcp-gateway -h` | KEEP | short alias of `--help` | - | src/cli/mod.rs:171 |
| `mcp-gateway -V` | KEEP | short alias of `--version` | - | src/cli/mod.rs:171 |
| `mcp-gateway help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/mod.rs:171 |
| `mcp-gateway --version` | KEEP | clap-generated from the root command; prints the version | - | src/cli/mod.rs:170 |
| `mcp-gateway --help` | KEEP | clap-generated from the root command; prints usage | - | src/cli/mod.rs:171 |
| `mcp-gateway --config` | KEEP | where the config is and how to listen and log (env MCP_GATEWAY_CONFIG, global) | - | src/cli/mod.rs:173 |
| `mcp-gateway -c` | KEEP | short alias of `--config` | - | src/cli/mod.rs:174 |
| `mcp-gateway --host` | INTERNAL | config server.host is the one route; env overlay stays | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/mod.rs:182 |
| `mcp-gateway --log-format` | INTERNAL | env MCP_GATEWAY_LOG_FORMAT is the documented route | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/mod.rs:195 |
| `mcp-gateway --log-level` | KEEP | where the config is and how to listen and log (env MCP_GATEWAY_LOG_LEVEL, global) | - | src/cli/mod.rs:191 |
| `mcp-gateway --no-meta-mcp` | INTERNAL | defeats the compact surface; meta_mcp.enabled config covers it | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/mod.rs:199 |
| `mcp-gateway --protocol-revision-window` | INTERNAL | the operator's RFC-0060 U1 measurement window (`record`), hidden from `--help` (env MCP_GATEWAY_PROTOCOL_REVISION_WINDOW; MIK-8783) | replaces `server.protocol_revision_window`; see upgrading.d/8783.md | src/cli/mod.rs:209 |
| `mcp-gateway --port` | KEEP | where the config is and how to listen and log (env MCP_GATEWAY_PORT) | - | src/cli/mod.rs:165 |
| `mcp-gateway -p` | KEEP | short alias of `--port` | - | src/cli/mod.rs:178 |
| `mcp-gateway accounts` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:130 |
| `mcp-gateway accounts --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:130 |
| `mcp-gateway accounts -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:130 |
| `mcp-gateway accounts help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:130 |
| `mcp-gateway accounts init-store` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/mod.rs:237 |
| `mcp-gateway accounts init-store --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/mod.rs:237 |
| `mcp-gateway accounts init-store -h` | KEEP | short alias of `--help` | - | src/cli/mod.rs:237 |
| `mcp-gateway accounts migrate-credentials` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/mod.rs:253 |
| `mcp-gateway accounts migrate-credentials --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/mod.rs:253 |
| `mcp-gateway accounts migrate-credentials -h` | KEEP | short alias of `--help` | - | src/cli/mod.rs:253 |
| `mcp-gateway accounts migrate-credentials --descriptor-id` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/mod.rs:253 |
| `mcp-gateway accounts migrate-credentials --legacy-backend-name` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/mod.rs:253 |
| `mcp-gateway accounts migrate-credentials --legacy-issuer` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/mod.rs:253 |
| `mcp-gateway add` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:304 |
| `mcp-gateway add -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:304 |
| `mcp-gateway add --command` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --config` | REMOVE | a second `--config` with its own `gateway.yaml` default beside the global one (and its `MCP_GATEWAY_CONFIG` form) | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:304 |
| `mcp-gateway add -c` | REMOVE | short alias of `--config` | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:304 |
| `mcp-gateway add --description` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --dry-run` | KEEP | previews the change to the local config and writes nothing; refused with a gateway destination (`--local` previews the local config) | - | src/cli/command.rs:304 |
| `mcp-gateway add --env` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add -e` | KEEP | short alias of `--env` | - | src/cli/command.rs:304 |
| `mcp-gateway add --env-file` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --force` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --keep-as-text` | INTERNAL | rare escape hatch for secret detection | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/command.rs:304 |
| `mcp-gateway add --url` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway add --gateway` | KEEP | a running gateway to add the backend to, in place of the local config (env MCP_GATEWAY_URL; no `--url` alias, which is the backend's own URL) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway add --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway add --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway add --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway add --local` | INTERNAL | keeps the local config file when MCP_GATEWAY_URL is exported | `#[arg(hide = true)]`: accepted, not in help or docs | src/cli/command.rs:360 |
| `mcp-gateway add <TRAILING_COMMAND>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:304 |
| `mcp-gateway api` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:199 |
| `mcp-gateway api --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:199 |
| `mcp-gateway api -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:199 |
| `mcp-gateway api --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway api --client-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway api --client-key` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway api --data` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/api.rs:54 |
| `mcp-gateway api --if-match` | INTERNAL | scripting detail; default suffices | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/api.rs:57 |
| `mcp-gateway api --json` | KEEP | structured errors on stderr; successful responses retain native JSON or raw bytes | - | src/cli/api.rs:68 |
| `mcp-gateway api --limit` | KEEP | print this many events from the event stream, then close it and exit | - | src/cli/api.rs:61 |
| `mcp-gateway api --gateway` | KEEP | where the request goes: a running gateway's base URL (env MCP_GATEWAY_URL; order: flag, variable, the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway api --url` | KEEP | hidden alias of `--gateway` (the old spelling, kept so scripts keep working; not in help) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway api -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway api <METHOD>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/api.rs:45 |
| `mcp-gateway api <PATH>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/api.rs:49 |
| `mcp-gateway audit` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:604 |
| `mcp-gateway audit --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:604 |
| `mcp-gateway audit -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:604 |
| `mcp-gateway audit help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:604 |
| `mcp-gateway audit lookup-email` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:346 |
| `mcp-gateway audit lookup-email --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:346 |
| `mcp-gateway audit lookup-email -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:346 |
| `mcp-gateway audit lookup-email --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway audit lookup-email --client-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway audit lookup-email --client-key` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway audit lookup-email --cursor-stdin` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/audit_lookup.rs:39 |
| `mcp-gateway audit lookup-email --email-stdin` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/audit_lookup.rs:25 |
| `mcp-gateway audit lookup-email --from` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/audit_lookup.rs:48 |
| `mcp-gateway audit lookup-email --limit` | INTERNAL | paging size; fixed default | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/audit_lookup.rs:45 |
| `mcp-gateway audit lookup-email --to` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/audit_lookup.rs:51 |
| `mcp-gateway audit lookup-email --gateway` | KEEP | where the request goes: a running gateway's base URL (env MCP_GATEWAY_URL; order: flag, variable, the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway audit lookup-email --url` | KEEP | hidden alias of `--gateway` (the old spelling, kept so scripts keep working; not in help) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway audit lookup-email -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway audit show` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:353 |
| `mcp-gateway audit show --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:353 |
| `mcp-gateway audit show -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:353 |
| `mcp-gateway audit show --path` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:353 |
| `mcp-gateway audit show --session` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:353 |
| `mcp-gateway audit verify` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --anchor` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --archive` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --export` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --jwk` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway audit verify --path` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:315 |
| `mcp-gateway backends` | KEEP | administers a running gateway's backends: the web UI's backend requests | - | src/cli/command.rs:445 |
| `mcp-gateway backends --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:445 |
| `mcp-gateway backends -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:445 |
| `mcp-gateway backends help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:445 |
| `mcp-gateway backends revive` | KEEP | resets a backend's breaker and rebuilds its transport on a running gateway (POST /ui/api/backends/{name}/revive) | - | src/cli/remote_admin.rs:108 |
| `mcp-gateway backends revive <NAME>` | KEEP | the backend to revive | - | src/cli/remote_admin.rs:110 |
| `mcp-gateway backends revive --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:108 |
| `mcp-gateway backends revive -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:108 |
| `mcp-gateway backends revive --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway backends revive --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway backends revive --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway backends revive --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway backends revive --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:113 |
| `mcp-gateway backends update` | KEEP | changes a backend on a running gateway; only the fields given are sent (PATCH /ui/api/backends/{name}) | - | src/cli/remote_admin.rs:47 |
| `mcp-gateway backends update <NAME>` | KEEP | the backend to change | - | src/cli/remote_admin.rs:49 |
| `mcp-gateway backends update --command` | KEEP | the PATCH's `command` field | - | src/cli/remote_admin.rs:52 |
| `mcp-gateway backends update --url` | KEEP | the PATCH's `url` field | - | src/cli/remote_admin.rs:55 |
| `mcp-gateway backends update --description` | KEEP | the PATCH's `description` field | - | src/cli/remote_admin.rs:58 |
| `mcp-gateway backends update --enabled` | KEEP | the PATCH's `enabled` field; on and off need a value | - | src/cli/remote_admin.rs:61 |
| `mcp-gateway backends update --stop-when-idle-for-secs` | KEEP | the PATCH's idle option, named as the request field | - | src/cli/remote_admin.rs:64 |
| `mcp-gateway backends update --allowed-tools` | KEEP | the list form of `allowed_tools`, so absent, null and a list all stay reachable | - | src/cli/remote_admin.rs:72 |
| `mcp-gateway backends update --unset` | KEEP | sends a field as null (only `allowed-tools` has a null meaning) | - | src/cli/remote_admin.rs:75 |
| `mcp-gateway backends update --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:47 |
| `mcp-gateway backends update -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:47 |
| `mcp-gateway backends update --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway backends update --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway backends update --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway backends update --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway backends update --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:78 |
| `mcp-gateway backends preview` | KEEP | starts a server once on a running gateway to list its tools, before adding it (POST /ui/api/previews, describe then confirm) | - | src/cli/remote_admin.rs:87 |
| `mcp-gateway backends preview <NAME>` | KEEP | the backend to preview | - | src/cli/remote_admin.rs:89 |
| `mcp-gateway backends preview --command` | KEEP | the stdio command to start, run only inside the gateway's preview sandbox | - | src/cli/remote_admin.rs:92 |
| `mcp-gateway backends preview --url` | KEEP | the HTTP URL of the server | - | src/cli/remote_admin.rs:95 |
| `mcp-gateway backends preview --description` | KEEP | the backend's description | - | src/cli/remote_admin.rs:98 |
| `mcp-gateway backends preview --yes` | KEEP | confirms the preview without asking, after the gateway has described it | - | src/cli/remote_admin.rs:101 |
| `mcp-gateway backends preview --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:87 |
| `mcp-gateway backends preview -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:87 |
| `mcp-gateway backends preview --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway backends preview --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway backends preview --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway backends preview --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:63 |
| `mcp-gateway cap --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:63 |
| `mcp-gateway cap -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:63 |
| `mcp-gateway cap help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:63 |
| `mcp-gateway cap discover` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --config-path` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --dry-run` | KEEP | shows what --write-config would change and writes nothing | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --force` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover -f` | KEEP | short alias of `--format` | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --gateway-config` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --shadow` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap discover --write-config` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:164 |
| `mcp-gateway cap import` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import --auth-key` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import -o` | KEEP | short alias of `--output` | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import --prefix` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import -p` | KEEP | short alias of `--prefix` | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import <SPEC>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:81 |
| `mcp-gateway cap import --preview` | KEEP | gateway only: lists the tools and prints the digest, writing nothing | - | src/cli/subcommands.rs:103 |
| `mcp-gateway cap import --digest` | KEEP | gateway only: the digest `--preview` printed, sent unchanged; an import by URL needs it | - | src/cli/subcommands.rs:107 |
| `mcp-gateway cap import --file` | KEEP | gateway only: sends this spec file (`-` reads standard input) instead of a URL | - | src/cli/subcommands.rs:111 |
| `mcp-gateway cap import --select` | KEEP | gateway only: imports only the named tools | - | src/cli/subcommands.rs:115 |
| `mcp-gateway cap import --local` | INTERNAL | imports into the local directory even when MCP_GATEWAY_URL is set | hidden flag: still honoured, so a script that passes it keeps working; left out of --help | src/cli/subcommands.rs:127 |
| `mcp-gateway cap import --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap import --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap import --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap import --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap import --yes` | KEEP | gateway only: answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/subcommands.rs:119 |
| `mcp-gateway cap import-url` | KEEP | user-facing command or flag for setup, operation or capability authoring (feature discovery) | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --auth` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --cost-per-call` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --dry-run` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --max-endpoints` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:269 |
| `mcp-gateway cap import-url -o` | KEEP | short alias of `--output` | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url --prefix` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url -p` | KEEP | short alias of `--prefix` | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap import-url <URL>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:277 |
| `mcp-gateway cap install` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install --branch` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install --from-github` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install -o` | KEEP | short alias of `--output` | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install --repo` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap install <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:210 |
| `mcp-gateway cap list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:64 |
| `mcp-gateway cap list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:64 |
| `mcp-gateway cap list -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:64 |
| `mcp-gateway cap list <DIRECTORY>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:64 |
| `mcp-gateway cap list --local` | INTERNAL | lists the local directory even when MCP_GATEWAY_URL is set | hidden flag: still honoured, so a script that passes it keeps working; left out of --help | src/cli/subcommands.rs:517 |
| `mcp-gateway cap pin` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:53 |
| `mcp-gateway cap pin --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:53 |
| `mcp-gateway cap pin -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:53 |
| `mcp-gateway cap pin <FILE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:53 |
| `mcp-gateway cap registry-list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:257 |
| `mcp-gateway cap registry-list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:257 |
| `mcp-gateway cap registry-list -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:257 |
| `mcp-gateway cap registry-list --capabilities` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:257 |
| `mcp-gateway cap registry-list -C` | KEEP | short alias of `--capabilities` | - | src/cli/subcommands.rs:257 |
| `mcp-gateway cap remote` | KEEP | edits a running gateway's capabilities: the web UI's capability requests | - | src/cli/subcommands.rs:25 |
| `mcp-gateway cap remote --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:25 |
| `mcp-gateway cap remote -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:25 |
| `mcp-gateway cap remote help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/subcommands.rs:25 |
| `mcp-gateway cap remote list` | KEEP | lists a running gateway's capabilities (GET /ui/api/capabilities) | - | src/cli/remote_admin.rs:200 |
| `mcp-gateway cap remote list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:200 |
| `mcp-gateway cap remote list -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:200 |
| `mcp-gateway cap remote list --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote list --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote list --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote list --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap remote show` | KEEP | prints one capability and its revision (GET /ui/api/capabilities/{name}) | - | src/cli/remote_admin.rs:207 |
| `mcp-gateway cap remote show <NAME>` | KEEP | the capability to show | - | src/cli/remote_admin.rs:209 |
| `mcp-gateway cap remote show --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:207 |
| `mcp-gateway cap remote show -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:207 |
| `mcp-gateway cap remote show --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote show --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote show --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote show --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap remote create` | KEEP | creates a capability from YAML (POST /ui/api/capabilities with {name,yaml}) | - | src/cli/remote_admin.rs:216 |
| `mcp-gateway cap remote create <NAME>` | KEEP | the capability to create | - | src/cli/remote_admin.rs:218 |
| `mcp-gateway cap remote create --file` | KEEP | the YAML to send; `-` reads standard input | - | src/cli/remote_admin.rs:223 |
| `mcp-gateway cap remote create --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:216 |
| `mcp-gateway cap remote create -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:216 |
| `mcp-gateway cap remote create --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote create --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote create --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote create --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap remote create --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:226 |
| `mcp-gateway cap remote update` | KEEP | replaces a capability's YAML against a revision (PUT /ui/api/capabilities/{name} with If-Match) | - | src/cli/remote_admin.rs:235 |
| `mcp-gateway cap remote update <NAME>` | KEEP | the capability to replace | - | src/cli/remote_admin.rs:235 |
| `mcp-gateway cap remote update --file` | KEEP | the YAML to send; `-` reads standard input | - | src/cli/remote_admin.rs:240 |
| `mcp-gateway cap remote update --if-match` | KEEP | the revision `cap remote show` printed, sent as given; never fetched by the command | - | src/cli/remote_admin.rs:243 |
| `mcp-gateway cap remote update --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:235 |
| `mcp-gateway cap remote update -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:235 |
| `mcp-gateway cap remote update --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote update --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote update --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote update --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap remote update --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:246 |
| `mcp-gateway cap remote remove` | KEEP | deletes a capability against a revision (DELETE /ui/api/capabilities/{name} with If-Match) | - | src/cli/remote_admin.rs:253 |
| `mcp-gateway cap remote remove <NAME>` | KEEP | the capability to remove | - | src/cli/remote_admin.rs:255 |
| `mcp-gateway cap remote remove --if-match` | KEEP | the revision `cap remote show` printed, sent as given; never fetched by the command | - | src/cli/remote_admin.rs:260 |
| `mcp-gateway cap remote remove --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:253 |
| `mcp-gateway cap remote remove -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:253 |
| `mcp-gateway cap remote remove --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote remove --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote remove --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote remove --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap remote remove --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:263 |
| `mcp-gateway cap remote validate` | KEEP | checks YAML on a running gateway without saving (POST /ui/api/capabilities/{name}/validate) | - | src/cli/remote_admin.rs:272 |
| `mcp-gateway cap remote validate <NAME>` | KEEP | the capability the YAML is for | - | src/cli/remote_admin.rs:272 |
| `mcp-gateway cap remote validate --file` | KEEP | the YAML to check; `-` reads standard input | - | src/cli/remote_admin.rs:277 |
| `mcp-gateway cap remote validate --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:272 |
| `mcp-gateway cap remote validate -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:272 |
| `mcp-gateway cap remote validate --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway cap remote validate --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway cap remote validate --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway cap remote validate --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway cap search` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:239 |
| `mcp-gateway cap search --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:239 |
| `mcp-gateway cap search -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:239 |
| `mcp-gateway cap search --capabilities` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:231 |
| `mcp-gateway cap search -C` | KEEP | short alias of `--capabilities` | - | src/cli/subcommands.rs:239 |
| `mcp-gateway cap search <QUERY>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:239 |
| `mcp-gateway cap test` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap test --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap test -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap test --args` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap test -a` | KEEP | short alias of `--args` | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap test <FILE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:135 |
| `mcp-gateway cap validate` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:32 |
| `mcp-gateway cap validate --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:32 |
| `mcp-gateway cap validate -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:32 |
| `mcp-gateway cap validate <FILE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:32 |
| `mcp-gateway cap validate --local` | INTERNAL | validates the local file even when MCP_GATEWAY_URL is set | hidden flag: still honoured, so a script that passes it keeps working; left out of --help | src/cli/subcommands.rs:506 |
| `mcp-gateway config` | KEEP | shows or reloads a running gateway's config | - | src/cli/command.rs:463 |
| `mcp-gateway config --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:463 |
| `mcp-gateway config -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:463 |
| `mcp-gateway config help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:463 |
| `mcp-gateway config reload` | KEEP | reloads a running gateway's config from its file (POST /ui/api/reload) | - | src/cli/remote_admin.rs:184 |
| `mcp-gateway config reload --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:184 |
| `mcp-gateway config reload -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:184 |
| `mcp-gateway config reload --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway config reload --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway config reload --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway config reload --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway config reload --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:187 |
| `mcp-gateway config show` | KEEP | prints a running gateway's sanitized config snapshot, not gateway.yaml text (GET /ui/api/config) | - | src/cli/remote_admin.rs:177 |
| `mcp-gateway config show --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:177 |
| `mcp-gateway config show -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:177 |
| `mcp-gateway config show --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway config show --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway config show --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway config show --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway dashboard-link` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:192 |
| `mcp-gateway dashboard-link --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:192 |
| `mcp-gateway dashboard-link -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:192 |
| `mcp-gateway dashboard-link --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway dashboard-link --client-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway dashboard-link --client-key` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway dashboard-link --gateway` | KEEP | where the request goes: a running gateway's base URL (env MCP_GATEWAY_URL; order: flag, variable, the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway dashboard-link --url` | KEEP | hidden alias of `--gateway` (the old spelling, kept so scripts keep working; not in help) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway dashboard-link -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway discovery` | KEEP | lists and adopts servers a running gateway found on its host | - | src/cli/command.rs:459 |
| `mcp-gateway discovery --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:459 |
| `mcp-gateway discovery -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:459 |
| `mcp-gateway discovery help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:459 |
| `mcp-gateway discovery adopt` | KEEP | makes one find a disabled backend at the listing's revision (POST /ui/api/discovery/adopt) | - | src/cli/remote_admin.rs:154 |
| `mcp-gateway discovery adopt <FIND_ID>` | KEEP | the find, as the listing printed it | - | src/cli/remote_admin.rs:156 |
| `mcp-gateway discovery adopt --revision` | KEEP | the listing's revision, sent unchanged | - | src/cli/remote_admin.rs:162 |
| `mcp-gateway discovery adopt --source` | KEEP | where the finds come from; only `gateway` today | - | src/cli/remote_admin.rs:159 |
| `mcp-gateway discovery adopt --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:154 |
| `mcp-gateway discovery adopt -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:154 |
| `mcp-gateway discovery adopt --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway discovery adopt --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway discovery adopt --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway discovery adopt --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway discovery adopt --yes` | KEEP | answers the question a change to the saved login's gateway asks; a script has no terminal to answer it | - | src/cli/remote_admin.rs:165 |
| `mcp-gateway discovery list` | KEEP | lists a running gateway's finds (GET /ui/api/discovery) | - | src/cli/remote_admin.rs:139 |
| `mcp-gateway discovery list --source` | KEEP | where the finds come from; only `gateway` today | - | src/cli/remote_admin.rs:142 |
| `mcp-gateway discovery list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:139 |
| `mcp-gateway discovery list -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:139 |
| `mcp-gateway discovery list --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway discovery list --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway discovery list --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway discovery list --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway discovery list --yes` | KEEP | answers the question a change to the saved login's gateway asks (the listing's scan starts a process); a script has no terminal to answer it | - | src/cli/remote_admin.rs:145 |
| `mcp-gateway doctor` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:499 |
| `mcp-gateway doctor -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --config` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:485 |
| `mcp-gateway doctor -c` | KEEP | short alias of `--config` | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --fix` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:499 |
| `mcp-gateway doctor -f` | KEEP | short alias of `--format` | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --no-registry-check` | KEEP | skips doctor's npm deprecation lookup, for hosts that must not contact registry.npmjs.org (MIK-8512); env `MCP_GATEWAY_DOCTOR_NO_REGISTRY_CHECK` | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --shadow` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:485 |
| `mcp-gateway doctor --shadow-format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --show-stderr` | KEEP | diagnose a stdio backend that dies at start | - | src/cli/command.rs:499 |
| `mcp-gateway doctor --start-stdio` | KEEP | diagnose a stdio backend that dies at start | - | src/cli/command.rs:499 |
| `mcp-gateway auth` | KEEP | checks the key the CLI sends against a running gateway | - | src/cli/command.rs:618 |
| `mcp-gateway auth --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:618 |
| `mcp-gateway auth -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:618 |
| `mcp-gateway auth help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:618 |
| `mcp-gateway auth status` | KEEP | accepted, rejected or unchecked: the gateway's verdict on the key, its source and a masked key | - | src/cli/auth.rs:12 |
| `mcp-gateway auth status --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/auth.rs:12 |
| `mcp-gateway auth status -h` | KEEP | short alias of `--help` | - | src/cli/auth.rs:12 |
| `mcp-gateway auth status --ca-cert` | KEEP | the CA the probe trusts (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway auth status --client-cert` | KEEP | the client certificate the probe presents (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway auth status --client-key` | KEEP | the key of `--client-cert` (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway auth status --gateway` | KEEP | the gateway to probe, as a base URL (env MCP_GATEWAY_URL; then the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway auth status --url` | KEEP | hidden alias of `--gateway` | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway auth status -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway auth status --json` | KEEP | the verdict as one JSON document; a refusal before the probe as the shared JSON error | - | src/cli/auth.rs:28 |
| `mcp-gateway events` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:195 |
| `mcp-gateway events --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:195 |
| `mcp-gateway events -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:195 |
| `mcp-gateway events help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:195 |
| `mcp-gateway events dead-letters` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/events.rs:20 |
| `mcp-gateway events dead-letters --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/events.rs:20 |
| `mcp-gateway events dead-letters -h` | KEEP | short alias of `--help` | - | src/cli/events.rs:20 |
| `mcp-gateway events dead-letters --all` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/events.rs:43 |
| `mcp-gateway events dead-letters --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway events dead-letters --client-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway events dead-letters --client-key` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway events dead-letters --reason` | INTERNAL | filters beyond list/replay/discard need | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/events.rs:49 |
| `mcp-gateway events dead-letters --subscription` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/events.rs:46 |
| `mcp-gateway events dead-letters --gateway` | KEEP | where the request goes: a running gateway's base URL (env MCP_GATEWAY_URL; order: flag, variable, the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway events dead-letters --url` | KEEP | hidden alias of `--gateway` (the old spelling, kept so scripts keep working; not in help) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway events dead-letters -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway events dead-letters <ACTION>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/events.rs:38 |
| `mcp-gateway events dead-letters <ID>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/events.rs:40 |
| `mcp-gateway get` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:424 |
| `mcp-gateway get --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:424 |
| `mcp-gateway get -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:424 |
| `mcp-gateway get --config` | REMOVE | a second `--config` with its own `gateway.yaml` default beside the global one (and its `MCP_GATEWAY_CONFIG` form) | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:424 |
| `mcp-gateway get -c` | REMOVE | short alias of `--config` | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:424 |
| `mcp-gateway get <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:424 |
| `mcp-gateway get --gateway` | KEEP | refused: `get` reads the local config file only (exit 2 before any read) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway get --client-cert` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway get --client-key` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway get --ca-cert` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway get --local` | INTERNAL | keeps the local config file when MCP_GATEWAY_URL is exported | `#[arg(hide = true)]`: accepted, not in help or docs | src/cli/command.rs:423 |
| `mcp-gateway hash-key` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:139 |
| `mcp-gateway hash-key --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:139 |
| `mcp-gateway hash-key -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:139 |
| `mcp-gateway hash-key --verify` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:139 |
| `mcp-gateway identity` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:122 |
| `mcp-gateway identity --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:122 |
| `mcp-gateway identity -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:122 |
| `mcp-gateway identity help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:122 |
| `mcp-gateway identity grants` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:20 |
| `mcp-gateway identity grants --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/identity.rs:20 |
| `mcp-gateway identity grants -h` | KEEP | short alias of `--help` | - | src/cli/identity.rs:20 |
| `mcp-gateway identity grants help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/identity.rs:20 |
| `mcp-gateway identity grants grant` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant -h` | KEEP | short alias of `--help` | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --agent` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --any-agent` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --capability` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --expires-at` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --file` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant -f` | KEEP | short alias of `--format` | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --grant-id` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --owner` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --owner-label` | INTERNAL | free-text metadata; default blank | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --provenance` | INTERNAL | free-text metadata; defaults to the command name | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --reason` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --replace` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --scope` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --subject` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --subject-label` | INTERNAL | free-text metadata; default blank | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --tool` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:51 |
| `mcp-gateway identity grants grant --ttl-seconds` | INTERNAL | overlaps --expires-at | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/identity.rs:51 |
| `mcp-gateway identity grants list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list -h` | KEEP | short alias of `--help` | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list --active-only` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list --file` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants list -f` | KEEP | short alias of `--format` | - | src/cli/identity.rs:32 |
| `mcp-gateway identity grants revoke` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke -h` | KEEP | short alias of `--help` | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke --file` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke -f` | KEEP | short alias of `--format` | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke --grant-id` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/identity.rs:129 |
| `mcp-gateway identity grants revoke --revoked-at` | AUTO | use current time | `#[arg(hide = true)]`: still accepted; unset uses the current time (src/commands/identity.rs:203); no UPGRADING item: the flag and its default behave as before | src/cli/identity.rs:129 |
| `mcp-gateway import` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:71 |
| `mcp-gateway import --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:71 |
| `mcp-gateway import -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:71 |
| `mcp-gateway import help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:71 |
| `mcp-gateway import apply` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --context-integrity-profile` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:337 |
| `mcp-gateway import apply --force` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply -f` | KEEP | short alias of `--format` | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --kind` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply -o` | KEEP | short alias of `--output` | - | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply --source-name` | AUTO | derive from file name | `#[arg(hide = true)]`: still accepted; unset derives the name from the file name (src/commands/protocol_import.rs:122); no UPGRADING item: the flag and its default behave as before | src/cli/subcommands.rs:345 |
| `mcp-gateway import apply <FILE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:337 |
| `mcp-gateway import preview` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview -h` | KEEP | short alias of `--help` | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview --context-integrity-profile` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview -f` | KEEP | short alias of `--format` | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview --kind` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview --source-name` | AUTO | derive from file name | `#[arg(hide = true)]`: still accepted; unset derives the name from the file name (src/commands/protocol_import.rs:122); no UPGRADING item: the flag and its default behave as before | src/cli/subcommands.rs:318 |
| `mcp-gateway import preview <FILE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands.rs:318 |
| `mcp-gateway init` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:156 |
| `mcp-gateway init --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:156 |
| `mcp-gateway init -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:156 |
| `mcp-gateway init --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:156 |
| `mcp-gateway init -o` | KEEP | short alias of `--output` | - | src/cli/command.rs:156 |
| `mcp-gateway init --profile` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:156 |
| `mcp-gateway init --with-examples` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:156 |
| `mcp-gateway kubernetes` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/command.rs:80 |
| `mcp-gateway kubernetes --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/command.rs:80 |
| `mcp-gateway kubernetes -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/command.rs:80 |
| `mcp-gateway kubernetes help` | INTERNAL | clap-generated: prints a subcommand's usage | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/command.rs:80 |
| `mcp-gateway kubernetes apply-plan` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan --approve-apply` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan --execute` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan --format` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan --namespace` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan -n` | INTERNAL | short alias of `--namespace` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes apply-plan <RESOURCES>` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:473 |
| `mcp-gateway kubernetes controller` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller --cycles` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller --format` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:433 |
| `mcp-gateway kubernetes controller -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:433 |
| `mcp-gateway kubernetes controller --interval-seconds` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller --namespace` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller -n` | INTERNAL | short alias of `--namespace` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller --watch` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes controller <RESOURCES>` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:441 |
| `mcp-gateway kubernetes plan` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan --format` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan --namespace` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan -n` | INTERNAL | short alias of `--namespace` | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway kubernetes plan <RESOURCES>` | INTERNAL | enterprise-alpha controller | `#[command(hide = true)]`: still runs; the DEPLOYMENT.md section moves to deploy/kubernetes/enterprise-alpha/README.md (P6) | src/cli/subcommands.rs:422 |
| `mcp-gateway list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:404 |
| `mcp-gateway list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:404 |
| `mcp-gateway list -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:404 |
| `mcp-gateway list --available` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:404 |
| `mcp-gateway list --config` | REMOVE | a second `--config` with its own `gateway.yaml` default beside the global one (and its `MCP_GATEWAY_CONFIG` form) | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:390 |
| `mcp-gateway list -c` | REMOVE | short alias of `--config` | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:404 |
| `mcp-gateway list --json` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:404 |
| `mcp-gateway list --gateway` | KEEP | with `--available`, the gateway's library; without it, refused (exit 2 before any read) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway list --client-cert` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway list --client-key` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway list --ca-cert` | KEEP | the shared TLS flags ride with `--gateway` (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway list --local` | INTERNAL | keeps the listing local when MCP_GATEWAY_URL is exported: the local config file, or with `--available` the built-in server library | `#[arg(hide = true)]`: accepted, not in help or docs | src/cli/command.rs:402 |
| `mcp-gateway migrate` | KEEP | moves servers, rules, people and limits over from another MCP gateway | - | src/cli/migrate.rs |
| `mcp-gateway migrate --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/migrate.rs |
| `mcp-gateway migrate -h` | KEEP | short alias of `--help` | - | src/cli/migrate.rs |
| `mcp-gateway migrate <FROM>` | KEEP | the gateway to move from | - | src/cli/migrate.rs |
| `mcp-gateway migrate <PATH>` | KEEP | its files or folders, only read | - | src/cli/migrate.rs |
| `mcp-gateway migrate --dotenv` | KEEP | the variables the old gateway reads | - | src/cli/migrate.rs |
| `mcp-gateway migrate --issuer` | KEEP | the identity provider of people known by address or group | - | src/cli/migrate.rs |
| `mcp-gateway migrate --audience` | KEEP | the audience of that provider's tokens | - | src/cli/migrate.rs |
| `mcp-gateway migrate --existing-keys-too` | KEEP | consent for keys that reach every server to reach the moved ones | - | src/cli/migrate.rs |
| `mcp-gateway migrate --dry-run` | KEEP | previews the change and writes nothing | - | src/cli/migrate.rs |
| `mcp-gateway migrate --yes` | KEEP | writes without asking | - | src/cli/migrate.rs |
| `mcp-gateway migrate --undo` | KEEP | puts the config back as it was before the last move | - | src/cli/migrate.rs |
| `mcp-gateway migrate --compare` | KEEP | asks the old gateway and this one the same read-only questions | - | src/cli/migrate.rs |
| `mcp-gateway migrate --with` | KEEP | with `--compare`, the address of this gateway | - | src/cli/migrate.rs |
| `mcp-gateway migrate --as` | KEEP | with `--compare`, whom to ask as | - | src/cli/migrate.rs |
| `mcp-gateway migrate --format` | KEEP | table, plain or JSON | - | src/cli/migrate.rs |
| `mcp-gateway migrate -f` | KEEP | short alias of `--format` | - | src/cli/migrate.rs |
| `mcp-gateway login` | KEEP | saves a key the user already has, once the gateway accepts it | - | src/cli/command.rs:628 |
| `mcp-gateway login --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:628 |
| `mcp-gateway login -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:628 |
| `mcp-gateway login --gateway` | KEEP | the gateway the key is for, as a base URL (env MCP_GATEWAY_URL; never the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway login --url` | KEEP | hidden alias of `--gateway` | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway login -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway login --with-token` | KEEP | read the key from standard input; required in 4.0.0 so a later browser login can become the default without changing this call | - | src/cli/login.rs:17 |
| `mcp-gateway login --ca-cert` | KEEP | the CA the probe trusts (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway login --client-cert` | KEEP | the client certificate the probe presents (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway login --client-key` | KEEP | the key of `--client-cert` (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway logout` | KEEP | removes the saved login from this machine: the stored key, then its profile; sends nothing to any gateway | - | src/cli/command.rs:622 |
| `mcp-gateway logout --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:622 |
| `mcp-gateway logout -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:622 |
| `mcp-gateway provenance` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:114 |
| `mcp-gateway provenance --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:114 |
| `mcp-gateway provenance -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:114 |
| `mcp-gateway provenance help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:114 |
| `mcp-gateway provenance public-key` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:375 |
| `mcp-gateway provenance public-key --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:375 |
| `mcp-gateway provenance public-key -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:375 |
| `mcp-gateway provenance verify` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify --accept-unbound` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify --result` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify --signature-only` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify --trust` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway provenance verify <RECEIPT>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:382 |
| `mcp-gateway ranking` | INTERNAL | offline evaluation of the adaptive ranker; developer tooling | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:89 |
| `mcp-gateway ranking --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:89 |
| `mcp-gateway ranking -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:89 |
| `mcp-gateway ranking help` | INTERNAL | clap-generated: prints a subcommand's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:89 |
| `mcp-gateway ranking eval` | INTERNAL | offline evaluation of the adaptive ranker; developer tooling | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway ranking eval --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway ranking eval -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway ranking eval --format` | INTERNAL | offline evaluation of the adaptive ranker; developer tooling | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway ranking eval -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway ranking eval <FILE>` | INTERNAL | offline evaluation of the adaptive ranker; developer tooling | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands.rs:388 |
| `mcp-gateway registry` | KEEP | searches a running gateway's server library | - | src/cli/command.rs:452 |
| `mcp-gateway registry --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:452 |
| `mcp-gateway registry -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:452 |
| `mcp-gateway registry help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:452 |
| `mcp-gateway registry search` | KEEP | searches a running gateway's server library (GET /ui/api/registry/search) | - | src/cli/remote_admin.rs:125 |
| `mcp-gateway registry search <QUERY>` | KEEP | the keyword, matched against name, description and category | - | src/cli/remote_admin.rs:127 |
| `mcp-gateway registry search --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:125 |
| `mcp-gateway registry search -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:125 |
| `mcp-gateway registry search --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway registry search --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway registry search --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway registry search --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway remove` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:368 |
| `mcp-gateway remove --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:368 |
| `mcp-gateway remove -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:368 |
| `mcp-gateway remove --config` | REMOVE | a second `--config` with its own `gateway.yaml` default beside the global one (and its `MCP_GATEWAY_CONFIG` form) | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:368 |
| `mcp-gateway remove -c` | REMOVE | short alias of `--config` | deduplicated: the global `--config` is `global = true`, so `<command> --config <path>` keeps parsing; only the subcommand's own `gateway.yaml` default goes; see upgrading.d/3755.md | src/cli/command.rs:368 |
| `mcp-gateway remove --dry-run` | KEEP | previews the removal from the local config, asks nothing and writes nothing; refused with a gateway destination (`--local` previews the local config) | - | src/cli/command.rs:368 |
| `mcp-gateway remove --force` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:368 |
| `mcp-gateway remove --yes` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:368 |
| `mcp-gateway remove <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:368 |
| `mcp-gateway remove --gateway` | KEEP | a running gateway to remove the backend from, in place of the local config (env MCP_GATEWAY_URL) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway remove --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway remove --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway remove --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway remove --local` | INTERNAL | keeps the local config file when MCP_GATEWAY_URL is exported | `#[arg(hide = true)]`: accepted, not in help or docs | src/cli/command.rs:396 |
| `mcp-gateway runtime` | INTERNAL | sandbox substrate compiler behind the non-default `runtime-substrate` feature (feature runtime-substrate) | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:614 |
| `mcp-gateway runtime --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:614 |
| `mcp-gateway runtime -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:614 |
| `mcp-gateway runtime help` | INTERNAL | clap-generated: prints a subcommand's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:614 |
| `mcp-gateway runtime compile` | INTERNAL | sandbox substrate compiler behind the non-default `runtime-substrate` feature | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/mod.rs:286 |
| `mcp-gateway runtime compile --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/mod.rs:286 |
| `mcp-gateway runtime compile -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/mod.rs:286 |
| `mcp-gateway runtime compile --both` | INTERNAL | sandbox substrate compiler behind the non-default `runtime-substrate` feature | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/mod.rs:286 |
| `mcp-gateway runtime compile <DESCRIPTOR>` | INTERNAL | sandbox substrate compiler behind the non-default `runtime-substrate` feature | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/mod.rs:273 |
| `mcp-gateway serve` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:42 |
| `mcp-gateway serve --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:42 |
| `mcp-gateway serve -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:42 |
| `mcp-gateway serve --stdio` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:42 |
| `mcp-gateway setup` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:269 |
| `mcp-gateway setup --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:269 |
| `mcp-gateway setup -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:269 |
| `mcp-gateway setup help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:269 |
| `mcp-gateway setup export` | KEEP | user-facing command or flag for setup, operation or capability authoring (feature config-export) | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export -h` | KEEP | short alias of `--help` | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --config` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export -c` | KEEP | short alias of `--config` | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --dry-run` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --mode` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup export -m` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup export --name` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup export -n` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup export --rollback` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --target` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export -t` | KEEP | short alias of `--target` | - | src/cli/setup.rs:69 |
| `mcp-gateway setup export --watch` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup export -w` | INTERNAL | client-config tuning; sane defaults per target | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/setup.rs:69 |
| `mcp-gateway setup wizard` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard -h` | KEEP | short alias of `--help` | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --configure-client` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --dry-run` | KEEP | shows the change and writes nothing | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --force` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard -o` | KEEP | short alias of `--output` | - | src/cli/setup.rs:25 |
| `mcp-gateway setup wizard --yes` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/setup.rs:25 |
| `mcp-gateway skills` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:257 |
| `mcp-gateway skills --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:257 |
| `mcp-gateway skills -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:257 |
| `mcp-gateway skills help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:257 |
| `mcp-gateway skills generate` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --capabilities` | AUTO | defaults to `./capabilities` and ignores the config; derive from `capabilities.directories` of the loaded config (env MCP_GATEWAY_CAPABILITIES) | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`skills_generate_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/skills.rs:50 |
| `mcp-gateway skills generate -C` | AUTO | short alias of `--capabilities` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`skills_generate_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --category` | INTERNAL | filters with sane defaults | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --dry-run` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --install` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --out-dir` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:50 |
| `mcp-gateway skills generate --server` | INTERNAL | filters with sane defaults | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/skills.rs:50 |
| `mcp-gateway skills import` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:92 |
| `mcp-gateway skills import --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:92 |
| `mcp-gateway skills import -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:92 |
| `mcp-gateway skills import --registry` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_SKILLS_REGISTRY) | - | src/cli/skills.rs:92 |
| `mcp-gateway skills import <SOURCE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:92 |
| `mcp-gateway skills list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:107 |
| `mcp-gateway skills list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:107 |
| `mcp-gateway skills list -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:107 |
| `mcp-gateway skills list --registry` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_SKILLS_REGISTRY) | - | src/cli/skills.rs:107 |
| `mcp-gateway skills remove` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:157 |
| `mcp-gateway skills remove --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:157 |
| `mcp-gateway skills remove -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:157 |
| `mcp-gateway skills remove --registry` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_SKILLS_REGISTRY) | - | src/cli/skills.rs:157 |
| `mcp-gateway skills remove --yes` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:157 |
| `mcp-gateway skills remove <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:157 |
| `mcp-gateway skills search` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:121 |
| `mcp-gateway skills search --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:121 |
| `mcp-gateway skills search -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:121 |
| `mcp-gateway skills search --registry` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_SKILLS_REGISTRY) | - | src/cli/skills.rs:121 |
| `mcp-gateway skills search <QUERY>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:121 |
| `mcp-gateway skills show` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:139 |
| `mcp-gateway skills show --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/skills.rs:139 |
| `mcp-gateway skills show -h` | KEEP | short alias of `--help` | - | src/cli/skills.rs:139 |
| `mcp-gateway skills show --registry` | KEEP | user-facing command or flag for setup, operation or capability authoring (env MCP_GATEWAY_SKILLS_REGISTRY) | - | src/cli/skills.rs:139 |
| `mcp-gateway skills show <NAME>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/skills.rs:139 |
| `mcp-gateway stats` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:177 |
| `mcp-gateway stats --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:177 |
| `mcp-gateway stats -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:177 |
| `mcp-gateway stats --gateway` | KEEP | where the request goes: a running gateway's base URL (env MCP_GATEWAY_URL; order: flag, variable, the address in --config) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway stats --url` | KEEP | hidden alias of `--gateway` (the old spelling, kept so scripts keep working; not in help) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway stats -u` | KEEP | short alias of `--gateway` (hidden) | - | src/cli/dashboard_link.rs:25 |
| `mcp-gateway tls` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:97 |
| `mcp-gateway tls --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:97 |
| `mcp-gateway tls -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:97 |
| `mcp-gateway tls help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:97 |
| `mcp-gateway tls init-ca` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca --cn` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca --out` | KEEP | older spelling of `--output`, kept so existing scripts work; not shown in `--help` | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca -o` | KEEP | short alias of `--output` | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls init-ca --validity-days` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:214 |
| `mcp-gateway tls issue-client` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --ca-key` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --cn` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --ou` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --out` | KEEP | older spelling of `--output`, kept so existing scripts work; not shown in `--help` | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client -o` | KEEP | short alias of `--output` | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --spiffe-uri` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-client --validity-days` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:272 |
| `mcp-gateway tls issue-server` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server -h` | KEEP | short alias of `--help` | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --ca-cert` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --ca-key` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --cn` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --out` | KEEP | older spelling of `--output`, kept so existing scripts work; not shown in `--help` | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --output` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server -o` | KEEP | short alias of `--output` | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --san-dns` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tls issue-server --validity-days` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/subcommands/trust.rs:237 |
| `mcp-gateway tool` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:246 |
| `mcp-gateway tool --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:246 |
| `mcp-gateway tool -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:246 |
| `mcp-gateway tool help` | KEEP | clap-generated: prints a subcommand's usage | - | src/cli/command.rs:246 |
| `mcp-gateway tool completions` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:111 |
| `mcp-gateway tool completions --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/tool.rs:111 |
| `mcp-gateway tool completions -h` | KEEP | short alias of `--help` | - | src/cli/tool.rs:111 |
| `mcp-gateway tool completions --capabilities` | AUTO | defaults to `./capabilities` and ignores the config; derive from `capabilities.directories` of the loaded config (env MCP_GATEWAY_CAPABILITIES) | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_completions_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:111 |
| `mcp-gateway tool completions -C` | AUTO | short alias of `--capabilities` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_completions_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:111 |
| `mcp-gateway tool completions <SHELL>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:111 |
| `mcp-gateway tool inspect` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect -h` | KEEP | short alias of `--help` | - | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect --capabilities` | AUTO | defaults to `./capabilities` and ignores the config; derive from `capabilities.directories` of the loaded config (env MCP_GATEWAY_CAPABILITIES) | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_inspect_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect -C` | AUTO | short alias of `--capabilities` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_inspect_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect -f` | KEEP | short alias of `--format` | - | src/cli/tool.rs:81 |
| `mcp-gateway tool inspect <TOOL>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:81 |
| `mcp-gateway tool invoke` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke -h` | KEEP | short alias of `--help` | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke --args` | INTERNAL | overlaps <KEY=VALUE> | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke -a` | INTERNAL | overlaps <KEY=VALUE> | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke --capabilities` | AUTO | defaults to `./capabilities` and ignores the config; derive from `capabilities.directories` of the loaded config (env MCP_GATEWAY_CAPABILITIES) | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_invoke_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke -C` | AUTO | short alias of `--capabilities` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_invoke_reads_the_configured_directories`; the -C/env override, shared across commands: `flag_and_env_override_the_config`, exercised on `tool list`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke -f` | KEEP | short alias of `--format` | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke <KEY=VALUE>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:27 |
| `mcp-gateway tool invoke <TOOL>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:27 |
| `mcp-gateway tool list` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:63 |
| `mcp-gateway tool list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/tool.rs:63 |
| `mcp-gateway tool list -h` | KEEP | short alias of `--help` | - | src/cli/tool.rs:63 |
| `mcp-gateway tool list --capabilities` | AUTO | defaults to `./capabilities` and ignores the config; derive from `capabilities.directories` of the loaded config (env MCP_GATEWAY_CAPABILITIES) | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_list_reads_the_configured_directories`, `flag_and_env_override_the_config`, `no_config_keeps_the_local_capabilities_directory`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:63 |
| `mcp-gateway tool list -C` | AUTO | short alias of `--capabilities` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`tool_list_reads_the_configured_directories`, `flag_and_env_override_the_config`, `no_config_keeps_the_local_capabilities_directory`)); see upgrading.d/3755.md (hidden flag) and upgrading.d/8044-4.md (derived from the config) | src/cli/tool.rs:63 |
| `mcp-gateway tool list --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/tool.rs:63 |
| `mcp-gateway tool list -f` | KEEP | short alias of `--format` | - | src/cli/tool.rs:63 |
| `mcp-gateway trust` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:106 |
| `mcp-gateway trust --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:106 |
| `mcp-gateway trust -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:106 |
| `mcp-gateway trust help` | INTERNAL | clap-generated: prints a subcommand's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/command.rs:106 |
| `mcp-gateway trust generate` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate --capabilities` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers (env MCP_GATEWAY_CAPABILITIES) | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate -C` | INTERNAL | short alias of `--capabilities` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate --format` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate --output` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust generate -o` | INTERNAL | short alias of `--output` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:21 |
| `mcp-gateway trust inspect` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect --capabilities` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers (env MCP_GATEWAY_CAPABILITIES) | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect -C` | INTERNAL | short alias of `--capabilities` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect --format` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust inspect <NAME>` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:45 |
| `mcp-gateway trust lab` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:100 |
| `mcp-gateway trust lab --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:100 |
| `mcp-gateway trust lab -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:100 |
| `mcp-gateway trust lab help` | INTERNAL | clap-generated: prints a subcommand's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:100 |
| `mcp-gateway trust lab evaluate` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --active-fixtures` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --baseline` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --baseline-id` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --baseline-registry` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --capabilities` | INTERNAL | certification lab for catalogue maintainers and CI (env MCP_GATEWAY_CAPABILITIES) | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate -C` | INTERNAL | short alias of `--capabilities` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --certification-score` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --enforce` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --execute-active-fixtures` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --format` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --minimum-score` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --runtime-image` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --runtime-provider-plan` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --update-baseline-registry` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate --write-baseline` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust lab evaluate <NAME>` | INTERNAL | certification lab for catalogue maintainers and CI | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:111 |
| `mcp-gateway trust validate` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate --help` | INTERNAL | clap-generated: prints this command's usage | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate -h` | INTERNAL | short alias of `--help` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate --capabilities` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers (env MCP_GATEWAY_CAPABILITIES) | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate -C` | INTERNAL | short alias of `--capabilities` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate --file` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate --format` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate -f` | INTERNAL | short alias of `--format` | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway trust validate --strict` | INTERNAL | TrustCard and CBOM metadata for catalogue maintainers | `#[command(hide = true)]`: still runs, gone from `--help`; UPGRADING names it | src/cli/subcommands/trust.rs:69 |
| `mcp-gateway undo` | KEEP | undoes what an agent did through a running gateway (off unless `undo.enabled`) | - | src/cli/command.rs:470 |
| `mcp-gateway undo --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:470 |
| `mcp-gateway undo -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:470 |
| `mcp-gateway undo help` | KEEP | clap-generated: prints help for a subcommand | - | src/cli/command.rs:470 |
| `mcp-gateway undo list` | KEEP | lists the writes a running gateway keeps for undo (GET /ui/api/undo) | - | src/cli/remote_admin.rs:289 |
| `mcp-gateway undo list --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:289 |
| `mcp-gateway undo list -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:289 |
| `mcp-gateway undo list --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway undo list --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway undo list --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway undo list --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway undo plan` | KEEP | checks an undo and changes nothing (POST /ui/api/undo with `dry_run`) | - | src/cli/remote_admin.rs:296 |
| `mcp-gateway undo plan --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:296 |
| `mcp-gateway undo plan -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:296 |
| `mcp-gateway undo plan --call` | KEEP | one write, by its id | - | src/cli/remote_admin.rs:329 |
| `mcp-gateway undo plan --session` | KEEP | every write of one session | - | src/cli/remote_admin.rs:332 |
| `mcp-gateway undo plan --agent` | KEEP | every write of one caller or agent | - | src/cli/remote_admin.rs:335 |
| `mcp-gateway undo plan --mine` | KEEP | every write made with the credential that asks | - | src/cli/remote_admin.rs:338 |
| `mcp-gateway undo plan --try-unproven` | KEEP | also try a way back that has never been verified | - | src/cli/remote_admin.rs:341 |
| `mcp-gateway undo plan --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway undo plan --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway undo plan --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway undo plan --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway undo run` | KEEP | undoes one call, one session or what one agent did (POST /ui/api/undo) | - | src/cli/remote_admin.rs:308 |
| `mcp-gateway undo run --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/remote_admin.rs:308 |
| `mcp-gateway undo run -h` | KEEP | short alias of `--help` | - | src/cli/remote_admin.rs:308 |
| `mcp-gateway undo run --call` | KEEP | one write, by its id | - | src/cli/remote_admin.rs:329 |
| `mcp-gateway undo run --session` | KEEP | every write of one session | - | src/cli/remote_admin.rs:332 |
| `mcp-gateway undo run --agent` | KEEP | every write of one caller or agent | - | src/cli/remote_admin.rs:335 |
| `mcp-gateway undo run --mine` | KEEP | every write made with the credential that asks | - | src/cli/remote_admin.rs:338 |
| `mcp-gateway undo run --try-unproven` | KEEP | also try a way back that has never been verified | - | src/cli/remote_admin.rs:341 |
| `mcp-gateway undo run --leave-rest` | KEEP | undo what can be undone and leave the rest | - | src/cli/remote_admin.rs:314 |
| `mcp-gateway undo run --yes` | KEEP | answers the question asked before a change goes to the saved login's gateway | - | src/cli/remote_admin.rs:317 |
| `mcp-gateway undo run --gateway` | KEEP | the running gateway to send the request to (env MCP_GATEWAY_URL; no `--url` alias) | - | src/cli/remote_admin.rs:22 |
| `mcp-gateway undo run --client-cert` | KEEP | the shared TLS identity for an mTLS gateway (env MCP_GATEWAY_CLIENT_CERT) | - | src/cli/dashboard_link.rs:52 |
| `mcp-gateway undo run --client-key` | KEEP | path to that identity's key (env MCP_GATEWAY_CLIENT_KEY) | - | src/cli/dashboard_link.rs:55 |
| `mcp-gateway undo run --ca-cert` | KEEP | the CA the gateway's certificate must chain to (env MCP_GATEWAY_CA_CERT) | - | src/cli/dashboard_link.rs:60 |
| `mcp-gateway upgrade` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:573 |
| `mcp-gateway upgrade --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:573 |
| `mcp-gateway upgrade -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:573 |
| `mcp-gateway upgrade --data-dir` | KEEP | flag form of `MCP_GATEWAY_CONFIG_DIR` for volume-mounted deployments (env MCP_GATEWAY_CONFIG_DIR) | - | src/cli/command.rs:573 |
| `mcp-gateway upgrade --dry-run` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:573 |
| `mcp-gateway upgrade --quiet` | INTERNAL | log-level covers it | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/command.rs:573 |
| `mcp-gateway upgrade -q` | INTERNAL | log-level covers it | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/command.rs:573 |
| `mcp-gateway validate` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:210 |
| `mcp-gateway validate --help` | KEEP | clap-generated: prints this command's usage | - | src/cli/command.rs:210 |
| `mcp-gateway validate -h` | KEEP | short alias of `--help` | - | src/cli/command.rs:210 |
| `mcp-gateway validate --fix` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:210 |
| `mcp-gateway validate --format` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:210 |
| `mcp-gateway validate -f` | KEEP | short alias of `--format` | - | src/cli/command.rs:210 |
| `mcp-gateway validate --no-color` | AUTO | unset: colour follows the terminal and `NO_COLOR` | hidden flag, still honoured; see upgrading.d/3730.md | src/cli/command.rs:210 |
| `mcp-gateway validate --severity` | INTERNAL | output tuning | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/command.rs:210 |
| `mcp-gateway validate -s` | INTERNAL | output tuning | `#[arg(hide = true)]`: still accepted, gone from `--help`; UPGRADING names it | src/cli/command.rs:210 |
| `mcp-gateway validate <PATHS>` | KEEP | user-facing command or flag for setup, operation or capability authoring | - | src/cli/command.rs:210 |
| `mcp-gateway audit verify --json` | KEEP | the verdict as one JSON document, pass or fail | - | src/cli/subcommands/trust.rs:338 |
| `mcp-gateway cap list --json` | KEEP | the listing as one JSON document | - | src/cli/subcommands.rs:514 |
| `mcp-gateway cap registry-list --json` | KEEP | the index as one JSON document | - | src/cli/subcommands.rs:263 |
| `mcp-gateway cap search --json` | KEEP | the hits as one JSON document | - | src/cli/subcommands.rs:249 |
| `mcp-gateway cap test --json` | KEEP | the call's result as one JSON document | - | src/cli/subcommands.rs:147 |
| `mcp-gateway cap validate --json` | KEEP | the validated capability as one JSON document | - | src/cli/subcommands.rs:503 |
| `mcp-gateway dashboard-link --json` | KEEP | the link as one JSON document; errors as the shared JSON error | - | src/cli/dashboard_link.rs:41 |
| `mcp-gateway get --json` | KEEP | the backend as one JSON document, values hidden | - | src/cli/command.rs:431 |
| `mcp-gateway hash-key --json` | KEEP | the digest as one JSON document | - | src/cli/command.rs:148 |
| `mcp-gateway provenance verify --json` | KEEP | the verdict as one JSON document, valid or not | - | src/cli/subcommands/trust.rs:407 |
| `mcp-gateway skills list --json` | KEEP | the registry as one JSON document | - | src/cli/skills.rs:113 |
| `mcp-gateway skills search --json` | KEEP | the hits as one JSON document | - | src/cli/skills.rs:131 |
| `mcp-gateway skills show --json` | KEEP | the skill as one JSON document | - | src/cli/skills.rs:149 |
| `mcp-gateway stats --json` | KEEP | the statistics as one JSON document | - | src/cli/command.rs:187 |

## Surface: env

| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `MCP_GATEWAY_<SECTION>__<KEY>` | KEEP | env form of any KEEP config key (container deployments); follows the key's class | - | src/config/env_provider.rs:63 |
| `MCP_GATEWAY_AUTH__ENABLED` | INTERNAL | covered by the generic overlay row; one documented route | hidden variable: still read and applied; left out of the docs; UPGRADING names it | deploy/helm/mcp-gateway/templates/_helpers.tpl:170 |
| `MCP_GATEWAY_CAPABILITIES` | AUTO | env form of `-C/--capabilities`; derive from the config's `capabilities.directories` | shipped: unset reads the loaded config's `capabilities.directories`, as the gateway does; the flag and env stay hidden overrides, still honoured (tests/surf2_capability_dirs.rs (`flag_and_env_override_the_config`)); see upgrading.d/8044-4.md | src/cli/skills.rs:52 |
| `MCP_GATEWAY_CA_CERT` | KEEP | credentials for `dashboard-link` and `events dead-letters` against a remote gateway | - | src/cli/dashboard_link.rs:31 |
| `MCP_GATEWAY_CLIENT_CERT` | KEEP | credentials for `dashboard-link` and `events dead-letters` against a remote gateway | - | src/cli/dashboard_link.rs:23 |
| `MCP_GATEWAY_CLIENT_KEY` | KEEP | credentials for `dashboard-link` and `events dead-letters` against a remote gateway | - | src/cli/dashboard_link.rs:26 |
| `MCP_GATEWAY_CONFIG` | KEEP | container and service-manager form of the global flags | - | src/cli/mod.rs:158 |
| `MCP_GATEWAY_CONFIG_DIR` | KEEP | data directory for persisted state (src/gateway/server/persistence.rs:181); volume-mounted deployments set it | - | src/cli/command.rs:507 |
| `MCP_GATEWAY_CONTROL_PLANE__EXPORT__SINK_PATH` | KEEP | documented overlay spelling of the KEEP `control_plane.export.sink_path` key | - | docs/control_plane.md:132 |
| `MCP_GATEWAY_DOCTOR_NO_REGISTRY_CHECK` | INTERNAL | env twin of a diagnostic flag | hidden variable: still read and applied; left out of the docs; UPGRADING names it | src/cli/command.rs:468 |
| `MCP_GATEWAY_EVENTS__STORE_DIR` | KEEP | documented overlay spelling of the KEEP `events.store_dir` key | - | docs/EVENTS.md:21 |
| `MCP_GATEWAY_FIREWALL_SKIP_KEYS` | KEEP | security policy list (rule 1): replaces the argument keys the injection scan treats as free text, so it can widen or narrow the scan; an explicit operator decision (rule 2) | - | src/security/firewall/input_scanner.rs:85 |
| `MCP_GATEWAY_HOST` | INTERNAL | follows --host; config server.host remains | hidden variable: still read and applied; left out of the docs; UPGRADING names it | src/cli/mod.rs:166 |
| `MCP_GATEWAY_PROTOCOL_REVISION_WINDOW` | INTERNAL | the operator's RFC-0060 U1 measurement window (`record`), hidden like its flag (MIK-8783) | replaces `server.protocol_revision_window`; see upgrading.d/8783.md | src/cli/mod.rs:193 |
| `MCP_GATEWAY_KIND_CLUSTER` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | deploy/kubernetes/enterprise-alpha/scripts/kind-rollback-smoke.sh:19 |
| `MCP_GATEWAY_KIND_KEEP` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | deploy/kubernetes/enterprise-alpha/scripts/kind-rollback-smoke.sh:23 |
| `MCP_GATEWAY_KIND_NAMESPACE` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | deploy/kubernetes/enterprise-alpha/scripts/kind-rollback-smoke.sh:20 |
| `MCP_GATEWAY_LOG_FORMAT` | KEEP | container and service-manager form of the global flags | - | src/cli/mod.rs:179 |
| `MCP_GATEWAY_LOG_LEVEL` | KEEP | container and service-manager form of the global flags | - | src/cli/mod.rs:173 |
| `MCP_GATEWAY_METRICS_TOKEN` | KEEP | the env name the Helm chart renders for `server.metrics_token` when `metrics.existingSecret` is set; the binary reads it through the documented `server.metrics_token: env:MCP_GATEWAY_METRICS_TOKEN` reference (`ServerConfig::resolve_metrics_token`, src/config/server_config.rs:212); with that reference configured and the variable unset or empty, `/metrics` answers 401 | - | docs/DEPLOYMENT.md:801 |
| `MCP_GATEWAY_MUTANT` | INTERNAL | names the one mutant a mutation-proof test process switches on; read only in a build with `--cfg mutants`, never in a normal or release build | test-only | src/mutant.rs:23 |
| `MCP_GATEWAY_MUTANT_CHILD` | INTERNAL | marks the child process of the `mutant!` switch's own tests; compiled into test builds only (`cfg(test)`) | test-only | src/mutant.rs:36 |
| `MCP_GATEWAY_OFFICIAL_RELEASE` | INTERNAL | set to 1 by the release workflows at build time, exactly when the run publishes (read by scripts/dev/official-build.rs); doctor reports its runtime presence for diagnostics only; not a user setting | unset: the build is unofficial and its heartbeat reports the version with +source (a build of an unpacked .crate, with `.cargo_vcs_info.json` and no `.git`, is official without it) | src/gateway/meta_mcp/boundary_pins/heartbeat_wiring_scans.rs:20 |
| `MCP_GATEWAY_PORT` | KEEP | container and service-manager form of the global flags | - | src/cli/mod.rs:162 |
| `MCP_GATEWAY_ROLLOUT_TIMEOUT` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | deploy/kubernetes/enterprise-alpha/scripts/kind-rollback-smoke.sh:25 |
| `MCP_GATEWAY_RUNTIME_DOCKER_IMAGE` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | docs/runtime/provider_planner.md:193 |
| `MCP_GATEWAY_RUNTIME_DOCKER_RESTART_IMAGE` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | docs/runtime/provider_planner.md:194 |
| `MCP_GATEWAY_RUNTIME_DOCKER_SMOKE` | INTERNAL | variable of a repository test script, not read by the binary | test-only; docs say so | docs/runtime/provider_planner.md:185 |
| `MCP_GATEWAY_SECRETS__STORE` | INTERNAL | covered by the generic overlay row; `init` still reads it | hidden variable: still read and applied; left out of the docs; UPGRADING names it | src/cli_support/init.rs:22 |
| `MCP_GATEWAY_SERVER__ALLOW_UNAUTHENTICATED_NETWORK_BIND` | KEEP | documented overlay spelling of a KEEP `server` key | - | README.md:102 |
| `MCP_GATEWAY_SERVER__CLEARTEXT_HTTP` | KEEP | documented overlay spelling of a KEEP `server` key | - | README.md:102 |
| `MCP_GATEWAY_SERVER__HOST` | KEEP | the container form of `server.host` (the Docker example binds 0.0.0.0 with it) | - | README.md:104 |
| `MCP_GATEWAY_SERVER__PUBLIC_URL` | INTERNAL | covered by the generic overlay row | hidden variable: still read and applied; left out of the docs; UPGRADING names it | deploy/single-node/docker-compose.yaml:50 |
| `MCP_GATEWAY_SKILLS_REGISTRY` | KEEP | env form of `skills --registry` | - | src/cli/skills.rs:98 |
| `MCP_GATEWAY_TEST_CLOCK` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries | test-only | src/clock.rs:65 |
| `MCP_GATEWAY_TEST_ERA_PROBE_CAP_MS` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries | test-only | src/backend/era.rs:311 |
| `MCP_GATEWAY_TEST_HOLD_CAPABILITY_SCAN` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries | test-only | src/capability/backend/initial_scan.rs:109 |
| `MCP_GATEWAY_TEST_HOME_DIR` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries | test-only | src/home_dir.rs:23 |
| `MCP_GATEWAY_TEST_PAUSE_AT_PUBLISHED` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries | test-only | src/gateway/task_service/execution/pause_hook.rs:16 |
| `MCP_GATEWAY_TEST_SANDBOX_FAULT` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries. A key of the preview sandbox helper's plan, not an environment variable: a row plants one failure or stray descriptor that the helper's own checks must catch; the gateway never sets it | test-only | src/preview_sandbox/linux/plan.rs:71 |
| `MCP_GATEWAY_TEST_TRUST_CA` | INTERNAL | test hook compiled into debug builds only (`cfg(debug_assertions)`); absent from release binaries. Adds test CA roots beside the platform's so macOS test children trust a temporary CA (MIK-8188). Forcing debug assertions on in a release build brings it back; whoever controls build flags and the process env already controls trust (Linux honours `SSL_CERT_FILE`) | test-only | src/debug_trust_roots.rs:22 |
| `MCP_GATEWAY_TOKEN` | KEEP | credentials for `api`, `dashboard-link`, `events dead-letters` and `audit lookup-email` against a remote gateway | - | src/commands/cli_exit.rs:373 |
| `MCP_GATEWAY_URL` | KEEP | the variable of `--gateway`: where `api`, `dashboard-link`, `events dead-letters`, `audit lookup-email` and `stats` send their request | - | src/cli/dashboard_link.rs:20 |

## Surface: routes

| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `/.well-known/jwks.json` | KEEP | OAuth discovery documents clients fetch | - | src/gateway/routes.rs:JWKS |
| `/.well-known/oauth-protected-resource` | KEEP | OAuth discovery documents clients fetch | - | src/gateway/routes.rs:PROTECTED_RESOURCE |
| `/accounts/v1` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_ROOT |
| `/accounts/v1/assets/complete.js` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_COMPLETE_SCRIPT |
| `/accounts/v1/callback` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_CALLBACK |
| `/accounts/v1/complete` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_COMPLETE |
| `/accounts/v1/connections/{account_id}` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_CONNECTION |
| `/accounts/v1/journeys` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_JOURNEYS |
| `/accounts/v1/journeys/{id}` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_JOURNEY |
| `/accounts/v1/journeys/{id}/start` | KEEP | hosted consent journey users open in a browser; mounted only with `accounts.hosted` | - | src/gateway/routes.rs:ACCOUNTS_JOURNEY_START |
| `/accounts/v1/{*rest}` | INTERNAL | catch-all handler for the mount | still served unchanged; left out of the route reference; UPGRADING names it | src/gateway/routes.rs:ACCOUNTS_UNROUTED |
| `/api/costs` | KEEP | admin cost API for scripts (raw session ids) | - | src/gateway/routes.rs:API_COSTS |
| `/auth/token` | KEEP | key-server token issue and revoke (MULTI_USER.md); mounted only with `key_server.enabled` | - | src/gateway/routes.rs:AUTH_TOKEN |
| `/auth/token/{jti}` | KEEP | key-server token issue and revoke (MULTI_USER.md); mounted only with `key_server.enabled` | - | src/gateway/routes.rs:AUTH_TOKEN_JTI |
| `/auth/tokens` | KEEP | key-server token issue and revoke (MULTI_USER.md); mounted only with `key_server.enabled` | - | src/gateway/routes.rs:AUTH_TOKENS |
| `/dashboard` | KEEP | the web dashboard and its sign-in hand-off | - | src/gateway/routes.rs:DASHBOARD |
| `/dashboard/handoff` | KEEP | the web dashboard and its sign-in hand-off | - | src/gateway/routes.rs:DASHBOARD_HANDOFF |
| `/dashboard/logout` | INTERNAL | UI plumbing, no scripted use | still served unchanged; left out of the route reference; UPGRADING names it | src/gateway/routes.rs:DASHBOARD_LOGOUT |
| `/health` | KEEP | liveness and readiness probes for supervisors and Kubernetes | - | src/gateway/routes.rs:HEALTH |
| `/livez` | KEEP | liveness and readiness probes for supervisors and Kubernetes | - | src/gateway/routes.rs:LIVEZ |
| `/mcp` | KEEP | the MCP endpoint every client uses | - | src/gateway/routes.rs:MCP |
| `/mcp/{name}` | KEEP | direct endpoint for one backend | - | src/gateway/routes.rs:MCP_BACKEND |
| `/metrics` | KEEP | Prometheus scrape, behind `server.metrics_token` | - | src/gateway/routes.rs:METRICS |
| `/readyz` | KEEP | liveness and readiness probes for supervisors and Kubernetes | - | src/gateway/routes.rs:READYZ |
| `/sse` | INTERNAL | not a transport: answers a pointer to `/mcp` for clients configured for the removed SSE endpoint; SSE-transport clients use `/mcp` (Streamable HTTP; `GET /mcp` opens the stream) | unchanged; listed as a deprecation helper | src/gateway/routes.rs:SSE |
| `/ui` | KEEP | the web dashboard and its sign-in hand-off | - | src/gateway/routes.rs:UI |
| `/ui/api/activity` | INTERNAL | private JSON API of the bundled web UI | the Activity list: admin, a mapped auditor, or a mapped developer's own calls; any other credential 403 (upgrading.d/8855.md, "Activity: who can read it, and checking an export offline"); each answer names the access it applied (`access`: all, own or scoped); documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_ACTIVITY |
| `/ui/api/activity/counts` | INTERNAL | private JSON API of the bundled web UI | the Activity Outcome group's counts (all, ok, failed, blocked, cleaned; blocked is a call a rule refused, an invalid call is failed, upgrading.d/5476.md, "Activity: invalid calls move from blocked to failed") over the list's own filters and a required `from`/`to` window, numbers only, same access as the list; a query that does not parse is refused with 400 before access is decided; for an admitted caller, `outcome`, `cursor`, `limit` and any other parameter are refused with 400 before a permit or a read | src/gateway/routes.rs:UI_ACTIVITY_COUNTS |
| `/ui/api/activity/export` | INTERNAL | private JSON API of the bundled web UI | the Activity export: signed NDJSON (409 without a provenance key) or CSV, same access as the list; checked offline by `audit verify --export` | src/gateway/routes.rs:UI_ACTIVITY_EXPORT |
| `/ui/api/activity/{id}` | INTERNAL | private JSON API of the bundled web UI | one Activity row's receipt, same access as the list; 404 for a row the caller may not read | src/gateway/routes.rs:UI_ACTIVITY_RECEIPT |
| `/ui/api/backends` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_BACKENDS |
| `/ui/api/backends/{name}` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_BACKEND |
| `/ui/api/backends/{name}/revive` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_BACKEND_REVIVE |
| `/ui/api/backends/{name}/signin` | INTERNAL | private JSON API of the bundled web UI | an admin with a valid dashboard session starts an OAuth backend's sign-in (POST, JSON only; the state is read on GET `/ui/api/status`, in each `servers[]` row, as `sign_in.status`: `not_oauth`, `not_yet_checked`, `signed_in`, `expired`, `never_signed_in`, `re_sign_in_after_upgrade`, `waiting_elsewhere` or `provider_changed`); 403 `dashboard_session_required`, 409 `not_oauth`, 409 `gateway_host_required` off the gateway host, 409 `sign_in_in_progress` while another login holds the backend; the link and the flow are the starter's only; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_BACKEND_SIGNIN |
| `/ui/api/backends/{name}/signin/confirm` | INTERNAL | private JSON API of the bundled web UI | the starter confirms (saves the held token) or cancels the sign-in by its attempt id; cancel works in any phase; 404 `no_sign_in` for another session or attempt, 409 `sign_in_not_ready` before the callback; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_BACKEND_SIGNIN_CONFIRM |
| `/ui/api/capabilities` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CAPABILITIES |
| `/ui/api/capabilities/{name}` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CAPABILITY |
| `/ui/api/capabilities/{name}/validate` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CAPABILITY_VALIDATE |
| `/ui/api/config` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface; each `servers[]` entry carries `owner` (`backends.<name>.owner`, trimmed, or `null`), read from the published config; `owner` is never on `/ui/api/status` | src/gateway/routes.rs:UI_CONFIG |
| `/ui/api/config/history` | INTERNAL | private JSON API of the bundled web UI | admin only; the kept config versions and reload events, newest first, with the version the gateway serves marked; never a stored byte or diff; a history that cannot be read answers 503 `history_unreadable` | src/gateway/routes.rs:UI_CONFIG_HISTORY |
| `/ui/api/config/restore` | INTERNAL | private JSON API of the bundled web UI | admin only, never a CLI key or a session it minted; writes one kept version's gateway.yaml back byte for byte through the audited writer, keeps the replaced file beside it as `gateway.yaml.<time>.rejected`, and lists the env files and grants it did not write; a 4xx answer wrote nothing, a 5xx answer leaves the result unconfirmed | src/gateway/routes.rs:UI_CONFIG_RESTORE |
| `/ui/api/control-plane` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CONTROL_PLANE |
| `/ui/api/control-plane/decisions` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CONTROL_PLANE_DECISIONS |
| `/ui/api/control-plane/export-status` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CONTROL_PLANE_EXPORT_STATUS |
| `/ui/api/control-plane/grants` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CONTROL_PLANE_GRANTS |
| `/ui/api/control-plane/policies` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_CONTROL_PLANE_POLICIES |
| `/ui/api/costs` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_COSTS |
| `/ui/api/costs/settings` | INTERNAL | private JSON API of the bundled web UI | admin only, mounted with cost governance like `/ui/api/costs`; the Costs Settings tab's read of the limits and the at-limit rule as gateway.yaml writes them; not an integration surface | src/gateway/routes.rs:UI_COSTS_SETTINGS |
| `/ui/api/dashboard-link` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_DASHBOARD_LINK |
| `/ui/api/decisions` | INTERNAL | private JSON API of the bundled web UI | admin only; the decisions an admin has open (access requests refused for a missing grant, capabilities whose file no longer matches its pin, unmanaged servers another MCP client's config file names, and client config files that could not be read), each with an opaque id, what it waits on and display-safe fields only; read-only, answered from memory, 503 naming each source still being read | src/gateway/routes.rs:UI_DECISIONS |
| `/ui/api/decisions/count` | INTERNAL | private JSON API of the bundled web UI | admin only; how many decisions an admin has open, and their revision; read-only, answered from memory with no item copied, the list's 503 while a source is still being read | src/gateway/routes.rs:UI_DECISIONS_COUNT |
| `/ui/api/decisions/{id}/resolve` | INTERNAL | private JSON API of the bundled web UI | `POST`; the grant-mutation permission, then a strict body; one resolve at a time; 404, 409 `scope_changed`, and for now 422 `not_available_yet` | src/gateway/routes.rs:UI_DECISIONS_RESOLVE |
| `/ui/api/decisions/{id}/candidates` | INTERNAL | private JSON API of the bundled web UI, unstable | `GET`; the approval permission; the files a missing capability lock's item offers with their content and the snapshot digest an accept must repeat; 404 for any other item | src/gateway/routes.rs:UI_DECISIONS_CANDIDATES |
| `/ui/api/discovery` | INTERNAL | private JSON API of the bundled web UI | admin only; servers named in other MCP clients' config files on this host (ADR-021), with whether each could be adopted; read-only, no value, argument or full path | src/gateway/routes.rs:UI_DISCOVERY |
| `/ui/api/discovery/adopt` | INTERNAL | private JSON API of the bundled web UI | admin only; write: adopts one discovered server as a disabled backend in gateway.yaml (ADR-021, ADR-024), its literal values to the secret store; the body names a find and a revision, never a command, URL or value | src/gateway/routes.rs:UI_DISCOVERY_ADOPT |
| `/ui/api/events/dead-letters` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface; MIK-8697: a row names its subscription as `subscriptionAlias` (keyed) and `subscriptionId` is removed, and the `subscription` filter takes the alias or a stored id | src/gateway/routes.rs:UI_DEAD_LETTERS |
| `/ui/api/events/dead-letters/replay` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_DEAD_LETTERS_REPLAY |
| `/ui/api/events/dead-letters/{id}/replay` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_DEAD_LETTER_REPLAY |
| `/ui/api/events/held` | INTERNAL | private JSON API of the bundled web UI | admin only, like the dead-letter listing; held webhook subscriptions per type (MIK-8057) | src/gateway/routes.rs:UI_EVENTS_HELD |
| `/ui/api/events/leases` | INTERNAL | private JSON API of the bundled web UI | admin only, like the dead-letter listing; each passthrough event subscription's held credential, never the token | src/gateway/routes.rs:UI_EVENTS_LEASES |
| `/ui/api/gateway` | INTERNAL | private JSON API of the bundled web UI | admin only; the Gateway page's facts: version, uptime, environment, reload counts, TLS state, upgrade, clients by the name they reported, and what was refused at start | src/gateway/routes.rs:UI_GATEWAY |
| `/ui/api/gateway/health` | INTERNAL | private JSON API of the bundled web UI | admin only; the Gateway Status page's health history: added-latency p95 and gateway-error tiles for the last hour against the hour before, the highest memory and session samples in the half-hour in progress, 16 half-hour points, and the uptime strip of every six-hour block overlapping the last 7 days (up to 7 days and 6 hours; the percent is over those same blocks) with each restart's downtime marked measured or estimated; 503 when the process keeps no history | src/gateway/routes.rs:UI_GATEWAY_HEALTH |
| `/ui/api/gateway/restart` | INTERNAL | private JSON API of the bundled web UI | admin only; GET reports available=false with platform-specific recovery guidance and no token; POST requires strict JSON {confirm: string}, answers 422 for an invalid body and an attributed, audited 409 for a well-formed body; the call is refused and the process does not restart. 4.0.0 has no in-process restart: a reload or settings save that leaves restart-only settings pending says how to restart instead (`restart_advice`, plus `start_command` on Unix, or `start_refusal` alone; beside `start_refusal` the answer's `changes` still says a restart is required, so a UI shows the refusal in its place) | src/gateway/routes.rs:UI_GATEWAY_RESTART |
| `/ui/api/import/openapi` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_IMPORT |
| `/ui/api/import/openapi/preview` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_IMPORT_PREVIEW |
| `/ui/api/keys` | INTERNAL | private JSON API of the bundled web UI | admin only, like the config view; GET answers the file's revision and its API keys in file order (name, backends, tool lists, admin, expiry, rate limit, last use, whether live), never a secret, digest or principal; POST write: creates one key, its secret generated by the gateway and returned once, only its digest written to gateway.yaml; the body names a revision and never a secret or digest | src/gateway/routes.rs:UI_KEYS |
| `/ui/api/keys/{name}` | INTERNAL | private JSON API of the bundled web UI | DELETE requires gateway admin credentials and a body revision, with optional expected_key_tag; removes the exact key through the audited config writer and reports success only after a lock-held receipt confirms its identities are absent from live authorization; no secret is returned | src/gateway/routes.rs:UI_KEYS_NAME |
| `/ui/api/key-server/audit/lookup-email` | INTERNAL | private JSON API of the bundled web UI | POST, gateway-wide admin only: takes an email in the body (first page) or the sealed cursor of the previous page (next pages, never both) and answers the key server's retained issuance rows whose keyed email hash matches (subject, issuer, token id, scopes, time), newest first with a sealed single-use cursor bound to the caller's credential; the email is hashed for the request and never stored, logged or echoed, and never sent again; every authorized attempt is charged to one process-wide budget (two at once, then one every six seconds; 429 with Retry-After) | src/gateway/routes.rs:UI_KEY_SERVER_LOOKUP_EMAIL |
| `/ui/api/markers` | INTERNAL | private JSON API of the bundled web UI | admin only; restarts, upgrades, reloads, pauses and switch-offs for the charts | src/gateway/routes.rs:UI_MARKERS |
| `/ui/api/metrics/series` | INTERNAL | private JSON API of the bundled web UI | admin only; windowed call counters for the charts (ADR-017) | src/gateway/routes.rs:UI_METRICS_SERIES |
| `/ui/api/overview` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_OVERVIEW |
| `/ui/api/policies` | INTERNAL | private JSON API of the bundled web UI | admin only; the Policies screen's read model: the tool policy (switches, the built-in denies and each entry, with each deny's coverage by the allow entries) and the finding rules (each as written, its editability, whether the firewall-on load refuses it, the earlier rules that shadow it per scan type, and where a scoped rule applies differently), the six scan types the screen offers (each with its side and preconditions, and whether it is produced), the guards (each with its running state, its rule-proof cases and its rule-decidable findings, and the cross-tenant read verdict), the credentials pair (the redaction switch and the pinned `warn` rule with the earlier rules that shadow it fully or partly), the relay settings (with what the action does and the gate's inferred classes) and the four tool limits with where each is edited; every setting carries the file's value and the enforced value, which differ until a restart for a restart-only field; `finding_rules`, `scan_types`, `guards`, `credentials` and `relay` are `null` in a build without the firewall and `finding_rules` is `[]` when it has no rule; `request_checks` serves the two request checks (input sanitizing and SSRF protection) as in force, in every build; each setting also carries `read_only`, true unless the settings save lists its path, and under the hardened posture SSRF protection carries `forced_by: security.posture` and reads as read-only, since the posture holds it on; the tool policy's `enabled`, `default_action` and `use_default_deny` are setting objects with their paths, and the relay section has no section-wide `read_only`; read-only; admin only means gateway admin credentials (an admin API key, an admin bearer or a dashboard session), not an OIDC control-plane Admin role | src/gateway/routes.rs:UI_POLICIES |
| `/ui/api/previews` | INTERNAL | private JSON API of the bundled web UI | admin only; describe-then-confirm start-once preview of a server before it is added, nothing persisted; command servers preview inside the sandbox; the describe answer's `preview` carries `sandbox_plan` (`{"status":"planned","network":{"run":"none"}}` for a command whose host check passed, null for a url), a plan and not an applied claim: only the confirmed 200's `preview.isolation` is applied (upgrading.d/5804.md) | src/gateway/routes.rs:UI_PREVIEWS |
| `/ui/api/registry` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_REGISTRY |
| `/ui/api/registry/search` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_REGISTRY_SEARCH |
| `/ui/api/refusals` | INTERNAL | private JSON API of the bundled web UI | admin-only read of what the gateway refused to apply and how to fix it; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_REFUSALS |
| `/ui/api/reload` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_RELOAD |
| `/ui/api/settings` | INTERNAL | private JSON API of the bundled web UI | admin only; writes gateway.yaml through the audited writer and reloads; a secret goes to the secret store; on write routes, 4xx means nothing was attempted and 5xx means the outcome is not confirmed | src/gateway/routes.rs:UI_SETTINGS |
| `/ui/api/settings/diff` | INTERNAL | private JSON API of the bundled web UI | admin only; reads gateway.yaml and returns the masked change, writes nothing | src/gateway/routes.rs:UI_SETTINGS_DIFF |
| `/ui/api/settings/secrets/unused` | INTERNAL | private JSON API of the bundled web UI | admin only; lists the secret entries the index records that no config, env file or capability file names, by name, store and write time, and each entry whose delete may still be running as pending, with its age and a fixed error word; never returns a value, but may write the vault index to finish an interrupted delete | src/gateway/routes.rs:UI_SETTINGS_UNUSED |
| `/ui/api/settings/secrets/unused/{name}` | INTERNAL | private JSON API of the bundled web UI | admin only; deletes one such entry from its store under the reload, config and vault locks after re-checking every naming source; refused while a config write is unsettled; off Unix a files-store entry is refused because its links cannot be checked; on write routes, 4xx means nothing was attempted and 5xx means the outcome is not confirmed | src/gateway/routes.rs:UI_SETTINGS_UNUSED_ENTRY |
| `/ui/api/status` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface. Its `access` member reports, per caller, which UI pages and tabs it may open, decided from `src/gateway/ui/access_table.rs`, the table every `/ui/api` route admits its caller through; an auth-on caller with no credential gets none | src/gateway/routes.rs:UI_STATUS |
| `/ui/api/stream` | INTERNAL | private JSON API of the bundled web UI | live server-sent events for the bundled UI: `hello`, then `status` for every caller (counts only below admin) and `reload` for admins; never extends a session; capped at 32 streams and 4 per credential; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_STREAM |
| `/ui/api/tools` | INTERNAL | private JSON API of the bundled web UI | stays mounted with today's admin/redacted split; documented as the bundled UI's private API, not an integration surface | src/gateway/routes.rs:UI_TOOLS |
| `/ui/api/tools/call` | INTERNAL | private JSON API of the bundled web UI | admin-only: runs one tool through the MCP `gateway_invoke` dispatch; 4xx did not run, 200 ran, 5xx may have run | src/gateway/routes.rs:UI_TOOLS_CALL |
| `/ui/api/undo` | INTERNAL | private JSON API of the bundled web UI, and what `mcp-gateway undo` sends | GET lists the caller's own writes (an administrator: everyone's); POST undoes them; 404 while `undo.enabled` is off | src/gateway/routes.rs:UI_UNDO |
| `/ui/assets/{file}` | INTERNAL | content-hashed static files of the bundled web UI (MIK-8870) | none: the UI's own files, not an integration surface | src/gateway/routes.rs:UI_ASSET |
| `/ui/classic` | INTERNAL | transitional page kept one release | still served unchanged; left out of the route reference; UPGRADING names it | src/gateway/routes.rs:UI_CLASSIC |
| `/ui/signin` | INTERNAL | UI plumbing, no scripted use | still served unchanged; left out of the route reference; UPGRADING names it | src/gateway/routes.rs:UI_SIGNIN |
| `/ui/{*path}` | INTERNAL | deep-link fallback, UI detail | still served unchanged; left out of the route reference; UPGRADING names it | src/gateway/routes.rs:UI_SHELL |
| `dynamic &route (src/gateway/webhooks/mod.rs)` | KEEP | inbound webhooks under `webhooks.base_path` | - | src/gateway/webhooks/mod.rs:323 |
| `dynamic callback_path (src/oauth/callback.rs)` | KEEP | backend OAuth redirect on its own short-lived loopback listener | - | src/oauth/callback.rs:309 |
| `dynamic path (src/gateway/webhooks/mod.rs)` | KEEP | inbound webhooks under `webhooks.base_path` | - | src/gateway/webhooks/mod.rs:300 |

## Surface: lib

| Item | Class | Used by (files) | Reason | Migration | Defined at |
|---|---|---|---|---|---|
| `mcp_gateway::Error` | INTERNAL | bin 3, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from error) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:161 |
| `mcp_gateway::InitializedStore` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::MCP_PROTOCOL_VERSION` | INTERNAL | bin 2, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (const) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:177 |
| `mcp_gateway::MigratedCredential` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::OfflineInitError` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::OfflineMigrationError` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::Result` | INTERNAL | bin 1, tests 8, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from error) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:161 |
| `mcp_gateway::SecretStoreReport` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from secret_store) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:131 |
| `mcp_gateway::attestation` | INTERNAL | bin 1, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:28 |
| `mcp_gateway::backend` | INTERNAL | bin 0, tests 52, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:32 |
| `mcp_gateway::cache` | INTERNAL | bin 0, tests 5, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:34 |
| `mcp_gateway::capability` | INTERNAL | bin 5, tests 13, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:36 |
| `mcp_gateway::cli` | INTERNAL | bin 22, tests 6, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:40 |
| `mcp_gateway::cli_support` | INTERNAL | bin 1, tests 0, benches/examples 0 | items the binary shares with the library, used by the mcp-gateway binary only (mod) | `#[doc(hidden)] pub`; off docs.rs, no stability promise | src/lib.rs:42 |
| `mcp_gateway::config` | INTERNAL | bin 20, tests 90, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:43 |
| `mcp_gateway::config_persistence` | INTERNAL | bin 6, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:45 |
| `mcp_gateway::config_reload` | INTERNAL | bin 0, tests 33, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:47 |
| `mcp_gateway::control_plane` | INTERNAL | bin 0, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:53 |
| `mcp_gateway::cost_accounting` | INTERNAL | bin 0, tests 4, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:55 |
| `mcp_gateway::discovery` | INTERNAL | bin 4, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:58 |
| `mcp_gateway::doctor_report` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from secret_store) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:131 |
| `mcp_gateway::error` | INTERNAL | bin 0, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:61 |
| `mcp_gateway::failsafe` | INTERNAL | bin 0, tests 4, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:64 |
| `mcp_gateway::gateway` | INTERNAL | bin 5, tests 105, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:67 |
| `mcp_gateway::honest_task_tokens` | INTERNAL | bin 0, tests 2, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:71 |
| `mcp_gateway::idempotency` | INTERNAL | bin 0, tests 8, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:73 |
| `mcp_gateway::identity_grants` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:75 |
| `mcp_gateway::identity_propagation` | INTERNAL | bin 0, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:77 |
| `mcp_gateway::initialize_store_offline` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::key_server` | INTERNAL | bin 0, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:79 |
| `mcp_gateway::kubernetes` | INTERNAL | bin 1, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:83 |
| `mcp_gateway::lock_directory_finding` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from fs_lock, for `doctor`) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:67 |
| `mcp_gateway::metrics` | INTERNAL | bin 0, tests 4, benches/examples 0 | the crate ships a binary; README documents no library use (mod feature metrics) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:86 |
| `mcp_gateway::migrate_legacy_credential_offline` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (re-export from personal_accounts) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:168 |
| `mcp_gateway::mtls` | INTERNAL | bin 2, tests 28, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:88 |
| `mcp_gateway::oauth` | INTERNAL | bin 0, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:90 |
| `mcp_gateway::playbook` | INTERNAL | bin 0, tests 2, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:94 |
| `mcp_gateway::preview_sandbox` | INTERNAL | bin 1, tests 2, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:98 |
| `mcp_gateway::protocol` | INTERNAL | bin 0, tests 74, benches/examples 2 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:98 |
| `mcp_gateway::protocol_revision_telemetry` | INTERNAL | bin 0, tests 2, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:102 |
| `mcp_gateway::ranking` | INTERNAL | bin 1, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:106 |
| `mcp_gateway::registry` | INTERNAL | bin 4, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:108 |
| `mcp_gateway::routing_profile` | INTERNAL | bin 0, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:110 |
| `mcp_gateway::runtime` | INTERNAL | bin 3, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:112 |
| `mcp_gateway::secret_injection` | INTERNAL | bin 0, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:116 |
| `mcp_gateway::security` | INTERNAL | bin 8, tests 39, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:120 |
| `mcp_gateway::semantic_search` | INTERNAL | bin 0, tests 1, benches/examples 1 | the crate ships a binary; README documents no library use (mod feature semantic-search) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:123 |
| `mcp_gateway::setup_tracing` | INTERNAL | bin 1, tests 0, benches/examples 0 | the crate ships a binary; README documents no library use (fn) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:209 |
| `mcp_gateway::simhash` | INTERNAL | bin 0, tests 0, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:125 |
| `mcp_gateway::skills` | INTERNAL | bin 1, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:127 |
| `mcp_gateway::stats` | INTERNAL | bin 0, tests 3, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:129 |
| `mcp_gateway::tool_profiles` | INTERNAL | bin 0, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod feature tool-profiles) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:138 |
| `mcp_gateway::tool_registry` | INTERNAL | bin 0, tests 0, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:140 |
| `mcp_gateway::transform` | INTERNAL | bin 0, tests 1, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:144 |
| `mcp_gateway::transition` | INTERNAL | bin 0, tests 2, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:146 |
| `mcp_gateway::transport` | INTERNAL | bin 2, tests 3, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:148 |
| `mcp_gateway::trust` | INTERNAL | bin 7, tests 4, benches/examples 0 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:150 |
| `mcp_gateway::validator` | INTERNAL | bin 1, tests 0, benches/examples 1 | the crate ships a binary; README documents no library use (mod) | `#[doc(hidden)] pub`, path unchanged; off docs.rs, no stability promise | src/lib.rs:152 |
