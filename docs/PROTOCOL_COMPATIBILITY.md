<!--
SPDX-FileCopyrightText: 2026 Mikko Parkkola
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# MCP protocol compatibility

The gateway negotiates the MCP revision with each side on its own: once with
the client, and once with every backend. A client and a backend on different
revisions therefore work together through it. This page lists what works for
each pairing, what the gateway translates, and what it refuses. Every row
names the test that pins it.

Code is cited by symbol rather than by line, because line numbers drift.

## Revisions

| Revision | Era | How it is reached | Source |
|---|---|---|---|
| 2026-07-28 | modern | Stated per request (`MCP-Protocol-Version` header and `_meta`); no handshake. The request's `_meta` must carry both `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`; one without the other is malformed (`classify_request` in `src/protocol/meta.rs`). On by default. `server.modern_protocol: false` refuses modern requests over HTTP and drops 2026-07-28 from stdio `server/discover` | `MODERN_VERSIONS` in `src/protocol/meta.rs` |
| 2025-11-25 | legacy | `initialize` handshake; the default | `SUPPORTED_VERSIONS` in `src/protocol/mod.rs` |
| 2025-06-18 | legacy | `initialize` handshake | same |
| 2025-03-26 | legacy | `initialize` handshake | same |
| 2024-11-05 | legacy | `initialize` handshake | same |

The handshake never offers 2026-07-28, because that revision has no handshake
(`protocol::tests::handshake_and_modern_path_keep_separate_version_lists`).
In the `initialize` handshake, a client that asks for a revision outside the
list is answered with 2025-11-25, which the client may accept or refuse
(`negotiate_version`). Outside the handshake there is no fallback: an HTTP
request whose `MCP-Protocol-Version` header names a revision the gateway does
not serve is refused (`src/gateway/router/handlers/request_checks.rs`).

## How each side is negotiated

**Client side.** `negotiate_version` (`src/protocol/mod.rs`) answers a legacy
client at the revision it asked for. Tests:
`tests/integration.rs::test_version_negotiation`,
`tests/nfr_obs5_flag.rs::a_default_gateway_negotiates_down_to_each_supported_revision`.

**Backend side.** Negotiation differs by backend transport.

- **HTTP.** The gateway probes the backend with `server/discover` first and
  treats anything other than a recognised modern answer as legacy
  (`src/protocol/era.rs`). A modern backend starts without a handshake. A
  legacy backend gets `initialize` with 2025-11-25, unless its config pins
  another revision. If it rejects that, in a JSON-RPC error or with an HTTP
  400/426 status, the gateway reads the backend's list of supported
  revisions, picks the highest one both sides speak (`negotiate_best_version`,
  `src/protocol/negotiate.rs`), retries once, and uses the revision the
  backend selected for every later request.
- **stdio.** Always runs `initialize`. On a version rejection it retries once
  at the highest shared revision, as above, and uses the revision the backend
  selects; a selection outside the revisions the gateway speaks fails the start.
- **WebSocket.** Always runs `initialize`, at 2025-11-25 or the pinned
  revision. On a version rejection it retries once on the same socket at the
  highest shared revision, and a selection outside the revisions the gateway
  speaks fails the start. Nothing after the handshake states a revision.

All three transports check the selection with `checked_selection`
(`src/protocol/negotiate.rs`). stdio and WebSocket also accept a selection of
2026-07-28, and the era probe settles the dialect; HTTP requires a legacy
selection, because its `MCP-Protocol-Version` header follows the selection.

Each backend keeps its own revision. Tests:
`tests/mik_7217_era_probe_acs.rs::discover_4_a_peer_that_rejects_the_probe_is_classified_legacy`,
`src/transport/http/tests/modern_startup.rs::a_modern_only_peer_starts_without_a_handshake_and_takes_a_task_call`,
`tests/gh517_neg_acs.rs::server_selected_version_governs_later_requests`,
`tests/gh517_neg_acs.rs::http_status_rejection_negotiates_a_supported_version`,
`tests/gh517_neg_acs.rs::a_selection_made_on_the_negotiation_retry_governs_later_requests`
(all HTTP), and
`src/protocol/negotiate.rs::tests::the_body_reported_in_gh_517_negotiates`.
stdio (Unix only; the fake backend is a shell script) and WebSocket:
`src/transport/stdio_negotiation_tests.rs::the_retry_selection_is_the_revision_adopted`,
`src/transport/stdio_negotiation_tests.rs::a_retry_that_selects_an_unsupported_revision_is_refused`,
`src/transport/websocket_negotiation_tests.rs::a_version_rejection_is_retried_at_the_highest_shared_revision`,
`src/transport/websocket_negotiation_tests.rs::a_retry_that_selects_an_unsupported_revision_is_refused`.

On every transport, a backend that selects a revision the gateway does not
speak fails with a protocol error that names that revision
(`tests/gh517_neg_acs.rs::unsupported_server_selection_fails_the_backend`,
`src/transport/stdio_negotiation_tests.rs::a_first_answer_that_selects_an_unsupported_revision_is_refused`,
`src/transport/websocket_negotiation_tests.rs::a_first_answer_that_selects_an_unsupported_revision_is_refused`).

## Client × backend

| Client | Backend | Ordinary calls | A backend that needs input mid-call | Test |
|---|---|---|---|---|
| legacy | legacy | Work; each side at its own negotiated revision | Not relayed (see limits) | `tests/gh517_neg_acs.rs::server_selected_version_governs_later_requests` |
| legacy | returns 2026-style input requests | Work | **Translated**, on calls the gateway dispatches itself (`gateway_invoke` and the other meta-tool invoke paths), and only for request types the client declared in `initialize` (see the refusals below). The gateway puts each question to the client as an ordinary `elicitation/create`, `sampling/createMessage` or `roots/list` request, collects the answers, and retries the backend with them. The direct `POST /mcp/{name}` route does not translate | `tests/mik_7212_mrtr7_stdio_acs.rs::ac_mrtr_7a_stdio_client_answers_while_serve_loop_reads` (shipped binary over stdio); `src/gateway/meta_mcp/tests.rs::a_legacy_clients_question_is_bridged_from_the_invoke_path` |
| modern | legacy | Work; the client speaks 2026-07-28, the backend its own legacy revision | Only the 2026 input-request shape is carried (row below); a legacy backend's own server-to-client request is not | `tests/r5_stdio_modern_continuation.rs::ac_stdio_modern_retry_with_the_envelope_completes` (backend handshakes at 2025-06-18) |
| modern | returns 2026-style input requests | Work | Passed on as a sealed continuation; the client answers by retrying, and the backend's own state never reaches the client. Over HTTP the caller needs a verified identity; an anonymous caller is refused | `tests/r5_stdio_modern_continuation.rs::ac_stdio_modern_caller_receives_a_continuation_not_a_refusal`, `::ac_stdio_modern_retry_with_the_envelope_completes`, `::ac_r5_an_http_caller_without_identity_is_still_refused` |
| any | modern-only (HTTP) | Started without a handshake and called statelessly, with no session header | as above | `src/transport/http/tests/modern_startup.rs::a_modern_only_peer_starts_without_a_handshake_and_takes_a_task_call`, `tests/mik_7214_header_9_acs.rs::a_modern_call_sends_neither_the_minted_nor_the_configured_session` |
| legacy | modern-only (HTTP), on its direct address `POST /mcp/{name}` | Work. The gateway answers `initialize` and `ping` from the server's own `server/discover`, asked anew each time and never kept. It offers the client only the tools, prompts, resources and completions the server has. It asks on the connection all callers share and without the caller's own credential, as for every server's `initialize` here, so a server that wants each person's own sign-in even for discovery refuses `initialize` | Not translated | `src/gateway/router/direct_modern_only_tests.rs::an_old_client_initializes_lists_and_calls_on_a_modern_server`, `::a_ping_asks_a_modern_server_that_is_already_running`, `::only_what_this_route_can_serve_an_old_client_is_offered` |
| any | modern-only (stdio or WebSocket) | Not supported: these transports always send `initialize`, which a modern-only backend may refuse | | code: `StdioTransport`, `src/transport/websocket.rs` |

## Refused rather than translated

| Case | What the client gets | Test |
|---|---|---|
| A legacy client calls a 2026-only method (`tasks/get`, `tasks/update`, `tasks/cancel`, `subscriptions/listen`) | An error (`-32601` method not found, from `ADDED_IN_2026_07_28` in `src/protocol/meta.rs`); the tasks extension is not emulated for legacy clients | `tests/mik_7272_subscriptions_acs.rs::http::ac_task_1_tasks_get_is_not_reachable_on_the_legacy_path` (HTTP; asserts an error, not the code); `src/gateway/router/task_lifecycle_tests.rs::ac_task_1_5_tasks_cancel_is_gated_as_a_2026_07_28_method` |
| A backend asks for a request type outside `sampling/createMessage`, `elicitation/create` and `roots/list` | The call fails; nothing is sent to the client | `tests/mik_7212_mrtr7_bridge_acs/client_delivery.rs::ac_mrtr_7a_a_method_outside_the_closed_set_is_refused_unsent` |
| A backend asks a legacy client for something its `initialize` did not declare (for example elicitation) | The call fails; the client is not asked | `tests/mik_7212_mrtr7_stdio_acs.rs::mik_1991_a_handshake_without_elicitation_keeps_the_question_out` |
| A bridged exchange runs past its request or time bounds | The call fails | `tests/mik_7212_mrtr7_bridge_acs/bounds.rs::ac_mrtr_7b_the_request_budget_is_checked_before_a_batch_is_sent`, `::ac_mrtr_7b_a_wait_bounded_by_the_aggregate_remainder_is_a_deadline` |
| A bridged exchange runs out of rounds | The last question is handed back as a sealed continuation instead of being asked in-band. On stdio the continuation is bound to the gateway process; over HTTP a caller with no verified identity cannot be bound, so it gets an error instead | `tests/mik_7212_mrtr7_bridge_acs/bounds.rs::ac_mrtr_7b_the_retry_bound_cuts_off_after_three_retries`; `src/gateway/meta_mcp/bridge_fallthrough_tests.rs::t3d_an_exhausted_exchange_that_cannot_be_sealed_keeps_the_key`; hand-back in `invoke_tool` (`src/gateway/meta_mcp/invoke.rs`) |

## Limits

- **Translation of mid-call input runs one way.** A backend that uses the
  2026 input-request result reaches a legacy client through the gateway. The
  reverse is not implemented: a legacy backend that asks mid-call by sending
  its own `elicitation/create`, `sampling/createMessage` or `roots/list`
  request is not relayed to any client. Backend connections do not accept
  server-initiated requests. On stdio the request is logged and dropped, on
  HTTP with SSE the call fails, and on WebSocket it is dropped
  (`StdioTransport::handle_response`, `src/transport/http/sse_decoder.rs`,
  `src/transport/websocket.rs`). This is read from the code; no test pins it.
- **Approval forms.** Some 2026-07-28 backends refuse a tool call unless the
  call says the client can show an approval form. The gateway says so only when
  the client declared form elicitation itself and the call can carry the form
  and its answer back. A call made inside a chain, a playbook or a background
  task, or by a 2026-07-28 client over HTTP that the gateway cannot name, does
  not say so, and the client gets the backend's refusal. A legacy HTTP client is
  asked on its own session, so it needs an open event stream but no sign-in.
  Make a call that needs approval directly.
  A call refused because the form was not declared stays refused under its
  idempotency key: the key returns the stored refusal
  (`tests/form_approval_declaration.rs`). Repeat it with a new key only when you
  know that the first call did not run. A new key starts a new call, so it can
  do the same work twice.
- **Legacy clients over HTTP.** The gateway asks a legacy HTTP client on its
  session's event stream (`GET /mcp`). A client without an open event stream is
  not asked. After a gateway restart or an expired session the client must
  connect again (`initialize`, then open the stream) before it is asked
  (`tests/form_approval_declaration/rows_older_http.rs`).
- **Tasks are 2026-only.** A legacy client gets `-32601` for the tasks
  methods; long-running calls are not turned into tasks for it.
- **Modern-only backends need HTTP.** stdio and WebSocket backends always
  start with `initialize`.
- **Client revisions the gateway does not serve** are answered with
  2025-11-25 only in the `initialize` handshake (`negotiate_version`,
  `src/protocol/mod.rs`). An HTTP request whose `MCP-Protocol-Version`
  header, or modern `_meta`, names such a revision is refused with 400
  (`request_check_refusal`, `src/gateway/router/handlers/request_checks.rs`).

See also: [spec-divergences](spec-divergences.md),
[v4.0.0 supported matrix](release/v4.0.0-supported-matrix.md#protocol-revisions).
