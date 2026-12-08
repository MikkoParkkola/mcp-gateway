<!--
SPDX-FileCopyrightText: 2026 Mikko Parkkola
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Google Workspace through Google's hosted MCP servers

Status: design, awaiting review.

## Problem

Google's Workspace AI Tools Addendum (last modified 2026-11-24) says a tool
that is, or is driven by, an AI agent "must use a Google MCP" to reach
Workspace services where Google makes one available. Technical enforcement
starts on 2027-02-01. The gateway is such a tool. It ships 23 capability files
that call Google REST APIs directly, 18 of them for services that now have a
hosted MCP server.

## Fail-fast result (2026-12-08)

Connecting `https://calendarmcp.googleapis.com/mcp/v1` through a backend
`oauth:` stanza fails at discovery, before any browser opens. This comes from
reading `origin/main` 3eb4228c27 and fetching Google's live metadata. It has
not been run end to end.

Observed:

1. Google serves protected-resource metadata (RFC 9728) only at the
   path-aware URL `/.well-known/oauth-protected-resource/mcp/v1`. The origin
   form returns 404.
2. `OAuthClient::initialize` (`src/oauth/client/mod.rs:306-317`) strips the
   resource URL to its origin before discovery, gets the 404, falls back to
   the resource host as the authorization server, and gets a second 404 from
   `calendarmcp.googleapis.com/.well-known/oauth-authorization-server`.
3. Google has no dynamic client registration. A pre-registered client id and
   secret are required, and the client must be marked "Use this client for an
   AI-powered agent" in the Google Cloud console.

Inferred, the next failure once (2) is fixed: the metadata advertises
`https://accounts.google.com/`, Google's authorization-server metadata says
`issuer: "https://accounts.google.com"`, and the gateway compares advertised
issuers literally (`src/oauth/metadata.rs:167`, pinned by
`src/oauth/client/tests.rs:1029`).

Unknown until a live run: whether Google accepts the RFC 8707 `resource`
parameter the gateway always sends, whether a refresh token comes back, and
whether the elicitation relay works for Google's confirm-before-send tools.

## Decisions

### D1. Path-aware protected-resource discovery (code)

`initialize` first asks for `well_known_url(resource_url,
"oauth-protected-resource")`, which already inserts the path (RFC 9728 §3.1),
then the origin form, then today's fallback. Any server that publishes only
the path form starts working. No setting.

### D2. Issuer comparison: treat an empty path and `/` as the same URL (code, security-sensitive)

Proposal: when both identifiers have an empty or `/` path, compare them after
dropping that one trailing `/`. RFC 3986 §6.2.3 makes `https://host` and
`https://host/` the same resource, so this lets nothing reach a different
server. Identifiers with a real path (`https://host/tenant/`) stay literal.

This flips `an_issuer_advertised_by_protected_resource_metadata_is_compared_exactly`
(origin vs origin-with-slash), which today pins a refusal on purpose.
Reviewers: say whether that refusal guards something the RFC 3986 argument
misses. The alternative is a per-backend `oauth.issuer` override; it is a new
setting every Google user must type, so it loses unless D2 is unsafe.

### D3. No new settings for the unknowns

The `resource` parameter and refresh tokens get live checks (S3 below), not
knobs. The documented config asks for the `offline_access` scope, which
Google's guide names for refresh tokens. If S3 shows Google refusing
`resource`, the design reopens; it is not patched with a flag.

### D4. Config shape: one ordinary backend per Google server

No new config type. Each server is a normal remote backend:

```yaml
backends:
  google_calendar:
    http_url: "https://calendarmcp.googleapis.com/mcp/v1"
    streamable_http: true
    oauth:
      client_id: "env:GOOGLE_MCP_CLIENT_ID"
      client_secret: "env:GOOGLE_MCP_CLIENT_SECRET"
      scopes:
        - "https://www.googleapis.com/auth/calendar.calendarlist.readonly"
        - "https://www.googleapis.com/auth/calendar.events.readonly"
        - "https://www.googleapis.com/auth/calendar.events.freebusy"
        - "https://www.googleapis.com/auth/calendar.events"
        - "offline_access"
```

The docs list the least-privilege scopes from Google's guide for each server
instead of leaving `scopes` empty, because the metadata's `scopes_supported`
includes full `calendar` access and the gateway adopts it when `scopes` is
empty.

Cost: credentials are keyed by backend and issuer, so each server is its own
browser consent. Most users enable two or three servers. A shared Google
credential across backends is deferred until someone reports the consent count
as a problem (YAGNI).

Simplicity classes:
- `http_url`, `client_id`, `client_secret`: KEEP. Google has no dynamic
  registration, so the client is the user's to supply.
- `scopes`: KEEP, documented per server; empty still works but grants more.
- A Google preset or `google_workspace:` block: CUT. It duplicates the
  backend block for one provider.
- An `issuer` override: CUT unless D2 is rejected.

### D5. Endpoint: `/mcp/v1`, not `/mcp/v1self`

`/mcp/v1` has the send, reply, forward and delete tools; they confirm with
form elicitation, which the gateway relays (`src/gateway/input_bridge.rs`).
`/mcp/v1self` drops those tools. Use `/mcp/v1`; if S5 shows the relay failing,
the docs switch to `/mcp/v1self` and say which tools are lost.

### D6. The 23 REST capability files

The addendum binds where a Google MCP exists for the service, not per
function. So a function the hosted server lacks is lost, not kept on REST.
No mechanism exists to hide a capability file (no field in the capability
schema; the loader reads every file under `capabilities/`), and inventing one
for files that stop working on 2027-02-01 buys nothing. Recommendation: delete
the 18, keep 5.

| File | Hosted replacement | Class |
|---|---|---|
| `google/gmail_search.yaml` | Gmail `search_threads` | Retire |
| `google/gmail_get_message.yaml` | Gmail `get_message` | Retire |
| `google/gmail_labels.yaml` | Gmail `list_labels` | Retire |
| `google/gmail_modify.yaml` | Gmail `update_message_labels` | Retire |
| `google/gmail_batch_modify.yaml` | none (call `update_message_labels` per message) | Retire, lost |
| `google/gmail_get_attachment.yaml` | none | Retire, lost |
| `google/gmail_save_attachment.yaml` | none | Retire, lost |
| `google/gmail_profile.yaml` | People `get_user_profile` (name and email only) | Retire, partial |
| `communication/gmail_send_email.yaml` | Gmail `send_message` | Retire |
| `google/calendar_list_events.yaml` | Calendar `list_events` | Retire |
| `google/calendar_create_event.yaml` | Calendar `create_event` | Retire |
| `google/calendar_free_slots.yaml` | Calendar `suggest_time` | Retire, partial |
| `google/calendar_get_attachment.yaml` | none | Retire, lost |
| `google/drive_list.yaml` | Drive `search_files`, `list_recent_files` | Retire |
| `google/drive_download.yaml` | Drive `download_file_content` | Retire |
| `google/contacts_search.yaml` | People `search_contacts` | Retire |
| `google/contacts_list.yaml` | none (search only) | Retire, lost |
| `google/tasks_list.yaml` | Tasks `list_tasks` | Retire |
| `google/youtube_search.yaml` | no Google MCP exists | Keep |
| `google/youtube_history.yaml` | no Google MCP exists | Keep |
| `google/youtube_subscriptions.yaml` | no Google MCP exists | Keep |
| `google/youtube_subscription_videos.yaml` | no Google MCP exists | Keep |
| `knowledge/gemini_embedding.yaml` | not a Workspace service | Keep |

YouTube stays because the clause applies only where Google makes an MCP
available; revisit if Google ships one.

Decision for the operator: deleting shipped capabilities removes product
surface. Ship the removal in the next release with an UPGRADING note, or hold
it for a major version? Recommendation: next release, because the files stop
working on 2027-02-01 either way.

### D7. Migration for existing users

Existing REST capabilities authenticate with the `oauth:google` token from a
client that is not agent-flagged; Google requires a separate client for agents.
A new UPGRADING section walks through: create an agent-flagged OAuth client,
enable each MCP service and its product API (Google needs both), add the
backends from D4, consent once per server. The old token file stays on disk
untouched; nothing reads it after the capabilities are gone.

### D8. Single-user now; multi-user is an open decision

The backend `oauth:` stanza is one gateway-held credential, and
`src/backend/lifecycle.rs:510` refuses to combine it with
`identity_propagation`. So this design gives one Google account per gateway.
Per-user Google access on a shared gateway needs either `passthrough` (the
client brings its own Google token) or per-user OAuth custody. Neither is
needed for the 2027-01-15 date; a follow-up ticket holds it.

## Also in the implementation round

- Fix `docs/REMOTE_BACKENDS.md:169-177`: its `my_google` example points at
  `https://mcp.googleapis.com/mcp`, which is not a Google endpoint.
- Record the `gws` CLI status on the ticket.

Out of scope, split to their own tickets: refusing a capability with an empty
base URL at load (a loader defect, different cause), and the private
capability repo's Google files.

## Test plan

| # | Check | Pass | Fail |
|---|---|---|---|
| S1 | Unit: a local server publishes only the path-aware metadata | `initialize` succeeds | fails today, must fail before D1 |
| S2 | Unit: advertised `https://h/` vs issuer `https://h`, and the reverse | accepted | |
| S2b | Unit: `https://h/t/` vs `https://h/t` | still refused | accepted |
| S3 | Live, operator consent: Calendar `list_events` via `gateway_invoke` | result, no error; token response has a refresh token | Google refuses `resource` (design reopens) or no refresh token (record, adjust docs) |
| S4 | Live: Gmail `search_threads` | result, no error | |
| S5 | Live: Gmail `send_message` to self through an eliciting client | confirm prompt reaches the client, mail sent | switch to `/mcp/v1self` per D5 |
| S6 | `capabilities/` holds no file calling a Workspace host | `rg` finds only the 5 kept files | |
