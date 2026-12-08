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

Order of lookups in `initialize`:

1. `well_known_url(resource_url, "oauth-protected-resource")`, the
   path-aware form RFC 9728 §3.1 defines.
2. On a fetch or parse failure only, the origin form, as today.
3. Then the existing fallback to the resource origin.

Whichever document is used must name, in its `resource` field, exactly the
identifier its well-known URL was built from (RFC 9728 §3.3): the full
resource URL for the path-aware form, the origin for the origin form. So
today's origin documents keep working, and a document naming anything else is
refused. A mismatch is terminal for that document. It is not a reason to try
the next lookup, because a server that answers with someone else's metadata
must not get a second chance. The origin-as-authorization-server fallback
runs only when both fetches fail or the document names no authorization
server. No setting.

### D2. Issuer comparison stays exact; Google gets an explicit issuer pin

Google's two documents spell its issuer differently (`https://accounts.google.com/`
advertised, `https://accounts.google.com` in its own metadata). The gateway
keeps RFC 8414's exact match, and both pinned tests stay as they are
(`an_issuer_advertised_by_protected_resource_metadata_is_compared_exactly` in
`src/oauth/client/tests.rs`, and the identical-issuer test in
`src/oauth/metadata.rs`).

New optional `oauth.issuer`: when set, it replaces the advertised value as the
base for authorization-server discovery, and the discovered metadata must equal
it exactly. The pin must also match what the protected-resource document
advertises, except for one trailing `/` on an empty path, so a pin can fix
Google's spelling but cannot redirect a backend to a different authorization
server. The pin must be `https` and is compared and stored exactly as typed. The named special
case is a provider whose two documents disagree, today only Google. It stays
unset otherwise, and discovery is automatic as now. The documented Google
config carries it.

Rejected: treating an empty path and `/` as equal (RFC 3986 §6.2.3). One
reviewer accepted it limited to origin-only identifiers; the other blocked it
as loosening issuer binding. Exact matching plus a typed pin keeps the binding
and costs one documented line.

### D3. Keep the refresh token; no settings for the unknowns

Prerequisite, tracked as its own fix: today a refresh response without a
`refresh_token` overwrites the stored one with nothing
(`src/oauth/client/mod.rs:987-997`). Google never returns one on refresh, so
every Google backend would need a new browser consent after its second expiry.
The fix keeps the previous refresh token when the response omits it, with
regression tests for both an omitted and a rotated refresh token. It lands
before any Google backend is documented.

The `resource` parameter and refresh-token issuance get live checks (S3), not
knobs. The documented config asks for `offline_access`, which Google's guide
names for refresh tokens. If S3 shows Google refusing `resource`, or no refresh
token on the first grant, the design reopens; it is not patched with a flag.

### D4. Config shape: one ordinary backend per Google server

No new config type. Each server is a normal remote backend:

```yaml
backends:
  google_calendar:
    http_url: "https://calendarmcp.googleapis.com/mcp/v1"
    streamable_http: true
    oauth:
      enabled: true
      issuer: "https://accounts.google.com"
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

The docs also give a read-only variant per server (Calendar without
`calendar.events`), the redirect URI to register on the Google client, and
the existing boot-time warm start so the first consent does not race a tool
call.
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
- An `issuer` override: KEEP as the D2 special case, unset by default.

### D5. Endpoint: `/mcp/v1`, not `/mcp/v1self`

`/mcp/v1` has the send, reply, forward and delete tools; they confirm with
form elicitation. The gateway proxies `elicitation/create` from backends to
clients (README, "server-to-client requests"), but no Google request has been
traced through it. Gmail send is therefore conditional on S5. Use `/mcp/v1`;
if S5 fails, the docs switch to `/mcp/v1self`. Gmail's cutover then passes on
S3 and S4 alone, `gmail_send_email` becomes "lost", and Calendar loses
`delete_event` (no REST capability deletes events today, so no file changes).
That loss needs the operator's explicit acceptance before Gmail REST goes.

### D6. The 23 REST capability files

The addendum binds where a Google MCP exists for the service, not per
function. So a function the hosted server lacks is lost, not kept on REST.
No mechanism exists to hide a capability file (no field in the capability
schema; the loader reads every file under `capabilities/`). Recommendation:
delete the 18 and keep 5, gated per service. A file goes only after every
replacement named in its row has been called once through the gateway with a
result (S3, S4, S5), and all must be gone before 2027-02-01. A row whose
replacement lives on another server (People for `gmail_profile`) waits for
that server's check too.
How Google enforces technically is not documented beyond the date, so the gate
is the tested replacement, not an assumed cutoff.

| File | Hosted replacement | Class |
|---|---|---|
| `google/gmail_search.yaml` | Gmail `search_threads` (threads, not messages; message ids via `get_thread`) | Retire, partial |
| `google/gmail_get_message.yaml` | Gmail `get_message` | Retire |
| `google/gmail_labels.yaml` | Gmail `list_labels` | Retire |
| `google/gmail_modify.yaml` | Gmail `update_message_labels` | Retire |
| `google/gmail_batch_modify.yaml` | none (call `update_message_labels` per message) | Retire, lost |
| `google/gmail_get_attachment.yaml` | none | Retire, lost |
| `google/gmail_save_attachment.yaml` | none | Retire, lost |
| `google/gmail_profile.yaml` | People `get_user_profile` (name and email only) | Retire, partial |
| `communication/gmail_send_email.yaml` | Gmail `send_message` (conditional on S5) | Retire |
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
surface. Ship each service's removal in the release after its live check
passes, with an UPGRADING note, or hold all of it for a major version?
Recommendation: per-service releases, finished before 2027-02-01.

Deployments gate: the default config also loads
`~/github/mcp-gateway-private/capabilities` when present, and that directory
holds Workspace REST files of its own. A deployment counts as cut over only
when those are retired too (tracked separately, since the directory is not in
this repository).

### D7. Migration for existing users

Existing Workspace REST capabilities authenticate with the `oauth:google`
token, and `gmail_send_email` with `oauth:gmail`, both from clients that are
not agent-flagged; Google requires a separate client for agents. A new
UPGRADING section walks through: create an agent-flagged OAuth client, enable
each MCP service and its product API (Google needs both), add the backends
from D4, consent once per server. `oauth:google` stays in use: the kept YouTube
capabilities still need it. `oauth:gmail` is unused after the cutover; the
gateway leaves the file on disk and the note says the operator may delete it.

### D8. One credential per backend; multi-user is an open decision

Each backend `oauth:` stanza holds its own gateway-held credential, so Gmail
and Calendar could be consented as different Google accounts. The UPGRADING
note tells operators to check the account shown on each consent screen, and S3
confirms the account per backend with that backend's own credential
(Calendar: the primary calendar id from `list_calendars`; Gmail: the
recipient on a `get_thread` of a message sent to self; Drive: the owner in
`get_file_metadata`; People: `get_user_profile`; Tasks: consent screen only).
`src/backend/lifecycle.rs:510` refuses to combine the stanza with
`identity_propagation`. On a gateway that serves more than one person, the
existing per-user OAuth isolation guard (ADR-008 INV-2, switched on in
`src/gateway/server/mod.rs:1745-1754`) already refuses a gateway-held token
that is not marked `shared_account`. The docs say not to set `shared_account`
on a Google backend. So a shared gateway gets refusals, not one person's mail
served to another.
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

## Open decisions (operator)

1. Removal cadence: per-service releases as each live check passes
   (recommended), or one major-version release.
2. A live check still red on 2027-02-01: remove the REST files anyway and
   accept the loss (recommended, since the terms forbid agent REST access
   after that), or keep them past enforcement.
3. Accept the listed capability losses (batch label changes, attachment
   downloads, contacts listing, event attachments, plus send and delete if S5
   fails). Recommended: accept; none has a compliant route.
4. Per-user Google accounts on shared gateways: a follow-up after
   2027-01-15 (recommended), or inside this work.

## Test plan

| # | Check | Pass | Fail |
|---|---|---|---|
| S1 | Unit: a local server publishes only the path-aware metadata | `initialize` succeeds | it fails (it fails today, which is the red test) |
| S1b | Unit: the path-aware document names a different `resource` | refused, and the origin form is not tried | used, or the origin form tried |
| S1c | Unit: path-aware fetch 404, origin document names the origin (today's servers) | used | refused |
| S1d | Unit: path-aware fetch 404, origin document names some other URL | refused | used |
| S2 | Unit: advertised `https://h/`, metadata issuer `https://h`, no pin | refused (both existing tests unchanged) | accepted |
| S2b | Unit: same documents, `oauth.issuer: https://h` | accepted | refused |
| S2c | Unit: pin `https://h`, metadata issuer `https://h/` or another host | refused | accepted |
| S2d | Unit: pin `https://other`, document advertises `https://h/` | refused | accepted |
| S3 | Live, operator consent, per backend (Calendar, Gmail, Drive, People, Tasks) via `gateway_invoke`: call every replacement named in D6 once | each call returns a result; each backend's first grant carries a refresh token; two headless refreshes per backend succeed without a browser; the per-backend account check in D8 shows the intended account | any error: record it; `resource` refused or no refresh token reopens the design |
| S4 | Live: Gmail `search_threads`, then `get_thread` on one hit | both return results | any error |
| S5 | Live: Gmail `send_message` to self through an eliciting client | zero mails before acceptance; exactly one after accepting; zero after decline, cancel or timeout | any other count: switch to `/mcp/v1self` per D5 |
| S5b | Live: Calendar `delete_event` on a test event, same client | event gone only after accepting; still there after decline, cancel or timeout | same as S5 |
| S6 | Effective capability catalog after the change | no capability whose provider calls a Workspace API path (`gmail.googleapis.com`, `tasks.googleapis.com`, `people.googleapis.com`, and `www.googleapis.com` paths under `/calendar/` and `/drive/`); the contacts files are the case that must fail it until retired; the 5 kept ones still load | any Workspace path present, or a kept one missing |

Audience: this design does not claim that a token minted for one Google
backend is unusable on another. Google access tokens are bound to scopes, and
whether Google enforces the RFC 8707 `resource` value is unknown. S3 records
what happens (accepted, refused, or ignored) without gating on it; the design
relies on each backend holding only the scopes it was consented for.
