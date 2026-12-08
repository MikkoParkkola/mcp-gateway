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

### D9. Per-user Google accounts on a shared gateway (reopened by operator decision 4)

Status: design, pending its own review.

Reuse, not a new store. The gateway already has per-user account custody
(`src/personal_accounts/`): encrypted per-user grants keyed by (principal
issuer, principal subject, descriptor, resource, token issuer); single-flight
refresh that keeps an omitted refresh token and fences an account on
`invalid_grant` (`service.rs:261-285, 421-424, 444-455`); a `vault` strategy
that attaches the caller's own token and opens a separate upstream session per
caller (`vault.rs:113-172`, `backend/pool.rs:30-43`). A backend opts in with
`account: <descriptor>`, which compiles to `identity_propagation { strategy:
vault, required: true, session_mode: per_user }`
(`src/config/account_bindings.rs:116-200`). What is missing is the front door:
nothing creates a grant. ADR-008 deferred that as its Slice C; this section
designs it.

Config on a multi-user gateway: one `personal_managed` entry per Google server
under `accounts.descriptors`, using the field set the loader already validates
(the Google example in `src/config/descriptor_config_tests.rs:75-90`). Per
server: `resource` is the server's MCP URL; issuer, authorization, token and
revocation endpoints are Google's; the client is the agent-flagged one;
`redirect_uri` is the gateway's `/accounts/callback`; scopes are D4's list;
`send_resource_parameter` is `false` until S3 shows Google accepts it. The
backend entry keeps `http_url` and `streamable_http`, and adds
`account: <descriptor name>` in place of `oauth:`.

Endpoints and the issuer are configured, compared exactly and pinned at start
(`provider.rs:200-280`), so D1 and D2 do not apply on this route. Single-user
gateways keep the D4 `oauth:` stanza: their callers carry no verified identity,
which this route needs. The two routes serve different deployments; neither
duplicates the other.

**The consent journey (new code).** A grant is published only after the
gateway principal who asked for it has approved the Google account it binds.
A connect link on its own can at most create a pending grant that its owner
is then shown and can refuse.

1. **Offer.** `VaultStrategy::prepare` keeps the custody outcome's type
   instead of flattening it into a generic refusal. Only the connectable
   states, no grant and reconnect-required, produce an offer. The refusal
   carries a link the gateway built: `https://<gateway>/accounts/connect/<nonce>`.
2. **Nonce.** 256 random bits, held in gateway memory next to the caller's
   account key, the descriptor, a PKCE verifier and the `ConsentExpectation`
   captured at offer time (the full current state, including revoked and
   reconnect-required). It works once and expires after 10 minutes. The table
   is bounded at 8 open offers per account key and 10,000 in total; the oldest
   offer is dropped first. Nothing is signed: `deployment: single_process` is
   the only supported mode, so a table in memory is enough.
3. **Browser leg.** Exactly two routes skip gateway authentication:
   `GET /accounts/connect/<nonce>` and `GET /accounts/callback`. Neither can
   publish anything. Connect redirects to the descriptor's authorization
   endpoint with `state=<nonce>`, the PKCE challenge, the descriptor's scopes
   plus `openid email`, and `login_hint` when the caller's identity carries an
   email. For `provider: google` it also adds `access_type=offline` and
   `prompt=consent`, taking the signal from the existing `provider` field.
   Both pages send `Referrer-Policy: no-referrer`, and the nonce, code and
   tokens are kept out of request logs.
4. **Callback.** It consumes the nonce and exchanges the code over the
   personal-account provider's pinned HTTPS transport, using its existing
   token-response decoder. It refuses, commits nothing and revokes the token
   just issued when any of these holds:
   - the response has no refresh token;
   - the granted scopes reach beyond the descriptor's list plus
     `openid email`;
   - the ID token does not verify. It is checked with the key server's
     existing OIDC verifier: issuer is the descriptor's issuer, audience is
     the client id, signature checks against Google's JWKS.
   The Google `sub` and verified email come from that ID token, never from the
   page. The result is a **pending** grant, keyed by the account key.
5. **Approval.** The pending grant is published through the existing
   `commit_grant_if` with the expectation captured at offer time:
   - automatically, when the ID token has `email_verified: true` and its
     email equals the caller's verified gateway email (compared
     case-insensitively);
   - otherwise only when the same authenticated principal approves it. The
     caller's next call to that backend is refused with "approve binding
     Google account `<email>`", and they approve through the
     `gateway_accounts_approve` tool, or decline. Any other principal can
     neither see nor approve it, because pending grants are keyed by account
     key.
   If `commit_grant_if` refuses because the state moved since the offer, the
   newly issued token is revoked and nothing is published.
6. **Disconnect.** `DELETE /accounts/<descriptor>` needs the caller's gateway
   credential. It first fences the grant and every open offer for that account
   key, then POSTs the grant's refresh token to the pinned revocation endpoint.
   The grant is removed only after Google accepts. On failure the account stays
   fenced (unusable), the error is reported and DELETE can be retried. Google
   revokes per user and client, so revoking one descriptor's token can end the
   grants of other descriptors that share the client id. Disconnect therefore
   fences every descriptor of that principal with the same client id; each one
   then needs a fresh connect. The live check L2 confirms that boundary.

Rejected alternative: making the browser prove the gateway identity itself
(a gateway-hosted login against each principal's identity provider). It binds
the link more tightly, but needs the gateway registered as a login client with
every identity provider, which is new configuration per issuer. Approval
before publish gives the same guarantee, a leaked link alone binds nothing,
without that configuration.

**The shared-token guard.** No code change. `enforce_oauth_isolation_for`
(`src/gateway/meta_mcp/mod.rs:1110-1150`) lets a call through on a multi-user
gateway when it carries a per-user credential, or when the backend's gateway
`oauth:` login is marked `shared_account: true` (an operator-blessed shared
service account). It refuses other gateway-held logins there. A `vault` backend
cannot also carry `oauth.enabled` or `shared_account`
(`account_bindings.rs:237-247`). The docs state the rule: a personal Google
login on a shared gateway uses `account:`; `shared_account` is only for a
genuine shared mailbox or calendar.

**Callers without a verified identity.** Static API keys produce no
`VerifiedIdentity` (`src/gateway/auth.rs:991-1000`), and the dashboard
bootstrap cookie does not produce one either, so `vault` refuses both. Per-user
Google needs the key server's OIDC identity or the Open WebUI adapter, and the
refusal says so.

**Refresh and sessions (two small changes to existing code).**
- Google's refresh reply can list scopes the stored grant lacks: `openid`, or
  scopes the same client was granted for another server. Today that trips
  `ScopeBroadeningRefused` (`service.rs:397-412`), which keeps the expired
  token and does not fence. Change: scopes outside the descriptor's list plus
  `openid email` are dropped before the comparison. A real widening of the
  descriptor's own list fences the account into the reconnect offer.
- The per-user pool slot is keyed with the token revision (`vault.rs:220-228`),
  so each hourly refresh would open a new upstream MCP session. Change: the
  pool slot drops the revision, and the result-cache binding keeps it.

**Docs.** `docs/MULTI_USER.md:161-163` calls `vault` not configurable; it
becomes the documented route for personal Google accounts.

**Tests for D9.** Every pass column is required in full; any other outcome
fails.

| # | Check | Pass |
|---|---|---|
| U1 | Fake authorization server; caller A with no grant calls a Google backend | refusal carries a gateway-built connect link; backend not called |
| U2 | A completes connect and callback; ID token email matches A's | grant published under A's key with a refresh token; A's next call carries A's token |
| U3 | B calls the same backend after U2 | B gets its own offer; A's token is never attached for B |
| U4 | B opens A's link and completes consent as B's Google account (email differs from A's) | grant only pending; A is asked to approve `B-email`; A declines and nothing is published; B never sees or approves it |
| U5 | Nonce replayed, expired, unknown, or past the table bound at callback | refused, nothing pending or published |
| U6 | Token response without a refresh token, with an extra scope, or with an ID token of the wrong audience | refused, nothing committed, the issued token revoked |
| U7 | A second connect for A finishes after the first, or after a disconnect | `commit_grant_if` refuses the stale expectation; the new token is revoked |
| U8 | Authorize URL for `provider: google` | `access_type=offline`, `prompt=consent`, PKCE S256, `openid email`, `login_hint` all present |
| U9 | Refresh reply with reordered scopes, or an extra `openid` | grant stays usable |
| U10 | Refresh reply adding a scope that is in no descriptor | refused; the account is fenced into the reconnect offer |
| U11 | Two refreshes for one caller with no idle gap | one upstream session open in total |
| U12 | Fake revocation endpoint; A calls DELETE | the POSTed body is A's refresh token; grant removed only after a 200; on a 500 the account stays fenced and DELETE can retry |
| U13 | Static API-key caller, and dashboard cookie, on a `vault` backend | refused, naming the identity requirement |
| L1 | Live: two real Google accounts on one gateway via OIDC identities | each sees only their own calendar; two hourly refreshes each without a browser |
| L2 | Live: disconnect one of two descriptors sharing a client id | record whether the other grant survives; disconnect's fencing rule matches what Google does |

## Also in the implementation round

- Fix `docs/REMOTE_BACKENDS.md:169-177`: its `my_google` example points at
  `https://mcp.googleapis.com/mcp`, which is not a Google endpoint.
- Record the `gws` CLI status on the ticket.

Out of scope, split to their own tickets: refusing a capability with an empty
base URL at load (a loader defect, different cause), and the private
capability repo's Google files.

## Operator decisions (2026-12-08)

1. Removal cadence: each service's REST files go in the release after its
   live check passes, all before 2027-02-01.
2. A live check still red on 2027-02-01: the REST files are removed anyway.
3. The listed capability losses are accepted: batch label changes, attachment
   downloads, contacts listing, event attachments, plus send and delete if S5
   fails.
4. Per-user Google accounts on shared gateways are in this work. This reopens
   D8; the per-user section is pending its own review.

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
