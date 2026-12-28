<!--
SPDX-FileCopyrightText: 2026 Mikko Parkkola
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Google Workspace through Google's hosted MCP servers

Note for 4.0.0: carried from `main` as written, except that D6 no longer gives the path of a private capabilities folder. 4.0 already does the D1 lookup, and it accepts Google's two issuer spellings by itself, so the `oauth.issuer` setting of D2 does not exist there.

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

The document's `resource` field must name this backend (RFC 9728 §3.3).
For the path-aware form that means the full resource URL. For the origin form
it means the origin or the full resource URL: many servers publish an
origin-level document naming their MCP endpoint, and both values identify this
backend. One trailing `/` is ignored. Anything else is refused. A mismatch is
terminal for that document. It is not a reason to try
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
| `communication/gmail_send_email.yaml` | Gmail `send_message` (conditional on S5) | Removed in 4.0.0: it could not send |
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
| `google/youtube_history.yaml` | no Google MCP exists | Removed in 4.0.0 |
| `google/youtube_subscriptions.yaml` | no Google MCP exists | Keep |
| `google/youtube_subscription_videos.yaml` | no Google MCP exists | Removed in 4.0.0 |
| `knowledge/gemini_embedding.yaml` | not a Workspace service | Keep |

YouTube stays because the clause applies only where Google makes an MCP
available; revisit if Google ships one.

Decision for the operator: deleting shipped capabilities removes product
surface. Ship each service's removal in the release after its live check
passes, with an UPGRADING note, or hold all of it for a major version?
Recommendation: per-service releases, finished before 2027-02-01.

Deployments gate: the default config also loads
a private capabilities folder when present, and that directory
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

Status: superseded. The pairing-code journey below failed its confirmation
review: redeeming the code inside the agent session lets an agent bind the
wrong Google account. The operator chose a gateway-hosted browser sign-in
against the user's own identity provider, then Google consent, binding only on
an exact issuer and subject match, with no agent-callable step. That design is
tracked separately. The reuse analysis, the guard, refresh and session notes
below still hold; the journey itself does not.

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

**The consent journey (new code).** Publishing a grant takes two proofs from
two places. The browser proves who consented at Google. The authenticated
gateway session proves who asked, by handing back a one-time pairing code that
only the consenting person ever saw. A connect link alone publishes nothing.
There is no automatic approval path.

1. **Offer.** `VaultStrategy::prepare` keeps the custody outcome's type rather
   than flattening it into one refusal. Only the connectable states, no grant
   and reconnect-required, produce an offer: a refusal carrying a link the
   gateway built, `https://<gateway>/accounts/connect/<nonce>`.
2. **Offer row.** One row per offer, in gateway memory: the nonce (256 random
   bits), the caller's account key, the descriptor, a PKCE verifier, the
   `ConsentExpectation` captured now (the full current state, revoked and
   reconnect-required included), and the account key's grant generation.
   Rows expire 10 minutes after creation. At most 8 per account key and 10,000
   in total; the oldest is evicted first. `deployment: single_process` is the
   only supported mode, so nothing needs signing.
3. **Browser leg.** Two routes skip gateway authentication, and neither can
   publish: `GET /accounts/connect/<nonce>` and `GET /accounts/callback`.
   Connect redirects to the descriptor's authorization endpoint with
   `state=<nonce>`, the PKCE challenge, the descriptor's scopes plus
   `openid email`, and `login_hint` when the identity carries an email. With
   `provider: google` it adds `access_type=offline` and `prompt=consent`;
   the signal is the existing `provider` field. Both pages send
   `Referrer-Policy: no-referrer`. Nonce, code, pairing code and tokens never
   reach request logs.
4. **Callback.** It looks up the row by `state` and exchanges the code over
   the personal-account provider's pinned HTTPS transport and token decoder.
   It refuses, and keeps nothing, when:
   - the response has no refresh token;
   - the granted scopes miss any scope the descriptor requires, or include
     a scope outside the descriptor's list plus `openid email`;
   - the ID token fails the key server's existing OIDC verifier (issuer is
     the descriptor's issuer, audience is the client id, signature checks
     against Google's JWKS).
   On success the tokens and the verified Google issuer, `sub` and email are
   written into that offer row only; nothing touches custody yet. The page
   shows the Google email and a pairing code: 8 characters from an unambiguous
   alphabet, single use, valid 5 minutes. It tells the person to give the
   code to their own agent session.
5. **Pairing.** The requesting principal calls `gateway_accounts_pair` with
   the code. It publishes only if all of these hold:
   - the caller's account key equals the row's;
   - the code matches and is live;
   - the account key's grant generation still equals the row's.
   It then publishes through the existing `commit_grant_if` with the
   row's expectation, storing the Google `sub` with the grant, and deletes the
   row. A wrong code counts against a limit of 5 tries per row, after which the
   row is deleted. Who can defeat this: someone who both holds the link and is
   handed the code by the requester. The phishing case, an attacker's link
   consented to by a victim, needs the victim to give the attacker the code;
   the page says "give this only to your own session".
6. **Discarding unpublished tokens.** Decline, expiry, eviction, a failed
   pairing, and a refused `commit_grant_if` all delete the row and drop its
   tokens locally. They are not revoked upstream: Google revokes per user and
   client, so revoking a discarded token could end an approved grant for the
   same Google account. L2 measures the boundary; if it shows revocation is
   token-scoped, discarded tokens get revoked too.
7. **Disconnect.** `DELETE /accounts/<descriptor>` needs the caller's gateway
   credential. It advances the account key's grant generation first. The
   generation lives in custody and survives grant removal, so every open row,
   including one mid-exchange, fails at pairing. It then sends the grant's
   refresh token to the pinned revocation endpoint (form-encoded `token=`).
   The grant is removed only after Google answers 200. On failure the account
   stays fenced and unusable, the error is reported, and DELETE can retry;
   publication for that account key stays blocked until it succeeds. Grants of
   the same principal with the same client id and the same Google `sub` are
   fenced too, since Google may revoke them together.

Rejected alternatives:
- **Auto-approval on matching email.** A matching email doesn't prove one
  owner, and the gateway identity may carry no verified email.
- **Approval by the agent's credential.** An agent, or an injected prompt
  driving it, could approve its own binding.
- **Browser-side gateway login.** It needs the gateway registered as a login
  client with every identity provider, which is new configuration per issuer.
  The pairing code gives the same "a link alone binds nothing" guarantee
  without that.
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
- Scope check on refresh. `openid` and `email` are ignored in the comparison.
  A refreshed grant that lacks a scope the descriptor requires, or carries a
  scope in no descriptor that shares this client id, is fenced into the
  reconnect offer and its access token is not used. Scopes from a sibling
  descriptor on the same client id are tolerated: that is the shared-client
  case. Today any of these trips `ScopeBroadeningRefused`
  (`service.rs:397-412`), which neither fences nor recovers.
- Session pooling. The per-user pool slot is keyed by the grant generation
  instead of the token revision (`vault.rs:220-228`). Routine refreshes keep
  the upstream MCP session; reconnect or disconnect changes the generation,
  and sessions of the old generation are evicted. Each request still carries
  the access token custody just released. The result-cache binding keeps the
  token revision.
**Docs.** `docs/MULTI_USER.md:161-163` calls `vault` not configurable; it
becomes the documented route for personal Google accounts.

**Tests for D9.** Every pass column is required in full; any other outcome
fails.

| # | Check | Pass |
|---|---|---|
| U1 | Fake authorization server; caller A with no grant calls a Google backend | refusal carries a gateway-built connect link; backend not called |
| U2 | A completes consent, then pairs with the code from the page | grant published under A's key with a refresh token and the Google `sub`; A's next call carries A's token |
| U3 | B calls the same backend after U2 | B gets its own offer; A's token never attached for B |
| U4 | B opens A's link and consents; B tries to pair with the code | B's pair refused (different account key); A without the code cannot pair; nothing published; row expires and its tokens are dropped |
| U5 | Wrong code 5 times; code after 5 minutes; nonce replayed, unknown, or evicted | refused, nothing published, row deleted |
| U6 | Token response with no refresh token, with a missing required scope, with an extra scope, or with an ID token of wrong audience | refused, nothing kept |
| U7 | Two connects for A; the second pairs after the first | the second's `commit_grant_if` refuses the stale expectation; its tokens dropped |
| U8 | Disconnect while a row is unused, mid-exchange, and holding unpaired tokens | all three fail at pairing; nothing published |
| U9 | Authorize URL for `provider: google` | `access_type=offline`, `prompt=consent`, PKCE S256, `openid email`, `login_hint` all present |
| U10 | Refresh reply with reordered scopes, or extra `openid` | grant stays usable |
| U11 | Refresh reply with a scope in no descriptor, or missing a required one | account fenced into the reconnect offer; that access token never sent upstream |
| U12 | Two refreshes for one caller, no idle gap | one upstream session; the upstream sees the new access token after each refresh |
| U13 | Fake revocation endpoint; A calls DELETE | body is form-encoded `token=<A's refresh token>`; grant removed only after 200; on 500 the account stays fenced, pairing is blocked, and DELETE retries |
| U14 | Static API-key caller, and dashboard cookie, on a `vault` backend | refused, naming the identity requirement |
| L1 | Live: two real Google accounts on one gateway via OIDC identities | each pairs and sees only their own calendar; two hourly refreshes each without a browser |
| L2 | Live: revoke one of two tokens for the same Google account and client | record whether the other survives; set the discard and disconnect rules from it |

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
