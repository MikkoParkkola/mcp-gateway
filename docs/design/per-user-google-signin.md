<!--
SPDX-FileCopyrightText: 2026 Mikko Parkkola
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Per-user Google accounts: browser sign-in, then consent

Note for 4.0.0: carried from `main` as written, and not what 4.0 ships. 4.0 already creates grants, through its hosted routes under `/accounts/v1/`, and verifies the Google account at the callback (#5774).

Status: design, awaiting review.

## Problem

On a gateway that serves several people, each person must reach Google's
hosted Workspace MCP servers with their own Google account. Per-user custody
already exists (`src/personal_accounts/`): encrypted grants keyed by the
caller's verified issuer and subject (`identity::account_key`), single-flight
refresh, the `vault` strategy that attaches the caller's token, per-user
upstream sessions, and the isolation guard that refuses shared gateway-held
logins. Nothing creates a grant: no route runs a consent, and
`commit_grant_if` has no production caller.

The earlier pairing-code design failed review. Redeeming a code inside the
agent session let an agent, or a prompt injection driving it, bind a Google
account that never proved it belongs to the requester.

## Decision (operator, 2026-12-08)

The browser proves who it is before it may bind anything. The person signs
in to their own identity provider (the issuer the key server already trusts
for them) through the gateway, then grants Google consent. A grant is bound
only when the browser-proven issuer and subject equal the requester's. No step
can be called by an agent.

## Shape: one Google account per person, one grant

Every Google MCP backend on a gateway points at the same `provider: google`
descriptor (`account: google_workspace`). Each person consents once and holds
a single Google grant. That descriptor carries the union of scopes its
backends need, with one OAuth client in one Cloud project; a second
`provider: google` descriptor refuses startup.

The reason is revocation reach. Google ends a user's tokens for an entire
Cloud project at once. With a single descriptor, one disconnect maps to one
grant per person, and refresh replies are judged against one scope list.
Several descriptors would tie both answers to project boundaries invisible to
the gateway.

## Flow

The agent gets a refusal containing a link. From there everything runs in the
browser, and each step is checked against one server-side offer row.

1. **Offer.** `VaultStrategy::prepare` stops collapsing custody outcomes into
   `PropagationError::Refuse(String)` and keeps their type. Offers are minted
   only if three things hold: the connect routes are on, the caller's issuer
   has a `login` client, and custody reports `ConnectOffer` (no grant) or
   `ReconnectRequired`. Every other outcome (revoked, scope refusal, lease
   retirement, store failure) stays a plain refusal. An offer already live
   for this account key is handed out again rather than minting a second.
   The gateway alone builds the link,
   `https://<public_url>/accounts/connect/<offer_id>`.
2. **Offer row**, kept in memory under SHA-256(`offer_id`). Each random value
   comes from the OS CSPRNG at 256 bits: offer id, IdP `state` and `nonce`,
   Google `state`, both PKCE verifiers, browser binder, result id. Beside them:
   the caller's `AccountKey`, the requester's identity claims used for
   matching, the `ConsentExpectation` captured at this moment with the
   account key's generation, and a phase (`offered`, `claimed`, `proven`,
   `exchanging`, `sealed`). A row expires after 10 minutes; caps are 8 per
   account key and 10,000 overall, evicting the oldest. A row in `exchanging`
   is never evicted and ends only as `sealed` or as a terminal refusal; one
   account key may have only one such row.
3. **`GET /accounts/connect/<offer_id>`** leaves server state alone. It hands
   the browser a fresh binder in the per-offer cookie
   `__Host-mcpgw-<16 hex of the binder hash>` (`Secure`, `HttpOnly`,
   `SameSite=Lax`, `Path=/`). The page reads "Connect your Google account. You
   will sign in to <IdP name> first", with a single button. The button submits
   a same-origin form whose hidden field repeats the binder (double submit).
4. **`POST /accounts/connect/<offer_id>`** accepts only when cookie and form
   field agree. It flips an `offered` row to `claimed` and keeps the binder's
   hash. Another browser, or a repeated post, sees "already in use"; separate
   offers in one browser never share a cookie. It then sends the browser to
   the IdP authorization endpoint with:
   - `response_type=code`;
   - `scope=openid email`, or `openid profile email` for Entra;
   - the IdP `state` and `nonce`;
   - PKCE S256;
   - `prompt=login`.

   No `login_hint` goes out here: this page has no authentication behind it.
5. **`GET /accounts/login/callback`.** First, without consuming anything:
   - cookie equals the row's binder;
   - phase is `claimed`;
   - IdP `state` is an exact match.

   If any of these fails, the row is untouched and a generic error page
   appears, with no result record. Once they pass, the state is consumed, and
   every later failure deletes the row and lands on a result page.

   The code goes to the IdP token endpoint with the PKCE verifier and the
   login client's credentials. The returned ID token must pass the key
   server's `OidcVerifier` (signature, issuer, expiry, age), and also:
   - `aud` must be exactly the login client id; a single-element array is
     fine, any other array fails;
   - `azp`, if present, must equal that id;
   - `nonce` must equal the row's;
   - with `allowed_domains` configured, `email_verified` must be `true` and
     the email domain must equal one listed domain exactly.

   The login identity is then compared with the requester using the issuer's
   subject rule (see Configuration). A match sets phase `proven` and moves on
   to Google; a mismatch ends the flow with a "did not match" result.
6. **Google consent.** The browser goes to the descriptor's authorization
   endpoint with:
   - the Google `state` and the second PKCE challenge;
   - the descriptor's scopes plus `openid email`;
   - `access_type=offline` and `prompt=consent select_account`;
   - `login_hint` set to the identity just proven.
7. **`GET /accounts/callback`.** Pre-checks, consuming nothing:
   - the cookie;
   - phase `proven`;
   - an exact Google `state`.

   A failure leaves the row as it was, behind the generic error page. On
   success the row enters `exchanging` and the account's expectation is read
   afresh; any movement since the offer ends the flow. The code exchange uses
   the personal-account provider's pinned transport with redirects turned
   off. This is a new `authorization_code` call beside the existing refresh.

   Nothing is kept and nothing revoked when:
   - the reply carries no refresh token;
   - a required scope is absent;
   - a scope falls outside the descriptor's list plus `openid email` (Google's
     documented aliases `userinfo.email` and `userinfo.profile` normalized
     first);
   - the Google ID token fails verification: issuer is the descriptor's,
     audience is exactly its client id, `azp` agrees, signature checks against
     that issuer's JWKS.

   When a disconnect fence covers the returned Google `sub`, the fresh token
   is revoked, because that user's disconnect is already running, and the flow
   ends. Otherwise `commit_grant_if` publishes. In one step under the
   authority lock it checks the generation, the fence, the expectation, and
   that the row is still `exchanging`. The Google `sub` is stored on the
   grant, and the row turns `sealed`.
8. **Result.** Success and every terminal refusal answer `303 See Other`
   pointing at `/accounts/result/<result_id>`, which keeps codes and state out
   of the address bar. The record holds only the outcome and the bound Google
   email (HTML-encoded on display), opens once, and expires in 2 minutes. The
   terminal redirect stretches the binder cookie to that expiry; viewing the
   result deletes the cookie.

Rules for every browser page:
- Response headers: `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  CSP `default-src 'none'; form-action 'self'; frame-ancestors 'none'`.
- Redirect targets are assembled by a URL encoder from configured or
  discovered endpoints only; request input never picks one.
- Secrets of the flow stay out of application logs, traces and the access
  log: offer ids, codes, state, nonces, binders, cookies, tokens. Logged URLs
  pass through `redact_url_for_diagnostics`.

ADR-008 asks for state signed with `GatewayKeyPair`; this design keeps it
unsigned on purpose. Each state is 256 random bits that only means something
next to its server-side row, and only `deployment: single_process` is
supported, so a signature would add a key to look after without proving more
than the lookup already does.

## Configuration

Each trusted identity provider may get one optional block inside its existing
key-server entry:

```yaml
key_server:
  oidc:
    - issuer: "https://login.example.com"
      audiences: ["mcp-gateway"]
      login:
        client_id: "mcp-gateway-browser-login"
        client_secret: "env:IDP_LOGIN_CLIENT_SECRET"
```

- `login.client_id` and `login.client_secret`: KEEP. Every IdP issues its own
  client, and no discovery reveals it. The secret accepts `env:NAME`.
- Client separation, enforced at startup: no login client id and no
  descriptor client id may appear in any provider's `audiences`, and the two
  kinds may not equal each other. On the bearer path, a token is refused when
  its `aud` or `azp` is a login client id or a descriptor client id. So a
  browser login token, and a Google consent token, can never act as a gateway
  credential.
- Redirect URIs: AUTOMATE, from `server.public_url`. The login callback is
  `<public_url>/accounts/login/callback`. When the connect routes are on, the
  Google descriptor's `redirect_uri` must be exactly
  `<public_url>/accounts/callback`, or startup is refused. The routes are off
  when `public_url` is missing, or is neither `https` nor loopback.
- Endpoints: AUTOMATE, from each provider's OIDC discovery document. The
  discovery fetch:
  - is HTTPS with HTTP redirects disabled;
  - must return an `issuer` exactly equal to the configured one (the rule
    `validate_discovery_document` already applies to JWKS);
  - must give HTTPS `authorization_endpoint` and `token_endpoint` values.

  Otherwise that provider's `login` is refused at startup, so its secret is
  never sent anywhere unchecked. Token exchanges also run with redirects off.
- A long-lived browser session: CUT. One offer row and one per-offer cookie
  carry the proof.

Subject matching, picked from the issuer and never configured:

- Default rule: the login token's `(iss, sub)` must equal the requester's.
- Microsoft Entra: an issuer on `login.microsoftonline.com`, or a
  sovereign-cloud equivalent, with a `/{tenant}/v2.0` path. Entra's `sub`
  differs per application. Microsoft's ID-token reference, read 2026-12-08,
  calls `oid` "the immutable identifier", says every app signing in a user
  sees the same `oid`, and recommends `oid` with `tid` for identity shared
  across services. So for Entra the match requires:
  - equal `iss`;
  - `tid` equal to the requester's and to the tenant in the issuer path;
  - equal `oid`.

  Another tenant never matches, because `oid` changes per tenant by design.
- What the Entra rule needs:
  - The key server keeps `oid` and `tid` from verified bearer ID tokens as
    new optional fields on `VerifiedIdentity`; the account key is still the
    requester's `(iss, sub)`.
  - The login leg asks for `openid profile email` on Entra, because `oid`
    requires `profile`.
  - A requester whose bearer token lacks `oid` is told the bearer app must
    request `profile`. There is never a fallback to `sub`.
- Any other IdP that hands one person different subjects in the two flows
  fails setup check L3, so it fails closed: no binding is possible until
  that is fixed.

## Generation, so stale flows cannot publish

Today `ConsentExpectation::Absent` has no version, and revoking a key that was
never committed does nothing, so a first-time connect has no fence. Each
account key gains a durable `authorization_generation` in custody that exists
even without a grant (a tombstone). Every expectation captures it, `Absent`
included. Disconnect and reconnect-required both bump it. `commit_grant_if`
checks generation, disconnect fence and expectation together under the
authority lock it already holds.

## Disconnect

`DELETE /accounts/google_workspace` needs the caller's gateway credential.
Disconnects touching one Google `sub` run one at a time.

1. One durable transition under the authority lock, written before Google is
   contacted:
   - the caller's grant becomes `Revoked`, so `prepare` stops releasing it
     immediately;
   - its generation is bumped;
   - a disconnect fence is recorded for its Google `sub`, with
     revocation-pending;
   - every other principal's grant holding that same Google `sub` also
     becomes `Revoked`, with its generation bumped. With one Google
     descriptor these share the Cloud project, so Google's revoke reaches
     them too.

   After a restart, the fence and `Revoked` states are reloaded before any
   callback is served.
2. Pooled upstream sessions of those grants are aborted. A request that had
   already been handed a credential before step 1 may finish; nothing new
   starts.
3. The caller's refresh token is POSTed, form-encoded `token=`, to the
   revocation endpoint, with redirects off.
4. On `200`, the fence's pending flag clears and the affected grants turn
   from `Revoked` into `ReconnectRequired`, so their holders see a reconnect
   offer next time. No record is deleted that the revocation did not cover.
5. On anything else the fence stays pending, the grants stay unusable, the
   error is reported, and DELETE can be retried. A `400` is handled this way
   until live check L2 shows the exact code Google returns for an
   already-revoked token; only that code will then count as done.

Unpublished tokens that a flow discards are never revoked upstream, because
Google would end the user's published grant along with them. The one
exception is step 7's fenced callback: there the user's disconnect is already
running.

## Refresh and sessions

- Refresh replies are judged against the descriptor's scope list. `openid`,
  `email` and their documented aliases are ignored. A reply with no `scope`
  field keeps the last validated set. A reply missing a required scope, or
  carrying any other scope, fences the grant into reconnect, and its access
  token is never released. Today such replies trip `ScopeBroadeningRefused`,
  which neither fences nor recovers.
- Pool slots key on the grant generation rather than the token revision.
  Routine refreshes therefore reuse the upstream MCP session, a reconnect
  starts a fresh one, and fencing or removing a grant aborts its sessions.

## Audit

With the transparency log enabled, these are recorded with the account-key
digest and a reason: each published grant, each disconnect, and each refused
binding (identity mismatch, scope or token refusal, fence hit). Tokens, codes
and URLs are never recorded.

## Tests

Each pass cell must hold completely.

| # | Check | Pass |
|---|---|---|
| T1 | Caller A without a grant calls a Google backend | refusal carries a gateway-built link; backend untouched |
| T1b | Custody says Revoked, scope refusal, lease retirement or store failure; or routes off; or the issuer has no `login` | plain refusal, no row, no link |
| T1c | A calls twice while an offer is live | the same link both times |
| T2 | A confirms, signs in to the IdP as A, consents | grant published under A's key; A's next call carries A's token |
| T3 | B opens A's link, confirms, signs in to the IdP as B | row deleted, nothing kept, result says mismatch, link dead |
| T4 | A clicks B's link and signs in as A | row deleted, nothing kept |
| T5 | GET on the link | no server state changes |
| T6 | POST without the cookie, or with a binder that differs from the form; a second browser after a claim; two offers in one browser | refused, refused, "already in use", separate cookies |
| T7 | Login callback with no cookie, wrong phase, or wrong state | row unchanged, generic page, no result record |
| T7b | Login callback with a wrong nonce, an `aud` array with an extra member, a mismatched `azp`, unverified email or inexact domain on a restricted provider | row deleted, result says refused, nothing kept |
| T8 | Google callback with a wrong state, or before `proven` | row unchanged, generic page |
| T8b | Google callback replayed after success | nothing to commit |
| T9 | Google reply missing the refresh token; missing or extra scope; wrong-audience ID token; `email` returned as `userinfo.email` | first three refused with nothing kept or revoked; the alias accepted |
| T10 | Two offers for A both reach `exchanging` | one exchanges, the other is refused |
| T10b | Eviction pressure while a row is `exchanging` | that row survives until sealed or refused |
| T11 | Disconnect during an open offer, then the offer finishes | publication refused by generation |
| T12 | A first-time connect, then a fence while the key had no grant | publication refused by the tombstone |
| T13 | Disconnect paused before Google answers | `prepare` refuses during and after; sessions aborted |
| T14 | Revoke answers 200, 400, transport failure; a restart mid-revoke | 200 clears pending and turns the grants `ReconnectRequired`; the others stay fenced and retryable; the fence survives a restart |
| T15 | A and B bound to the same Google `sub`; A disconnects | both revoked; a callback for that `sub` during the fence revokes its new token and publishes nothing |
| T16 | Startup with a login or descriptor client id in `audiences`, the two equal, a second `provider: google` descriptor, discovery over http, a discovery redirect, or an issuer mismatch | refused |
| T17 | A login ID token, and a Google ID token, used as gateway bearers (by `aud`, and by `azp`) | all refused |
| T17b | Entra-shaped issuer: `sub` differs, `tid` and `oid` match | bound |
| T17c | Entra-shaped issuer: `oid` differs, `tid` differs from the path or the requester, or the bearer token lacks `oid` | refused, no fallback to `sub` |
| T17d | Non-Entra issuer: same `oid`, different `sub` | refused |
| T18 | Refresh replies: reordered scopes, an added `openid`, no `scope` field, a scope outside the list | the first three usable; the last fenced, token withheld |
| T19 | Routes on with a Google `redirect_uri` other than `<public_url>/accounts/callback`; `public_url` missing or http off-loopback | startup refused; routes off |
| T20 | Headers, access log and traces across success and every refusal | headers present; no flow secret anywhere |
| L1 | Live: two real users on one gateway, each through the IdP and Google | each sees only their own calendar; two hourly refreshes without a browser |
| L2 | Live: revoke, then revoke again | record Google's codes; set the 400 rule from them |
| L3 | Live, per IdP before rollout: one person through the bearer flow and the browser login | the issuer's subject rule matches; otherwise that IdP cannot bind |

## Open items from the final review (fixed in the first implementation PR)

Round 3 of review found no break in the mechanism (browser sign-in, then
consent, bound on the issuer's subject rule). The items below are
specification gaps inside it. Each gets a named test and its fix in the first
implementation PR; none reopens the design.

| # | Item | Fix | Test |
|---|---|---|---|
| O1 | The Google account bound is whichever one the proven person selects in their browser, so a browser signed in to someone else's Google session could bind it | Every connect shows Google's account chooser and asks for the ID token's `auth_time` (the `claims` parameter). When Google sends it, the login may be at most 60 s older than the start of the flow. Google sends it only for an app that is published, verified and has "Session age claims" switched on; for any other app, which includes most self-hosted setups, the login's age is unknown and is not checked. When the IdP is Google itself, the Google `sub` must equal the requester's. With `allowed_domains`, the Google `hd` claim must be an allowed domain. An account without `hd` passes only with a verified `gmail.com` or `googlemail.com` address whose domain is allowed; an `hd` that is present as JSON `null` is refused, also for such an address | `google_consent_with_an_old_login_is_refused`, `google_consent_outside_the_allowed_domains_is_refused` |
| O2 | A callback for another principal can publish across a completed disconnect | Each Google `sub` has a durable revocation sequence. The row captures it before redemption, and `commit_grant_if` refuses if it moved | `publish_refused_after_disconnect_completes` |
| O3 | A code exchange returning after revoke answered 200 drops its new refresh token unrevoked | Any token the commit refuses because the revocation sequence moved is revoked, and the fence stays pending until those revokes settle | `late_exchange_token_is_revoked` |
| O4 | A request already holding a credential can register a pooled session after the abort sweep | Pool checkout and registration check the grant generation under the same lock that retires it | `retired_generation_cannot_open_session` |
| O5 | One Google descriptor can still share a Cloud project with unrelated integrations | The docs require a dedicated Cloud project per gateway, and startup refuses any other descriptor whose client id belongs to Google's issuer | `second_google_client_refused`, plus a docs check |
| O6 | CSP `form-action 'self'` blocks the POST's redirect to the IdP | POST answers a same-origin page with a top-level sign-in link to the IdP | `confirm_post_returns_same_origin_page` |
| O7 | Google's code response lists `https://www.googleapis.com/auth/userinfo.email`; only the short alias was normalized | Normalize the full documented URIs too | `full_userinfo_uri_accepted` |
| O8 | The bearer refusal misses an `aud` array that also contains the gateway audience | Refuse a bearer token when any `aud` member, or `azp`, is a login or descriptor client id | `bearer_with_reserved_member_refused` |

Medium items folded into the same PR, each with a test:
- a revoked grant turns into `ReconnectRequired` once its fence clears;
- an Entra domain policy uses `tid`, not `email_verified`, which Entra does
  not send;
- an offer is claimed exclusively only after identity matches, and a
  claimed-but-unproven row is not handed out again;
- an `exchanging` row has a deadline and a cleanup owner;
- results check the binder;
- binder cookies are reused per browser and expire with the offer;
- `commit_grant_if` bumps the generation, so sibling offers cannot both
  publish;
- the Entra hosts are named exactly (`login.microsoftonline.com`,
  `login.microsoftonline.us`, `login.microsoftonline.cn`,
  `login.partner.microsoftonline.cn`);
- the connect routes require `deployment: single_process`;
- every dynamic string on a page is HTML-encoded, and OAuth `error` values
  render only as a fixed page.

## Fail-fast

Before code:
- For each IdP an operator will use, confirm its discovery document has
  HTTPS `authorization_endpoint` and `token_endpoint`, and that it can
  register a client with redirect URI `<public_url>/accounts/login/callback`.
- Confirm that several backends can reference one account descriptor; the
  loader shows no uniqueness rule, but a test must prove it.
- Run L3 for the primary IdP, and again whenever either client registration
  changes.

If the main IdP fails, stop and record why.
