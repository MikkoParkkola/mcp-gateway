<!--
SPDX-FileCopyrightText: 2026 Mikko Parkkola
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Per-user Google accounts: browser sign-in, then consent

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

## Flow

The agent's call is refused with a link. Everything after that happens in the
browser, and every step checks one server-side offer row.

1. **Offer.** `VaultStrategy::prepare` keeps the custody outcome's type
   instead of flattening it into `PropagationError::Refuse(String)`. Only
   `ConnectOffer` (no grant) and `ReconnectRequired` produce an offer.
   Revoked, scope refusals, lease retirement and store failures stay plain
   refusals. The link is `https://<public_url>/accounts/connect/<offer_id>`,
   and only the gateway builds it.
2. **Offer row**, in memory, keyed by the SHA-256 of `offer_id`. Every random
   value (the offer id, the IdP `state` and `nonce`, the Google `state`, two
   PKCE verifiers, the browser binder, the result id) is 256 bits from the OS
   CSPRNG. The row also holds the caller's `AccountKey`, the descriptor, the
   `ConsentExpectation` captured now with the account key's generation, and
   a phase: `offered`, `claimed`, `proven`, `exchanging`, `sealed`. Rows live
   10 minutes, at most 8 per account key and 10,000 in total, oldest evicted
   first. Only one row per account key may enter `exchanging` at a time.
3. **`GET /accounts/connect/<offer_id>`** changes nothing. It shows a page:
   "Connect your Google account to the gateway. You will sign in to
   <IdP name> first." It has one button, a same-origin form `POST` to the same
   URL carrying an anti-forgery token bound to the row.
4. **`POST /accounts/connect/<offer_id>`** moves an `offered` row to
   `claimed` and binds it to this browser. It sets the cookie
   `__Host-mcpgw-<first 16 hex of the binder hash>` (`Secure`, `HttpOnly`,
   `SameSite=Lax`, `Path=/`, expiring with the row) and stores the binder's
   hash. Because the cookie name is per offer, two offers in one browser do
   not overwrite each other. A second browser posting to a claimed row gets
   "already in use". The response redirects to the IdP authorization
   endpoint with:
   - `response_type=code` and `scope=openid email`;
   - the IdP `state` and `nonce`;
   - PKCE S256;
   - `prompt=login`, so the person at this keyboard signs in now.

   There is no `login_hint` on this leg: the page is unauthenticated, and a
   hint would expose the requester's email to whoever holds the link.
5. **`GET /accounts/login/callback`.** It requires the row's cookie, phase
   `claimed`, and an exact IdP `state` match, and consumes the state. It
   exchanges the code with the PKCE verifier at the IdP token endpoint, using
   the login client. It verifies the ID token with the key server's
   `OidcVerifier` signature, issuer, expiry and age checks, plus checks this
   flow adds:
   - `aud` is exactly the login client id. A one-element array is allowed;
     any other array is refused.
   - `azp`, when present, equals the login client id.
   - `nonce` equals the row's.
   - When the provider has `allowed_domains`, the `email` claim is present and
     its domain is on the list.

   Then it compares the login identity with the row's requester, using the
   issuer's subject rule (see Configuration: `(iss, sub)` by default,
   `(iss, tid, oid)` for Entra):
   - equal: phase becomes `proven`, and the browser is redirected to Google;
   - different: the row is deleted and the browser is redirected to a result
     page that says the signed-in identity did not match.
6. **Google consent.** It redirects to the descriptor's authorization
   endpoint with the Google `state`, the second PKCE challenge, the
   descriptor's scopes plus `openid email`, `access_type=offline`,
   `prompt=consent select_account`, and `login_hint` set to the identity just
   proven. The Google-specific parameters are added when the descriptor says
   `provider: google`.
7. **`GET /accounts/callback`.** It requires the row's cookie, phase
   `proven`, and an exact Google `state` match. It moves the row to
   `exchanging` atomically and re-reads the account's current expectation;
   if that has moved since the offer, it stops. It exchanges the code through
   the personal-account provider's pinned transport (a new
   `authorization_code` exchange beside the existing refresh). It refuses,
   keeps nothing and revokes nothing when:
   - the response has no refresh token;
   - a scope the descriptor requires is missing;
   - a scope is outside the descriptor's own list plus `openid email`, after
     normalizing Google's documented aliases (`email` is
     `https://www.googleapis.com/auth/userinfo.email`, `profile` is
     `.../userinfo.profile`);
   - the Google ID token fails the verifier: issuer is the descriptor's,
     audience is exactly the descriptor's client id, `azp` matches it, the
     signature checks against the issuer's JWKS;
   - the Google `sub` is under a disconnect fence (see Disconnect).

   Otherwise it publishes through `commit_grant_if` with the row's
   expectation and records the Google `sub` on the grant. The row becomes
   `sealed`, and any later callback finds nothing to commit.
8. **Result.** Success and refusal both end in `303 See Other` to
   `/accounts/result/<result_id>`, so a code or state never stays in the
   address bar. The result record holds only the outcome and the bound Google
   email; it is bound to the browser cookie, single use, and lives 2
   minutes. The offer row is deleted once the result exists.

Browser-facing rules:
- Pages send `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and a
  CSP of `default-src 'none'; form-action 'self'; frame-ancestors 'none'`.
- All redirect URLs are built with a URL encoder from configured or
  discovered endpoints, never from request input. There is no open redirect.
- Offer ids, codes, state, nonces, cookies and tokens never reach application
  logs, traces or the access log; URLs go through
  `redact_url_for_diagnostics`.

Why unsigned state, against ADR-008's "signed state via `GatewayKeyPair`":
every state value is 256 random bits held server-side next to its row, and
`deployment: single_process` is the only supported mode. A signature adds a
key to manage and proves nothing the row lookup does not.

## Configuration

One new optional block per trusted identity provider, under the key server's
existing provider entry:

```yaml
key_server:
  oidc:
    - issuer: "https://login.example.com"
      audiences: ["mcp-gateway"]
      login:
        client_id: "mcp-gateway-browser-login"
        client_secret: "env:IDP_LOGIN_CLIENT_SECRET"
```

- `login.client_id`, `login.client_secret`: KEEP. Each IdP issues its own
  client; nothing can discover them. `client_secret` takes `env:NAME`.
- Separation, refused at start when broken: the login client id must not be
  in any provider's `audiences`, and must not equal any descriptor's client
  id. A login ID token therefore can never authenticate an API call, and a
  Google ID token can never pass as a login token. The bearer path also
  refuses any token whose audience is a login client id.
- Redirect URIs: AUTOMATE. The login callback is
  `<server.public_url>/accounts/login/callback`. A Google descriptor's
  `redirect_uri` must be exactly `<public_url>/accounts/callback`, or the
  gateway refuses to start. Signal: `public_url`. The connect routes are
  disabled when `public_url` is unset, or is neither `https` nor loopback.
- Endpoints: AUTOMATE, from the provider's OIDC discovery document. The
  document must be fetched over HTTPS, its `issuer` must equal the configured
  issuer exactly (as `validate_discovery_document` already requires for
  JWKS), and `authorization_endpoint` and `token_endpoint` must both be HTTPS.
  Otherwise that provider's `login` is refused at start, so the client secret
  is never posted to an unchecked endpoint.
- A persistent browser session: CUT. The proof lives in one offer row and
  one per-flow cookie.

Subject matching per IdP, decided from the issuer, never configured:

- Default: `sub`. The login token's `(iss, sub)` must equal the requester's.
- Microsoft Entra: the issuer host is `login.microsoftonline.com`, or a
  sovereign-cloud equivalent, with a `/{tenant}/v2.0` path. Entra's `sub` is
  pairwise: "unique to an application ID", so the login client and the bearer
  app see different values. Microsoft documents `oid` as "the immutable
  identifier" that is the same for every app signing in that user, and
  recommends `oid` with `tid` for sharing identity across services (Entra
  ID-token claims reference, read 2026-12-08). For an Entra issuer the match
  is therefore `iss` equal, and `tid` equal to both the requester's `tid` and
  the tenant in the issuer path, and `oid` equal. A different tenant always
  fails, because `oid` changes across tenants by design.
- What that needs:
  - The key server keeps `oid` and `tid` from verified bearer ID tokens on
    `VerifiedIdentity`. These are new optional fields; nothing else changes,
    and the account key stays `(iss, sub)` of the requester.
  - The login leg asks for `openid profile email` on Entra, because `oid`
    needs the `profile` scope.
  - A requester whose bearer token lacks `oid` gets a refusal saying the
    bearer app must request `profile`. It never falls back to `sub`.
- Any other IdP whose login and bearer flows give one person different
  subjects fails setup check L3, and the refusal names the issuer.

## Generation, so stale flows cannot publish

`ConsentExpectation::Absent` carries no version today, and revoking a key that
was never committed is a no-op, so nothing fences a first-time connect. Each
account key gets a persistent `authorization_generation` in custody, present
even when no grant exists (a tombstone). It is captured in every expectation,
`Absent` included. Disconnect and reconnect-required advance it.
`commit_grant_if` compares the generation, the disconnect fence and the
expectation in one operation, under the authority lock it already takes.

## Disconnect

`DELETE /accounts/<descriptor>` needs the caller's gateway credential.
Disconnects for one Google `sub` are serialized.

1. Under the authority lock:
   - mark the caller's grant `Revoked` (so `prepare` stops releasing it at
     once);
   - advance its generation;
   - place a disconnect fence on its Google `sub`;
   - mark `Revoked` every other grant, of any principal and any
     `provider: google` descriptor, that carries the same Google `sub`.

   Google revokes a user's grant for the whole Cloud project (verified
   against Google's OAuth documentation, 2026-12-08), and the gateway cannot
   see project boundaries.
2. Abort pooled upstream sessions of every grant just marked.
3. POST the refresh token, form-encoded `token=`, to the revocation endpoint.
4. On `200`, delete those records if each is still the revoked record step 1
   wrote, and lift the fence.
5. Otherwise the records stay `Revoked`, which is unusable but retryable. A
   `400` is handled the same until live check L2 confirms the code Google
   returns for an already-revoked token; only that code will count as done.
   The fence stays until a retry succeeds, and a callback whose Google `sub`
   is fenced cannot publish.

Discarded unpublished tokens are never revoked upstream, because revoking one
would end that user's published grant too.

## Refresh and sessions

- Scope check on refresh, against the grant's own descriptor only. `openid`
  and `email` and their documented aliases are ignored. A reply missing a
  required scope, or carrying any scope outside that descriptor's list, is
  fenced into reconnect, and its access token is never released. Today such
  replies trip `ScopeBroadeningRefused`, which neither fences nor recovers.
- Pool slots are keyed by the grant generation instead of the token revision,
  so hourly refreshes keep the upstream MCP session. Fencing or removing a
  grant aborts its sessions.

## Audit

Each published grant, disconnect, and refused binding is written to the
transparency log when it is enabled, with the account key digest and the
reason. Refused bindings are identity mismatch, scope or token refusal, and
fence hits. Tokens, codes and URLs are never written.

## Tests

Every pass column is required in full.

| # | Check | Pass |
|---|---|---|
| T1 | Caller A, no grant, calls a Google backend | refusal carries a gateway-built link; backend not called |
| T1b | Custody returns Revoked, a scope refusal, lease retirement, or a store failure | plain refusal, no offer row, no link |
| T2 | A opens the link, confirms, signs in to the IdP as A, consents at Google | grant published under A's key; A's next call carries A's token |
| T3 | B opens A's link, confirms, signs in to the IdP as B | row deleted, nothing stored, result says mismatch; the link no longer works |
| T4 | The reverse: A clicks a link B minted, and signs in as A | row deleted, nothing stored (A is not B) |
| T5 | GET on the link alone | no state change |
| T6 | A second browser posts to a claimed row; two offers in one browser | refused "already in use"; both offers in one browser keep their own cookies |
| T7 | Login callback without the cookie, wrong state, wrong nonce, `aud` with an extra element, mismatched `azp`, missing email on a domain-restricted provider | refused, nothing stored, row unchanged |
| T8 | Google callback with the wrong state, before `proven`, replayed after success | refused, nothing committed |
| T9 | Google token reply without a refresh token, with a missing or extra scope, with a wrong-audience ID token, with `email` returned as its `userinfo.email` alias | first four refused, nothing stored, nothing revoked; the alias accepted |
| T10 | Two offers for A race to `exchanging` | only one exchanges |
| T11 | Disconnect during an open offer, then the offer completes | publication refused by generation |
| T12 | A first-time connect started, then the key fenced while absent | publication refused by the tombstone |
| T13 | Disconnect, with the revoke paused before Google answers | `prepare` refuses the grant during and after; sessions aborted |
| T14 | Disconnect answers 200, 400, transport failure | records removed and fence lifted only on 200; otherwise unusable, fenced, retryable |
| T15 | Principals A and B bound to the same Google `sub`; A disconnects | both grants revoked; a pending callback for that `sub` cannot publish |
| T16 | Startup with the login client id in `audiences`, equal to a descriptor's client id, discovery over http, or an issuer mismatch | refused |
| T17 | A login ID token, and a Google ID token, presented as gateway bearers | both refused |
| T17b | Entra-shaped issuer: login `sub` differs from the bearer `sub`, while `tid` and `oid` match | bound |
| T17c | Entra-shaped issuer: `oid` differs, or `tid` differs from the issuer path or from the requester's, or the bearer token has no `oid` | refused; no fallback to `sub` |
| T17d | Non-Entra issuer with matching `oid` but different `sub` | refused (the default rule is `sub`) |
| T18 | Refresh reply with reordered scopes or extra `openid`; with a sibling descriptor's scope | the first usable; the second fenced, token not released |
| T19 | `public_url` unset, or http on a non-loopback host; Google `redirect_uri` not `<public_url>/accounts/callback` | connect routes disabled; startup refused for the descriptor |
| T20 | Pages, access log, traces on success and on every refusal | `no-store`, `no-referrer` and CSP present; no state, code, nonce, cookie or token anywhere |
| L1 | Live: two real users on one gateway, each through the IdP and Google | each sees only their own calendar; two hourly refreshes each without a browser |
| L2 | Live: revoke, then revoke again | record Google's response codes; set the 400 rule from them |
| L3 | Live, per IdP before rollout: one person through the bearer flow and the browser login | identical `iss` and `sub`; otherwise that IdP is unsupported |

## Fail-fast

Before code: for each IdP an operator will use, confirm its discovery document
has `authorization_endpoint` and `token_endpoint`, and that it can register a
client with redirect URI `<public_url>/accounts/login/callback`. If the main
IdP cannot, stop and record why.
