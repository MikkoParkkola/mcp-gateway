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
browser, and every step is tied to one server-side offer row.

1. **Offer.** A call to a `vault` backend for which this caller has no grant,
   or a reconnect-required one, is refused with
   `https://<public_url>/accounts/connect/<offer_id>`. The gateway builds the
   link; nothing else can produce one. `VaultStrategy::prepare` keeps the
   custody outcome's type instead of flattening it into
   `PropagationError::Refuse(String)`, so only those two states produce an
   offer.
2. **Offer row**, in memory: `offer_id`, the caller's `AccountKey`, the
   descriptor, the `ConsentExpectation` captured now (including the account
   key's generation, see "Generation"), and fresh 256-bit values for the IdP
   `state` and `nonce`, the Google `state`, and two PKCE verifiers. Rows live
   10 minutes, at most 8 per account key and 10,000 in total, oldest evicted
   first.
3. **`GET /accounts/connect/<offer_id>`.** If the row is live and unclaimed,
   the gateway claims it for this browser: it sets a per-flow cookie
   `__Host-mcpgw-connect` (random value, `Secure`, `HttpOnly`,
   `SameSite=Lax`, `Path=/`, expiring with the row) and stores its hash in the
   row. A second browser opening the same link gets "already in use". It then
   redirects to the requester's IdP authorization endpoint with
   `response_type=code`, `scope=openid`, the IdP `state` and `nonce`, PKCE
   S256, and `login_hint` when the identity carries an email.
4. **`GET /accounts/login/callback`.** It requires the cookie to match the
   row, consumes the IdP `state`, and exchanges the code with the PKCE
   verifier at the IdP's token endpoint using the gateway's login client.
   It verifies the ID token with the key server's existing `OidcVerifier`,
   extended with two checks: audience is the login client id (and `azp`,
   when present, equals it), and `nonce` equals the row's. Then it compares
   `(iss, sub)` with the row's account key:
   - equal: the row is marked proven, and the browser is redirected to Google;
   - different: the row is deleted and the page says which identity signed in.
   Nothing is stored either way.
5. **Google consent.** It redirects to the descriptor's authorization
   endpoint with the Google `state`, the second PKCE challenge, the
   descriptor's scopes plus `openid email`, `access_type=offline`,
   `prompt=consent select_account`, and `login_hint`. The Google-specific
   parameters are added when the descriptor says `provider: google`.
6. **`GET /accounts/callback`.** It requires the cookie and a proven row, and
   seals the row on the first valid callback; any later callback for it is
   refused without changing it. It exchanges the code through the personal
   account provider's pinned transport (a new `authorization_code` exchange
   beside the existing refresh). It refuses, keeps nothing and revokes
   nothing when:
   - the response has no refresh token;
   - a scope the descriptor requires is missing;
   - a scope is outside the descriptor's list plus `openid email`;
   - the Google ID token fails the same verifier: issuer is the descriptor's,
     audience is the descriptor's client id, signature checks against the
     issuer's JWKS.

   Otherwise it publishes through `commit_grant_if` with the row's
   expectation, records the Google `sub` on the grant, deletes the row, and
   answers `303 See Other` to `/accounts/done`. That page names the bound
   Google account; the code and state never stay in the address bar.

Pages on these routes send `Cache-Control: no-store`, `Referrer-Policy:
no-referrer`, and a CSP that allows no script and no third-party fetch. Offer
ids, codes, state, nonces, cookies and tokens never reach logs; URLs in logs go
through `redact_url_for_diagnostics`.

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
        client_id: "mcp-gateway-login"
        client_secret: "env:IDP_LOGIN_CLIENT_SECRET"
```

- `login.client_id`, `login.client_secret`: KEEP. Each IdP issues its own
  client; nothing can discover them. `client_secret` takes `env:NAME`.
- Redirect URI: AUTOMATE. It is `<server.public_url>/accounts/login/callback`
  (Google's callback: the descriptor's existing `redirect_uri`, which must be
  `<public_url>/accounts/callback`). Signal: `public_url`. The connect routes
  refuse to start when `public_url` is unset or neither `https` nor loopback.
- Authorization and token endpoints: AUTOMATE, read from the provider's OIDC
  discovery document, which the key server already fetches. A provider with
  `login` whose discovery lacks either endpoint is refused at start.
- The login client id is accepted as audience only for this flow's ID
  token. It is not added to `audiences`, so a login token cannot be presented
  as a bearer credential.
- A persistent browser session: CUT. The proof lives in one offer row and one
  per-flow cookie; nothing else needs a session.

## Generation, so stale flows cannot publish

`ConsentExpectation::Absent` carries no version today, and revoking a key that
was never committed is a no-op, so nothing fences a first-time connect. Each
account key gets a persistent `authorization_generation` in custody,
present even when no grant exists (a tombstone). It is captured in every
expectation, `Absent` included, and compared inside the same lock that
`commit_grant_if` already takes. Disconnect and reconnect-required both
advance it. A flow that began before either can no longer publish.

## Disconnect

`DELETE /accounts/<descriptor>` needs the caller's gateway credential and is
serialized per account key.

1. Advance the generation. Every open offer row and every in-flight callback
   for this account key now fails to publish.
2. POST the grant's refresh token, form-encoded `token=`, to the descriptor's
   revocation endpoint.
3. On `200`, remove the grant. On `400`, keep the account fenced and report the
   error until live check L2 confirms which error code Google returns for an
   already-revoked token. Only that code will be treated as success. On a
   transport failure the account stays fenced, and DELETE can be retried.

Google revokes a user's grant for the whole Cloud project: every client
registered in it loses that user's tokens (verified against Google's OAuth
documentation, 2026-12-08). The gateway cannot see project boundaries, so a
disconnect fences every grant of the same principal whose stored Google `sub`
matches, across all `provider: google` descriptors. For the same reason,
discarded unpublished tokens are never revoked upstream: that would end the
user's published grant too.

## Refresh and sessions

- Scope check on refresh: `openid` and `email` are ignored. A grant missing a
  required scope, or carrying one in no descriptor on the same client id, is
  fenced into reconnect, and that access token is not used. Today such replies
  trip `ScopeBroadeningRefused`, which neither fences nor recovers.
- Pool slots are keyed by the grant generation instead of the token revision,
  so hourly refreshes keep the upstream MCP session and a reconnect starts a
  new one.

## Audit

Each published grant, disconnect, and refused binding (identity mismatch,
scope or token refusal) is written to the transparency log when it is enabled,
with the account key digest and the reason. Tokens, codes and URLs are never
written.

## Tests

Every pass column is required in full.

| # | Check | Pass |
|---|---|---|
| T1 | Caller A, no grant, calls a Google backend | refusal carries a gateway-built connect link; backend not called |
| T2 | A completes IdP sign-in as A, then Google consent | grant published under A's key; A's next call carries A's token |
| T3 | B opens A's link and signs in to the IdP as B | row deleted, nothing stored, page names B; A's link no longer works |
| T4 | A second browser opens a claimed link | refused "already in use"; the first browser's flow is unaffected |
| T5 | Login callback without the cookie, with a wrong nonce, wrong audience, or a replayed state | refused, nothing stored |
| T6 | Google callback replayed after success, or before the row is proven | refused, row unchanged |
| T7 | Google token reply without a refresh token, with a missing required scope, with an extra scope, or with an ID token of the wrong audience | refused, nothing stored, nothing revoked |
| T8 | Disconnect during an open offer, then the offer completes | publication refused by generation |
| T9 | A first-time connect started, then the key fenced while absent | publication refused by the tombstone generation |
| T10 | Disconnect: 200, 400, transport failure | grant removed only on 200; otherwise fenced, reported, retryable |
| T11 | Two descriptors with the same Google `sub`; disconnect one | both fenced |
| T12 | `public_url` unset, or `http` on a non-loopback host | connect routes refuse to start |
| T13 | Pages and logs | `no-store`, `no-referrer` and CSP present; no state, code, nonce, cookie or token in logs |
| T14 | A login ID token presented as a bearer credential | refused |
| L1 | Live: two real users on one gateway, each signing in through the IdP and Google | each sees only their own calendar; two hourly refreshes each without a browser |
| L2 | Live: revoke, then revoke again | record Google's response codes; set the 400 rule from it |

## Fail-fast

Before code: for each IdP an operator will use, confirm its discovery document
has `authorization_endpoint` and `token_endpoint`, and that it can register a
client with redirect URI `<public_url>/accounts/login/callback`. If the main
IdP cannot, stop and record why.
