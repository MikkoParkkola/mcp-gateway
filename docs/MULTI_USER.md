# Running the gateway for more than one person

> **New in 4.0.** A caller now sees and invokes only the backends and tools it
> was granted, on every discovery surface, and a new backend is reachable by no
> key until you grant it. Cached results, backend notifications and
> `subscriptions/listen` streams are kept per caller. An SSO `role_mapping` rule
> with `role: admin` makes an identity-provider group a full gateway admin (see
> [Admins from your identity provider](#admins-from-your-identity-provider)), and
> key-server OIDC rules must name an issuer and match only verified emails. With
> auth on, the tool-call audit log is required, and API keys are stored as
> SHA-256 digests. Several of these refuse a 3.x config at startup; read
> [UPGRADING-4.0.md](UPGRADING-4.0.md) before upgrading. Still open for 4.0.0:
> [Known gaps](release/4.0.0-beta.6-notes.md#known-gaps).
>
> Evidence: `src/gateway/router/authorization.rs`, `tests/a0_per_caller_cache.rs`,
> `src/control_plane/role_mapping.rs`, `src/gateway/router/sso_admin_tests.rs`,
> `tests/d1_audit_required.rs`, `src/gateway/meta_mcp/audit_record_tests.rs`,
> `src/gateway/router/audit_degraded_tests.rs`, `src/config/features/api_key.rs`,
> `src/config/features/api_key_digest_tests.rs`, `tests/e4_hash_key_cli.rs`.

A single-user gateway trusts whoever can reach the port. A multi-user gateway has
to answer three questions instead, and they are answered by three different
pieces of configuration:

| Question | Answered by | Config key |
| --- | --- | --- |
| Who is calling? | The key server, against your identity provider | `key_server` |
| What may they reach? | Key-server policy rules | `key_server.policies` |
| Who does the *backend* think is calling? | Identity propagation, per backend | `backends.<name>.identity_propagation` |

Configure only the first two and every user reaches your backends as the
gateway's own service account — they are separated from each other at the
gateway and merged again behind it. The third is what keeps one person's mail
out of another person's search results.

## 0. If you ran `mcp-gateway init`, undo two of its defaults

`init` writes a single-user config. Two of its settings silently defeat
everything below:

```yaml
auth:
  enabled: true
  single_user: true                   # REMOVE — turns off the per-user OAuth isolation guard
  public_paths:
    - "/health"
    - "/mcp"                          # REMOVE — leaves the MCP endpoint anonymous
```

`public_paths` is what keeps an endpoint reachable without a token. Leaving
`/mcp` on that list means every policy rule in section 2 is optional: a caller
who simply omits their credential reaches the gateway anyway. Cut it to
`["/health"]`.

`single_user: true` is a hint that turns off the per-user OAuth isolation guard.
More than one credential (API keys and the bearer token), or any OIDC issuer,
overrides the hint — but do not rely on that. Remove the line.

One more parallel path to close: `auth.bearer_token` and `auth.api_keys` are
static credentials checked at the transport gate. They do **not** carry an
identity and are **not** constrained by the key-server policies in section 2.
A static bearer that was handed out for a single-user deployment keeps working
as an unrestricted credential after you enable the key server. Inventory them,
and keep the master bearer operator-only.

### Adding the first API key from the web UI

On a gateway whose only credential is the bearer token, the first API key you
create in the web UI (or with `POST /ui/api/keys`) makes two
credentials, which is multi-user. A running gateway never changes that, so the
key is written to `gateway.yaml` and its secret shown once, but it starts to
work only after a restart:

- Until the restart, the new secret is refused and the bearer token stays the
  only credential.
- `gateway.yaml` takes no other change that keeps the key: the UI routes answer
  409 `restart_pending` naming the key (a change with a fault of its own is
  refused for that fault instead), and a hand edit is refused at reload.
  The gateway status (`GET /ui/api/gateway`) lists the waiting keys, with
  the start command where the platform has one while a start from the file
  would succeed, or the reason it would be refused. An admin sees the same as
  a banner under the top bar of every web UI page, with Copy for the command.
  It is read again on every page you open and after every change you make,
  and shows when it was last checked.
- To cancel, revoke the key before restarting; the freeze ends at once.

## 1. Who is calling

The key server verifies an OIDC token from your identity provider and exchanges
it for a gateway token. It is off by default.

```yaml
key_server:
  enabled: true
  admin_token: env:GATEWAY_ADMIN_TOKEN
  oidc:
    - issuer: https://accounts.google.com
      audiences: ["<your-oauth-client-id>"]
```

`audiences` must be non-empty. An empty list would accept a token minted for any
client at that issuer, which is audience confusion — the config validator
refuses it rather than letting it start.

`jwks_uri` is resolved from the provider's discovery document by default. Set it
explicitly only for a provider that does not publish one.

Three endpoints come with it:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/auth/token` | Exchange an OIDC token for a gateway token |
| `DELETE` | `/auth/token/{jti}` | Revoke one issued token |
| `DELETE` | `/auth/tokens?issuer={issuer}&subject={subject}` | Revoke every token for one identity; `issuer` is required (400 without it) |

The two revocation endpoints require `admin_token`. Leave it unset and they
return 503 — which is safe, but means you have no revocation path. Set it.

If your clients cannot perform the exchange, `key_server.delegated_bearer: true`
lets them present the raw OIDC token directly. Policy and provider verification
still run; only the exchange step is skipped. The cost is revocation: the
endpoints above revoke tokens the gateway issued, and a raw provider token is
not one of them. In delegated mode your only revocation lever is the identity
provider, so keep provider token lifetimes short.

### What the audit log records about a caller

Key-server audit lines record the caller's subject and issuer, and the email only as `email_hash`, a keyed hash: the same email always gives the same value on one gateway, so one person's records still correlate, but the email itself is not written. The hash key is `key-server-email-hmac.json` in the gateway data directory; back it up (see the backup runbook). The key server requires the audit log (`security.transparency_log.enabled`).

Some identity providers use the email address as the OIDC subject. The subject is the identifier tokens and revocation key on, so the gateway keeps it as it is, and such subjects reach the audit log unchanged. For each provider that sends email-shaped subjects, the gateway logs one WARN naming the provider; the warning carries only the subject's `email_hash`. Providers with opaque subjects are fully covered.

### Admin writes in the audit log: intents and outcomes

An admin write (a settings save, an API key created or revoked, a backend
added or changed, a configuration adopted or restored) is logged twice: an
intent record before anything changes, then the request's `admin_action`
record once it has finished. A write refused before it got that far (for
example a settings save refused before its intent) leaves only the
`admin_action`, with no `intent_id`.

- **An intent with no `admin_action` for the same request means the write was
  not confirmed.** The log cannot tell you whether it took effect, so treat it
  as not applied until you have checked both the configuration on disk and
  what the running gateway uses (a key, for one, can be on disk and wait for a
  restart). This holds for every admin write, not only for settings saves.
- **A settings save shows once in Activity**, in the list, its counts and its
  export. A finished save is its `admin_action` row, which carries the
  `intent_id` of the intent it pairs with and its result in `save_outcome`:
  - `applied`: the save changed the configuration file, or the reload it ran
    took up a change (one made outside the UI included).
  - `unchanged`: the file stayed byte for byte the same and the reload changed
    nothing.
  - `stale`: the file had changed since the editor read it, so the save wrote
    nothing; load it again and redo the edit.
  - `refused`: the save stopped before its new configuration was written;
    nothing changed.
  - `rolled_back`: the new configuration was written, the save then failed,
    and the previous file was put back.
  - `unknown`: the gateway cannot tell whether the change took, for example a
    write it could not confirm, a rollback that failed, or new bytes on disk
    that the gateway never took up. The audit log file stores this result as
    `indeterminate`; Activity shows it as `unknown`.
- **A save with no outcome yet** is a `config_save` row built from its intent.
  It reads `in_progress` while it is younger than the time a save may take,
  measured at `as_of`, the moment the read began; this is a judgement by age,
  not a sign that anything is still running. After that it reads `unknown`.
- **`unknown` means nobody knows the outcome.** Never read it as applied. The
  log does not record why the outcome is missing, and the row names no cause.
- **`outcome` is not the result.** It reads `change` on every admin action,
  whatever happened, a rolled-back or `unknown` save included; read
  `save_outcome` for how a save ended.

### Connecting a remote MCP client (ChatGPT and similar)

A client that signs in with OAuth, such as ChatGPT, finds the sign-in server
from the gateway's protected-resource metadata
(`GET /.well-known/oauth-protected-resource`, RFC 9728). With
`auth.enabled: true`, `key_server.enabled: true` and
`key_server.delegated_bearer: true`, every `key_server.oidc[].issuer` is listed
there in `authorization_servers`, in configured order. Without all three the
endpoint answers `404`, because the gateway then accepts no provider token on
the MCP routes and there is no sign-in server to name; a client uses the API
key it was given. With `agent_auth.enabled: true` it answers `404` too: agent
auth refuses every bearer that is not a registered agent's token. These
settings apply on restart, so the list follows the
running gateway, not a reloaded file. An issuer that is not an http(s) URL, or
that carries userinfo (even an empty `@`), a query or a fragment, is left out and a warning is
logged: the endpoint needs no sign-in, and a client cannot use such an issuer.

```yaml
server:
  public_url: https://mcp.corp.internal    # the https origin clients connect to
key_server:
  enabled: true
  delegated_bearer: true
  oidc:
    - issuer: https://idp.corp.internal
      audiences: [<client id the provider puts in aud>]
```

Clients present the provider's JWT access token, so the provider must issue
JWT access tokens whose `aud` is one of the `audiences` above, whose age is
within the key server's 5-minute replay window, and for an identity that a
`key_server.policies` rule grants access to. The provider must also let the client register (dynamic client registration or a
client metadata document) and publish its metadata at the issuer; the gateway
does not run an authorization server of its own. Check the result with
`xh https://mcp.corp.internal/.well-known/oauth-protected-resource`: it shows
`resource` (your `public_url`) and the issuer.

## 2. What they may reach

Policy rules are first-match-wins. Each rule matches on identity and grants
scopes.

```yaml
key_server:
  oidc:
    - issuer: https://idp.corp.example
      audiences: [mcp-gateway]
      email_trusted: true              # only if this IdP verifies addresses users cannot edit
  policies:
    - match: { issuer: https://idp.corp.example, group: platform-admins }
      scopes:
        backends: ["*"]
        tools: ["*"]
        rate_limit: 0                  # 0 = unlimited
    - match: { issuer: https://idp.corp.example, domain: corp.example }
      scopes:
        backends: [github, jira]
        tools: ["*"]
        rate_limit: 120
```

`match` requires `issuer`, which must equal one of `key_server.oidc[].issuer`,
and accepts `domain`, `email` and `group`; every field you set must match. A rule
with no issuer, an unconfigured one, or a blank condition fails to load.

- `email` and `domain` read an address only when its provider is trusted for
  email. A `key_server.oidc` entry opts in with `email_trusted: true`, and the
  token must then mark the address verified (`email_verified: true` or
  `"true"`; the gateway's own signed assertion carries an `email_trusted` mark
  instead). Set it only for a provider that verifies the addresses it signs and
  does not let users edit them. Google needs no opt-in: its address counts when
  verified and its `hd` claim names the address's domain (gmail.com and
  googlemail.com need no `hd`). Microsoft Entra ID's `email` is user-editable, so
  use issuer-only or `group` rules there. The same applies to `allowed_domains`.
  An `email` or `domain` rule on a provider that is not trusted for email fails
  to load, because it could never match.
- The domain compares ASCII case-insensitively; the part before `@` compares
  exactly. `domain` is exact, not a suffix:
  `corp.com` does not match `eu.corp.com`.
- An issuer-only rule admits every account the issuer signs for your audience.
  That is right for a tenant-pinned issuer such as Entra's
  `https://login.microsoftonline.com/<tenant>/v2.0`, and wrong for a public one:
  on `https://accounts.google.com` or `https://token.actions.githubusercontent.com`
  it fails to load. Any other multi-tenant issuer has the same problem, so give
  it a `domain`, `email` or `group` condition too.

Order matters — put the narrow rules first, because the first rule that
matches is the only one that applies. There is no implicit allow-all rule at the
end: an identity that matches nothing gets nothing.

### Removing a person

Policy edits apply on restart, not on a config reload: the key server reads its
policies once at startup, and a reload that changes `key_server` lists it among
the changes that need a restart. Until the restart, a person you removed from
the policies can still exchange a provider token for a new gateway token.

The certain cut-off is a restart once no rule admits them. If a rule names only
them, delete it and restart. If a shared `group` or `domain` rule admits them,
do not delete a rule other people depend on: disable their account at the
identity provider, and restart once every provider token issued before the
disable has expired, that is, your provider's token lifetime plus the
gateway's 60-second clock leeway. Until then such a token can still be
exchanged, restart or not. A restart also drops every issued key-server token,
since the token store is in memory.

If the restart has to wait, these steps narrow the gap in the meantime; only
the restart is certain:

1. Disable their account at the identity provider.
2. Revoke what the gateway already issued them:
   `DELETE /auth/tokens?issuer={issuer}&subject={subject}` with the
   `admin_token`. `issuer` and `subject` are the `iss` and `sub` of their
   provider token (URL-encode both).
3. Revoke again five minutes after step 1. Disabling the account does not
   invalidate a provider token issued before it, and the gateway accepts such
   a token for an exchange until it is five minutes old, so a token minted in
   that window survives step 2.
4. Remove their rule if they have one, and restart as soon as you can.

### Admins from your identity provider

Scopes never make anyone an admin. A person signed in through the key server is
a gateway admin when a `control_plane.role_mapping` rule says `role: admin` for
them:

```yaml
control_plane:
  role_mapping:
    rules:
      - { issuer: <your-idp-issuer>, group: <your-admin-group>, role: admin }
```

That grants every admin surface: the admin meta-tools (kill, revive, reload,
stats, webhook status), the `/ui/api/*` admin routes and the control plane.

- Use `group`, the identity provider's admin group. `email` suits a small team
  and matches only a verified address. A `role: admin` rule whose only condition
  is `domain` fails to load: "everyone at corp.com is an admin" is almost never
  meant.
- The rule is issuer-scoped: the same group name from another issuer grants
  nothing.
- The mapping is read on every request, so a reload that removes the rule
  revokes admin on the next request, including for tokens issued earlier.
- Only a key-server identity (an exchanged token or a delegated bearer) can be
  an admin this way. `trusted_proxy` and `cloudflare_access` header identities
  and mTLS certificates cannot.
- The static bearer and `api_keys[].admin: true` stay admin. They are the
  break-glass path.
- Each `role: admin` rule logs one warning when the config loads, naming the
  rule index, the issuer and the kind of condition.
- Every admin action is audited: an admin meta-tool call, allowed or refused,
  and every `/ui/api/*` request other than `GET` or `HEAD` (control-plane
  edits included) writes an `admin_action` record naming the issuer and
  subject, never the email. While the audit log is down these requests answer
  503. See UPGRADING-4.0 item 51.

## 3. Who the backend thinks is calling

Identity propagation is per backend and opt-in. A backend without it keeps
today's behaviour: the gateway's static credential, shared by everyone.

```yaml
security:
  transparency_log:
    enabled: true                     # required whenever auth is on
    path: "~/.mcp-gateway/transparency/transparency.jsonl"

backends:
  github:
    url: https://mcp.example-backend.invalid/mcp
    identity_propagation:
      strategy: passthrough           # signed_assertion | passthrough | token_exchange | vault
      audience: https://api.github.com
      required: true
      session_mode: per_user
```

**Identity propagation is HTTP-only.** A stdio backend drops
per-request headers, so the gateway refuses the config at load rather than
dispatching without the credential. A propagation-configured backend also
cannot carry its own enabled `oauth` block — the two would fight over the same
credential slot.

**`required: true` needs the transparency log enabled.** The audit helper treats
a missing log as a silent no-op, which would mint a per-user credential with no
durable record — so a required backend with no transparency log refuses every
request with `identity-propagation audit unavailable`. Enable the log in the
same change, not afterwards.

Pick the strategy by what the backend will accept:

- **`passthrough`** — the caller attaches its own backend credential in the
  `x-mcp-passthrough-authorization` header and the gateway forwards it verbatim,
  storing and minting nothing. The header is deliberately not `Authorization`,
  so the gateway's own auth token is never forwarded to a backend. This requires
  a client that knows to send it; a client that only speaks the aggregated tool
  surface will not, and on a `required` backend those calls are refused.
- **`signed_assertion`** — the gateway signs an identity assertion. For
  first-party backends that trust the gateway.
- **`token_exchange`** — RFC 8693 against the backend's exchange endpoint. Also
  set `token_exchange_endpoint` (use HTTPS — the credential leaves the gateway
  on that call), and `token_exchange_scope` if the endpoint wants one.
- **`vault`** — per-user stored credentials. Not usable from a raw backend block
  alone; it is bound through an account descriptor. Treat the three strategies
  above as the configurable set.

Two fields do the actual isolation work:

**`required: true`** is what makes it fail closed. With `required: false`, a
request that carries no identity falls through to the static credential — so the
one request that lost its identity is the one that runs as the service account.
For any backend holding personal data, set it to `true`.

**`session_mode`** declares the backend's isolation contract. `stateless` means
one transport is safe to share because identity travels per request.
`per_user` makes the gateway open a distinct transport per
`(backend, user, audience)`. If you are not certain the backend is stateless,
it is not stateless — a backend that binds anything to the session will leak it
across users.

Each caller of such a backend also has its own tool catalogue. A call is judged
by the caller's own catalogue, never another user's: a tool it does not offer
answers `-32601`, as an unknown name. Listings that name tools without fetching
them (the disabled list, counts, `gateway_list_servers`) leave the backend's
tools out until the caller's own catalogue has been read once, for example by
`gateway_list_tools`.

## One principal per call

Authentication, audit and credential propagation carry **one** principal per
call: the verified end user, or the API key, agent token or certificate when
there is none. When a call passes user, then agent A, then agent B, then the
gateway, the gateway sees the last hop's credential and the verified identity
it carries. The intermediate agents are not recorded and policy cannot weigh
them. Carrying an actor chain is tracked separately (MIK-7813).

`strategy: passthrough` is the one exception to "the gateway mints the
credential": it forwards the caller's own backend credential, from
`x-mcp-passthrough-authorization`, to the backend unexamined. The gateway
neither validates nor scopes it, so the backend is the only judge of it.

## The name collision to avoid

`backends.<name>.passthrough: true` and
`identity_propagation.strategy: passthrough` are unrelated settings that read
alike.

- `strategy: passthrough` forwards the **caller's credential**. This is the
  multi-user feature.
- `passthrough: true` **disables input sanitisation** for that backend's
  `tools/call` requests. Tool-name validation, the scope check and the firewall
  still run, so it is narrower than the name suggests — but it hands unsanitised
  caller input straight to a backend, which is a trust decision you do not want
  to make on behalf of other people.

Set `passthrough: true` only on a fully-trusted internal backend, never on one
reachable by more than one person.

## Isolated personal accounts

The narrow case — several people sharing one gateway, each reaching their own
account on the same backend — is the three sections above with specific answers:

1. `key_server.enabled: true` with your provider in `oidc`.
2. A policy rule per group, narrow rules first.
3. On every personal-data backend: `strategy: passthrough` (or
   `token_exchange` if the backend mints its own), `required: true`,
   `session_mode: per_user`.

Then check it, because a misconfiguration here fails silently and looks like
success:

- Call a backend tool as user A, then as user B, and confirm the results differ
  where they should. Identical results from two identities is the failure
  signature.
- Send a request with no credential. With `required: true` it must be refused,
  not served from the static credential.
- Revoke user A's token via `DELETE /auth/token/{jti}` and confirm the next call
  is refused. That cuts off one token, not the person: they can exchange a
  provider token for a new one, and removing their policy only takes effect on
  restart. To remove a person, follow
  [Removing a person](#removing-a-person).

A managed account (`mode: personal_managed`) whose provider grant is revoked
early is noticed on the backend's first HTTP 401: the gateway forces one
refresh, and when the provider answers `invalid_grant` the user gets the
reconnect offer instead of repeated backend errors. A backend that keeps
refusing a freshly refreshed token answers `UPSTREAM_AUTH_REJECTED_PERSISTENT`,
which means scope or permission, not a dead token (UPGRADING-4.0 item 61).

## Per-user consent journey (hosted)

The section above assumes a backend will already accept the caller's identity
(passthrough or token exchange). A browser-OAuth backend like Google Workspace
does not — each person has to click through an actual consent screen once. The
hosted consent journey is the gateway-rendered version of that click-through,
for callers verified through a configured `session` bridge (Open WebUI today,
see below): a user who hits a `personal_managed` backend refusal gets a
gateway-sealed connect link in the refusal message, follows it to
`/accounts/v1/journeys/{id}/start`, is redirected to the provider, lands back
on the gateway's `/accounts/v1/callback`, and sees a gateway-rendered outcome
page. They can review their connected accounts and disconnect at
`/accounts/v1/complete` at any time. The grant is committed and stored per
user, so completing or failing one user's journey never touches another
user's credential. A caller authenticated only by OIDC (no bridge), or a POST
to the journey API with no bridge configured, keeps getting the existing
refusal text with no link — the link is only minted for bridge-verified
callers.

### Configure it

```yaml
accounts:
  # Unchanged from your existing accounts block:
  enabled: true
  deployment: single_process
  instance_id: gateway-a
  store_dir: /var/lib/mcp-gateway/accounts/store
  authority_dir: /var/lib/mcp-gateway/accounts/authority
  current_key_id: current
  keys:
    current: env:ACCOUNTS_KEY   # base64 of a 32-byte key
  # New:
  hosted:
    public_origin: "https://chat.example.com"   # https origin only: no path, query, userinfo or default port
    return_paths: ["/"]                          # absolute paths the outcome page may land on; compared byte-exact
  adapters:
    - kind: openwebui_signed_header
      # Unchanged adapter fields:
      installation_id: owui-prod-1
      header: X-OpenWebUI-Assertion
      issuer: open-webui
      hmac_secret_ref: env:OPENWEBUI_ADAPTER_HMAC
      allowed_api_key_names: [owui-gateway-key]
      session:                                     # new, required: enables the connect-link bridge; exactly one adapter may carry it
        user_endpoint: "http://127.0.0.1:8090/api/v1/auths/"   # Open WebUI's session-user endpoint; https, or http on a loopback literal
        cookie_name: token                          # Open WebUI's session cookie name (default "token")
  descriptors:
    google-workspace:
      mode: personal_managed
      provider: google
      issuer: "https://accounts.google.com"
      resource: "https://www.googleapis.com/"
      authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth"
      token_endpoint: "https://oauth2.googleapis.com/token"
      revocation_endpoint: "https://oauth2.googleapis.com/revoke"
      client_id: "<web client id>"
      client_secret_ref: "env:GOOGLE_OAUTH_CLIENT_SECRET"
      redirect_uri: "https://chat.example.com/accounts/v1/callback"   # must equal public_origin + /accounts/v1/callback
      scopes: ["https://www.googleapis.com/auth/gmail.readonly"]
      send_resource_parameter: false                                 # Google REST takes no RFC 8707 resource parameter; must be declared explicitly
      authorize_extra: { access_type: offline, prompt: consent }      # required for Google — see checklist step 5
```

`issuer`, `resource`, `client_id`, `authorization_endpoint`, `token_endpoint`
and `redirect_uri` are all required on a `personal_managed` descriptor;
`send_resource_parameter` must be declared (`true` or `false`, never omitted).
`redirect_uri` is checked at startup against `public_origin + /accounts/v1/callback`
for every `personal_managed` descriptor; a mismatch refuses the configuration.
`hosted` also requires exactly one adapter carrying a `session` block. See the
full worked config in `src/personal_accounts/config/journey_tests.rs`.
Omitting `accounts.hosted` mounts no route and changes no existing refusal
text. To roll back, remove `accounts.hosted` AND every adapter's `session`
block, then restart: a `session` block without `hosted` refuses to start
(`session requires accounts.hosted; without it no bridge is mounted`).

### Open WebUI side

The adapter verifies the assertion Open WebUI signs when
`FORWARD_USER_INFO_HEADER_JWT_SECRET` is set: an HS256 JWT in
`X-OpenWebUI-User-Jwt` (Open WebUI 0.9.6). Set the adapter's `header` to that
name and point `hmac_secret_ref` at the same secret. The tool connection to the
gateway must also send an API key listed in `allowed_api_key_names`.

Setting that secret changes Open WebUI globally: it then sends only the signed
header, and stops sending the plain `X-OpenWebUI-User-*` headers, to every tool
connection and model endpoint. Check that nothing else relies on the plain
headers before turning it on.

### Reverse-proxy front door

`public_origin` is the origin the browser already has open when it follows the
connect link — in the reference deployment that is the chat client's (Open
WebUI's) public hostname, which is not necessarily the same vhost that fronts
the gateway's own `/mcp` traffic in [Reverse Proxy](DEPLOYMENT.md#reverse-proxy).
Whatever front door serves `public_origin` (nginx, Caddy, a Cloudflare tunnel,
…) must forward `/accounts/v1/*` to the gateway, ordered before that origin's
own catch-all, and pass it through unmodified; everything else on that origin
keeps going to the chat client as before. The routes under the prefix:

- `POST /accounts/v1/journeys`, `GET /accounts/v1/journeys/{id}` — owner API
- `GET /accounts/v1/journeys/{id}/start` — the link the connect offer sends the user to
- `GET /accounts/v1/callback` — the provider's redirect target
- `GET /accounts/v1/complete`, `GET /accounts/v1/assets/complete.js` — the outcome/manage page
- `DELETE /accounts/v1/connections/{account_id}` — disconnect, called from the manage page

### Limits

The connect flow has fixed limits in 4.0. Each window slides:

- 1024 active (`pending`/`started`) journeys gateway-wide;
- 8 journey creations per principal in 10 minutes;
- 10 `start` invocations per principal per minute;
- 120 journey creations gateway-wide per minute;
- 10000 entries and 16 MiB (16777216 bytes) in the connected-account credential store.

A 3.x config that raised one still applies it, and `mcp-gateway doctor` lists it.

### Google OAuth web-client checklist

0. Create a **dedicated Google Cloud project** that holds only this
   gateway's OAuth client. When a user disconnects, the gateway gives up its own
   access to their tokens and asks Google once to revoke them. It does not ask
   while another Google account is connected to the gateway, or while a server
   in its config may sign in with Google, and it does not
   retry a request that failed. In each case the page tells the user that the
   access may still be active, and that they can remove it at
   `myaccount.google.com/connections`. A revoke that succeeds removes that
   user's grant for every client in the same project. In a shared project, your
   other apps would lose access to the user's Google data and need the user to
   authorize them again. The
   gateway cannot see which project a client lives in, so it refuses to
   start with more than one `personal_managed` descriptor whose `issuer` is
   `https://accounts.google.com`: put every Google scope in one descriptor.
1. In that project: Google Cloud Console -> APIs & Services -> Credentials ->
   **Create OAuth client ID** -> Application type **Web application**.
2. Authorized redirect URIs: exactly `<public_origin>/accounts/v1/callback`
   (for example `https://chat.example.com/accounts/v1/callback`) — no
   trailing slash, must byte-match the descriptor's `redirect_uri`.
3. Enable the API(s) behind the scopes you request (the Gmail API for
   `gmail.readonly`, for example).
4. Put the client secret in the environment variable `client_secret_ref`
   points at; never inline it in config.
5. Set `authorize_extra.access_type: offline` and `prompt: consent`. Without
   `offline`, Google's token response carries no `refresh_token` and the
   journey fails `no_refresh_token`; Google also only issues a `refresh_token`
   on first consent unless `prompt=consent` forces reissue on reconnect.
   For Google the gateway adds `select_account` itself, so everyone sees which
   Google account they are connecting. `prompt: none` cannot go with that: the
   gateway sends `select_account` instead and logs one line at start. The
   account chooser does not stop someone who picks another person's open
   Google session on purpose.
6. Know whether the gateway can check the age of the Google login. It always
   asks Google when the person signed in, but Google answers only for an OAuth
   app that is published, verified by Google, and has "Session age claims"
   switched on ([Google's setup
   steps](https://developers.google.com/identity/siwg/security-bundle#setup)).
   For most self-hosted setups the age of the login therefore stays unknown:
   the gateway connects the account anyway and logs one line. If your app meets
   all three conditions, a login more than 60 seconds older than the connect is
   refused as `login_not_fresh`: people sign out of Google, then connect again.
7. To let only your organization's accounts connect, list its domains in
   `allowed_domains` of the key server's Google entry (`key_server.oidc`, with
   `key_server.enabled: true`). Any other Google account is then refused as
   `domain_not_allowed`, and the consent also asks for the account's address
   (the `email` scope). A Workspace account counts by its Workspace domain; a
   personal account counts only with a verified `gmail.com` or
   `googlemail.com` address, and only if that domain is listed. **While
   `key_server.enabled` is false, the list protects nothing:** any Google
   account can connect, as it can without a Google entry or with an empty
   list. Accounts connected earlier stay connected.

When a connect is refused for one of these two reasons, or because Google did
not prove which account it was, the gateway saves nothing. It asks Google to
end the access just given, under the same limits as in step 0; if it could not
ask, the page says so and where to end that access.

## Before exposing the port

- `auth.enabled: true`, `auth.public_paths` cut to `["/health"]`, and
  `auth.single_user` removed. The key server does not replace the transport-level
  gate, and a public `/mcp` makes the gate optional.
- Static `auth.bearer_token` / `auth.api_keys` inventoried; the master bearer
  stays operator-only.
- `auth.api_keys` hold `key_sha256` digests from `mcp-gateway hash-key`, never the
  keys, and a key handed to someone temporary carries `expires_at`.
- A key that has to change while its agent keeps running is rotated with
  `previous_key_sha256` and `previous_expires_at` (DEPLOYMENT.md, "Rotating a key
  without a gap"): the old secret works only until the grace ends, and `principal`
  keeps the key's sessions, grants and tasks. A leaked key gets no grace.
  Why `principal` matters for a rotation by hand: a key's identity is its
  entry's `principal` field when it has one, and otherwise the first 12 hex
  digits of its current digest. So changing only `key_sha256` on an entry with
  no `principal` gives the key a new identity, and its sessions, grants and
  tasks stay with the old one. Before such an edit, copy those 12 digits into a
  `principal` field. A rotation through `POST /ui/api/keys/{name}/rotate`
  writes it for you.
- `mtls` or a TLS terminator in front. Bearer tokens on plain HTTP are readable
  by anything on the path, and the gateway refuses backend URLs that carry
  credentials over plain HTTP for the same reason.
- `security.tool_policy` and `security.firewall` stay enabled. They are the
  enforcement point the scopes in section 2 are expressed against.
- `admin_token` set, so revocation exists before you need it — and remember it
  does not reach raw provider tokens in delegated mode.
- `security.transparency_log.enabled: true` on a writable path. With auth on it
  is required: the config refuses to load without it, and a log that stops
  appending refuses calls with 503 until it recovers (UPGRADING-4.0 section 43).
  Each record names the caller by credential kind, key fingerprint and, for a
  verified user, `(issuer, sub)`, and records refused and failed calls too. On
  Kubernetes give the log a PersistentVolumeClaim (`audit.existingClaim`) or
  export it, because the chart's default `emptyDir` dies with the pod.
- The dashboard: sessions end after 30 minutes idle or 8 hours total,
  and live in each replica's memory. Serve the dashboard
  from one replica or behind sticky sessions (UPGRADING-4.0 section 71).
- Alerts on the security counters, scraped with `server.metrics_token`. Their
  labels are fixed words, never a key name, subject, backend, tool or path:
  - `mcp_auth_failures_total{kind}`: `missing_credential`, `invalid_credential`,
    `expired_api_key`, `session_expired`, `bootstrap_refused`,
    `token_exchange_denied`, `token_exchange_invalid`, `too_many_failures`
    (refused without a check: ten different wrong credentials came from that
    address within a minute).
  - `mcp_authz_denials_total{route, reason}`: route `meta`, `direct`, `admin`,
    `ui` or `control_plane`; reason `backend_scope`, `account_not_usable`,
    `identity_grant`, `gateway_refusal`, `response_firewall`, `request_policy`,
    `admin_required`, `rbac` or `other`.
  - `mcp_audit_degraded` and `mcp_audit_append_failures_total{cause}` for the log.

  ```yaml
  - alert: GatewayCredentialGuessing
    expr: sum(rate(mcp_auth_failures_total{kind=~"invalid_credential|too_many_failures"}[10m])) > 1
    for: 10m
  - alert: GatewayAuditLogDegraded
    expr: max(mcp_audit_degraded) == 1
  - alert: GatewayIdentityGrantDenialSpike
    expr: sum(rate(mcp_authz_denials_total{reason="identity_grant"}[5m])) > 0.5
    for: 5m
  ```

## Related

- [ADR-007 — identity propagation](adr/ADR-007-identity-propagation.md), the
  strategy model and why propagation is per backend.
- [ADR-008 — multi-user OAuth isolation](adr/ADR-008-multi-user-oauth-isolation.md),
  the rungs and why passthrough is the primary path.
- [OAUTH_CONFIG.md](OAUTH_CONFIG.md) for the provider-side setup.
- [TEAM_DEPLOYMENT.md](TEAM_DEPLOYMENT.md), the order to set up a team gateway in.
- [DEPLOYMENT.md](DEPLOYMENT.md) for everything that is not identity.
