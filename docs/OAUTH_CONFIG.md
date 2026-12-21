# OAuth Configuration Reference

MCP Gateway supports OAuth 2.0 Authorization Code flow with PKCE for backends
that require user-delegated access.  This document covers every field in the
`oauth` stanza of a backend entry and provides ready-to-use examples for Slack
and Figma.

---

## Configuration Fields

All fields live under `backends.<name>.oauth`:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `true` | Toggle OAuth for this backend without removing the stanza. |
| `scopes` | `[string]` | `[]` | Scopes to request.  When empty the gateway uses the scopes advertised by the authorization server. |
| `client_id` | string | — | Pre-registered client ID.  When absent the gateway attempts dynamic client registration (RFC 7591) and falls back to a generated ID. |
| `client_secret` | string | — | Client secret for providers that require it (Slack, Figma, …).  Sent as `client_secret` in token-exchange and refresh requests. |
| `callback_host` | string | `"localhost"` | Hostname the local callback server binds to.  Defaults to `"localhost"`, which dual-binds `127.0.0.1` **and** `[::1]` so the redirect works regardless of how the browser resolves `localhost`. Set to `"127.0.0.1"` to force IPv4-only. |
| `callback_port` | integer | OS-assigned | Fixed port for the callback server.  **Required when the provider's app settings enforce an exact redirect URI** (Slack, Figma, Linear, …). |
| `callback_path` | string | `"/oauth/callback"` | URL path of the callback endpoint.  Override when the provider requires a specific path. |

The background task refreshes a token before it expires, at least five minutes
ahead; the gateway sets that margin itself.

### Redirect URI construction

The redirect URI sent to the provider is built from the three `callback_*` fields:

```
http://<callback_host>:<callback_port><callback_path>
```

`<callback_host>` is `localhost` or the configured loopback IP (an IPv6 one in
brackets); any other host is advertised as `localhost` (see Dual-Bind below).

**Default** (no overrides):

```
http://localhost:<ephemeral-port>/oauth/callback
```

**Slack example** (fixed port + custom path):

```
http://localhost:8085/slack/oauth/callback
```

---

## Dual-Bind IPv4 / IPv6

On modern macOS and Linux, `localhost` often resolves to `::1` (IPv6) rather
than `127.0.0.1`.  When `callback_host` is `"localhost"` (the default) the
gateway binds **both** `127.0.0.1:<port>` and `[::1]:<port>` simultaneously.
The first address family that delivers the browser redirect wins.

If your system has no IPv6 loopback, the `[::1]` bind is silently skipped and
the server continues on IPv4 alone.

To opt out of dual-bind set `callback_host: "127.0.0.1"` explicitly.

A loopback IP host is bound exactly as written and named that way in the
redirect URI: `127.0.0.1` gives `http://127.0.0.1:<port>/...`, and `::1` (or
`[::1]`) gives `http://[::1]:<port>/...`. Any other host keeps the callback on
`127.0.0.1` with a `localhost` redirect URI, as before, and the gateway logs a
warning at startup. A provider that accepts only `localhost` for a local
redirect works with `callback_host` left unset.

---

## Structured Telemetry

The OAuth callback server emits structured `tracing` events at every lifecycle
step.  Set `RUST_LOG=mcp_gateway::oauth=debug` (or use the gateway's
`logging.level` config key) to see them.

| `event` field | Level | Emitted when |
|---|---|---|
| `oauth.callback_server.bind` | INFO | Server successfully bound a listening socket |
| `oauth.callback.received` | DEBUG | HTTP request arrived at the callback endpoint |
| `oauth.callback.success` | INFO | Authorization code received and forwarded |
| `oauth.callback.state_mismatch` | WARN | CSRF state check failed |
| `oauth.callback.provider_error` | WARN | Provider returned `error=…` in the redirect |
| `oauth.callback.missing_code` | WARN | Redirect arrived without an authorization code |
| `oauth.token_exchange.success` | INFO | Token endpoint responded with an access token |
| `oauth.token_exchange.failure` | WARN | Token endpoint returned a non-2xx status |

---

## Example: Slack

Slack requires a fixed redirect URI registered in your app's **OAuth & Permissions**
settings.  It also issues a `client_id` and `client_secret` pair that you must
supply explicitly.

**Slack app settings → OAuth & Permissions → Redirect URLs:**

```
http://localhost:8085/slack/oauth/callback
```

**`gateway.yaml`:**

```yaml
backends:
  slack:
    url: https://slack.com/api
    oauth:
      client_id: "1234567890.9876543210"        # from api.slack.com/apps
      client_secret: "${SLACK_CLIENT_SECRET}"   # loaded from env / .env file
      scopes:
        - channels:read
        - chat:write
        - users:read
      callback_port: 8085                        # must match the Redirect URL above
      callback_path: /slack/oauth/callback       # must match the Redirect URL above
```

**Why `callback_port` is required for Slack:** Slack validates the `redirect_uri`
parameter against the exact list in your app settings, so an ephemeral
OS-assigned port would not match on the next run.

---

## Example: Figma

Figma also issues fixed credentials and requires an exact redirect URI.

**Figma developer settings → Redirect URIs:**

```
http://localhost:8086/oauth/callback
```

**`gateway.yaml`:**

```yaml
backends:
  figma:
    url: https://api.figma.com
    oauth:
      client_id: "${FIGMA_CLIENT_ID}"
      client_secret: "${FIGMA_CLIENT_SECRET}"
      scopes:
        - files:read
      callback_port: 8086          # fixed port matching the registered URI
      # callback_path defaults to /oauth/callback — matches Figma's requirement
```

**`callback_host` note:** `localhost` (default) is correct here.  The gateway
dual-binds `127.0.0.1:8086` and `[::1]:8086` so the redirect lands regardless
of which stack the Figma-redirected browser uses.

---

## Secret Management

Never commit `client_secret` values in plain text.  Use environment-variable
substitution or the `env_files` config key:

```yaml
env_files:
  - ~/.config/mcp-gateway/.env   # contains SLACK_CLIENT_SECRET=…

backends:
  slack:
    url: "https://mcp.slack.example/mcp"
    oauth:
      client_secret: "${SLACK_CLIENT_SECRET}"
```

See the [Deployment Guide](DEPLOYMENT.md) for mTLS and secret injection options.

---

## First-time interactive authorization (MIK-4486)

The OAuth Authorization Code flow is interactive — the user has to click
through their browser before the gateway can finalize the token exchange.
This routinely takes 10-30 s, which can exceed the per-request timeout of
an MCP client driving the gateway.

As of v2.12.0 the OAuth handshake runs on a detached `tokio::spawn` task that
**survives outer-request cancellation**: the callback server stays bound,
the user completes the browser auth, the token is exchanged, and the result
is persisted to disk under `~/.mcp-gateway/oauth/<sha8>_tokens.json`. The
next call from the MCP client finds the cached token and skips
re-authorization.

The first call from the client that triggered the handshake will still see
its `tools/list` / `tools/call` time out — only the second call sees the
fully authenticated backend. To have the backend signed in before any
client calls it, open it on the dashboard's Servers screen and sign in from
its Actions tab. Listing
the backend in `meta_mcp.warm_start` does not sign it in: a warm start has
nobody at the browser, so it begins no login. It refreshes a refreshable
grant when it can; otherwise it logs one line naming the backend and the two
ways to sign in (the dashboard, or a tool call from an MCP client).

Listing names in `warm_start` narrows warm start to those backends: every other
backend's tools are not listed at boot. Until such a backend has been listed, a
`tools/call` to it can go out without its `Mcp-Param-*` headers, and a backend
that validates those headers rejects the call.

Set `RUST_LOG=info` (the default) to see the full discovery + callback-server
+ browser-open progression in the gateway log; the first-time auth URL is
now emitted at INFO level so operators can complete the browser flow even
when the gateway is running detached.

### The authorization window (MIK-7982)

A login waits at most **300 s** for the browser callback. If nobody completes
it in that time, the callback port is released and every start waiting on
that login ends with `authorization for backend '<name>' was not completed
within 300s; retry to open a new login, then complete it in the browser`. The window is not
the backend's `timeout` (that bounds one request; a login with MFA routinely
takes longer) and is not configurable in 4.0. With every HTTP step of the flow
bounded at 30 s, a start's whole OAuth phase takes at most about 420 s.

- **One login per backend.** Starts that arrive while a login is open share
  it: one browser tab, one window, one outcome. A start after a login that
  ended unfinished, cancelled or refused begins a fresh one.
- **Not a backend failure.** A login in progress, unfinished or cancelled is
  never counted by the circuit breaker, and a call whose own deadline passes
  while it waits on the login reports `authorization ... is still in progress`
  rather than a timeout.
- **Restart and shutdown end it.** A forced restart (the web UI's revive
  action) and a config reload that retires the backend cancel the open login
  and free its callback port before anything else. The health loop's rebuild
  never ends a login: while one is open it skips the rebuild.
- **Health checks never log in.** A health probe that would need a login, or
  that finds a start in flight, skips its tick instead of opening a browser or
  restarting the backend.

---

## See Also

- [QUICKSTART.md](QUICKSTART.md) — zero-to-running walkthrough
- [REMOTE_BACKENDS.md](REMOTE_BACKENDS.md) — backend transport reference
- [CONTRIBUTING.md](../CONTRIBUTING.md) — how to add a new transport or OAuth provider
