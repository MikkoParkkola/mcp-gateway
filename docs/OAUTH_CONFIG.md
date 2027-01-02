# OAuth Configuration Reference

MCP Gateway supports OAuth 2.0 Authorization Code flow with PKCE for backends
that require user-delegated access.  This document covers every field in the
`oauth` stanza of a backend entry and gives one example.

---

## Configuration Fields

All fields live under `backends.<name>.oauth`:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `true` | Toggle OAuth for this backend without removing the stanza. |
| `scopes` | `[string]` | `[]` | Scopes to request.  When empty the gateway uses the scopes advertised by the authorization server. |
| `client_id` | string | — | Pre-registered client ID.  When absent the gateway attempts dynamic client registration (RFC 7591) and falls back to a generated ID. |
| `client_secret` | string | — | Client secret for providers that require it.  Sent as `client_secret` in token-exchange and refresh requests. |
| `callback_host` | string | `"localhost"` | Hostname the local callback server binds to.  Defaults to `"localhost"`, which dual-binds `127.0.0.1` **and** `[::1]` so the redirect works regardless of how the browser resolves `localhost`. Set to `"127.0.0.1"` to force IPv4-only. |
| `callback_port` | integer | OS-assigned | Fixed port for the callback server.  **Required when the provider's app settings enforce an exact redirect URI**. |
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

**Fixed port and custom path** (`callback_port: 8085`, `callback_path: /my/callback`):

```
http://localhost:8085/my/callback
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

## Example: Linear

```yaml
backends:
  linear:
    url: https://mcp.linear.app/mcp
    oauth: {}
```

The gateway finds Linear's sign-in server from this address and registers itself there, so no
`client_id` or `client_secret` is needed. The first use opens a browser to sign in.

For a server that gives you fixed credentials instead, add `client_id` and `client_secret`, and set
`callback_port` (and `callback_path` if needed) to match the redirect URL registered there. The
backend's `url` must be the exact address the server's own OAuth metadata names as its resource.
These credentials stay with the first sign-in server they are used with; if the backend later names
another one, sign-in is refused and the message says what to do.

---

## Secret Management

Never commit `client_secret` values in plain text.  Use environment-variable
substitution or the `env_files` config key:

```yaml
env_files:
  - ~/.config/mcp-gateway/.env   # contains MY_SERVER_CLIENT_SECRET=…

backends:
  my-server:
    url: "https://mcp.example.com/mcp"
    oauth:
      client_secret: "${MY_SERVER_CLIENT_SECRET}"
```

See the [Deployment Guide](DEPLOYMENT.md) for mTLS and secret injection options.

---

## How saved sign-ins are encrypted

The gateway encrypts the sign-ins it saves in `~/.mcp-gateway/oauth/`. It makes
the key itself, the first time it needs one, and keeps it in the system's
password store: the Keychain on macOS, the Secret Service on Linux, Credential
Manager on Windows.
`sign_in_key.json` in the same folder says which key is in use; the key itself
is not in it.

Without a password store, as on most servers and in containers, or with
`secrets.store: files`, the gateway makes no key. Until you set one:

- a new sign-in is refused, and the message says how to set a key;
- a sign-in saved earlier without encryption keeps working, is renewed in the
  same file and stays unencrypted. Whoever gets a copy of it can use it.

### Your own key

Set `secrets.sign_in_key`. Every new sign-in uses it instead of the gateway's own
key:

```yaml
secrets:
  sign_in_key: file:/run/secrets/mcp-gateway-sign-in-key   # or env:NAME, keychain:NAME
```

The key is 32 bytes in base64; `openssl rand -base64 32` makes one. Keep the file
outside `~/.mcp-gateway/oauth/`, or whoever copies that folder has the key too.
The gateway does not start with a key it cannot accept, or if the variable that
`env:` names is not set. If the file or keychain entry is not there yet, the
gateway starts, and only its OAuth backends report it until it is there.

Set your key before the first sign-in. Files already encrypted with the
gateway's own key stay under that key until their next renewal or sign-in. While
your key cannot be read, they are renewed under the gateway's own key.

### Files, backups and messages

An encrypted sign-in is a file named `<sha8>_sign_in.sealed.json`. Unencrypted
ones are named `<sha8>_tokens.json`:

| Unencrypted file | Does 4.0 read it? | Does putting it back help? | When to delete it |
|---|---|---|---|
| Of a backend, saved by an earlier 4.0 beta | Yes. It is encrypted when the gateway starts and has a key, or at its next use | Yes, unless an encrypted file for the same sign-in is there: that one is used, even if it cannot be opened | The gateway does that itself |
| Of a backend, from 3.x | No | Only for going back to 3.x | When you will not go back to 3.x |
| Of a capability, from any version or put there by hand | Yes. It is encrypted at its next use | Yes, unless an encrypted file for the same sign-in is there: that one is used, even if it cannot be opened | The gateway does that itself |

Older backups of the folder still hold sign-ins in plain text. If such a copy may
be in the wrong hands, first end the access at the provider, then sign in again.

`mcp-gateway doctor` shows this in its `saved-sign-ins` row: where the key is,
how many sign-ins are encrypted, which of them cannot be opened, and which files
were not taken over, by name. It changes nothing.

A file not taken over is not encrypted, and it may hold a sign-in that is still
used. If you will not go back to 3.x, move it out of the folder and restart the
gateway. Delete it once your backends and capabilities work without it; if one
asks for a sign-in instead, put the file back.

If the key of a token that you put there by hand for a capability is lost, delete
the encrypted file that `doctor` names and put a new token in
`<sha8>_tokens.json`.

**Back your own key up**, apart from the folder. If the key is lost, or you
replace one of your own with another, the sign-ins encrypted with it cannot be
opened and each of those backends needs a new sign-in. A change of
`secrets.sign_in_key`, or of `secrets.store` to or from `files`, needs a restart.
A key that the gateway made stays in this
system's password store, so a copy of the folder cannot be opened on another
machine: sign in again there, or use a key of your own.

| The message says | What to do |
|---|---|
| the saved sign-in was encrypted with another key | Put that key back or unlock the password store, and try again. If the key is really gone, sign in again, which replaces the file |
| the saved sign-in is damaged | Restore the file from a backup, or sign in again |
| the saved sign-in cannot be opened for now | The message gives the reason; the gateway's log and `mcp-gateway doctor` name the file or entry. Unlock the password store, or put your key file back; the next use tries again |
| the saved sign-in cannot be read for now | The next use tries again. If the file, or what it links to, is gone for good, restore it from a backup, or sign in again, which replaces it. Without the web page, delete the file that `mcp-gateway doctor` names, then sign in again |
| its key cannot be had | A new sign-in needs a key: unlock the password store and try again, or set `secrets.sign_in_key` and restart |
| the gateway's config was not read here | This command cannot open the sign-in: use the running gateway |

To sign in again, open the dashboard's Servers page (`/ui#servers`) and use Sign in
beside the backend. The link shows only while the gateway knows that the backend
needs a sign-in; `/ui/servers/NAME/actions` always works. Without the dashboard,
copy the server's entry out of the config file, run `mcp-gateway remove NAME`, and
put the entry back; for a server from the built-in list, `mcp-gateway add NAME`
writes it again. The next use of the backend then starts a new sign-in. If the
key that the gateway made is gone, first set `secrets.sign_in_key` and restart:
only the dashboard can replace that key.

What this does not protect against: a program that runs as the same user, or an
administrator, can read the key or the gateway's memory. Someone who can change
the folder cannot read a sign-in, but can delete one, put back an older copy, or
add an unencrypted file of their own where no encrypted one is.

---

## First-time interactive authorization (MIK-4486)

The OAuth Authorization Code flow is interactive — the user has to click
through their browser before the gateway can finalize the token exchange.
This routinely takes 10-30 s, which can exceed the per-request timeout of
an MCP client driving the gateway.

As of v2.12.0 the OAuth handshake runs on a detached `tokio::spawn` task that
**survives outer-request cancellation**: the callback server stays bound,
the user completes the browser auth, the token is exchanged, and the result
is persisted to disk under `~/.mcp-gateway/oauth/`. The
next call from the MCP client finds the cached token and skips
re-authorization.

The first call from the client that triggered the handshake will still see
its `tools/list` / `tools/call` time out — only the second call sees the
fully authenticated backend. To have the backend signed in before any
client calls it, open the dashboard's Servers page (`/ui#servers`) and use
Sign in beside it, or open `/ui/servers/NAME/actions` if no link shows. Listing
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
  and free its callback port before anything else. The web UI's restart opens no
  browser: if the server needs a sign-in, it says so, and Sign in starts one. The health loop's rebuild
  never ends a login: while one is open it skips the rebuild.
- **Health checks never log in.** A health probe that would need a login, or
  that finds a start in flight, skips its tick instead of opening a browser or
  restarting the backend.

---

## See Also

- [QUICKSTART.md](QUICKSTART.md) — zero-to-running walkthrough
- [REMOTE_BACKENDS.md](REMOTE_BACKENDS.md) — backend transport reference
- [CONTRIBUTING.md](../CONTRIBUTING.md) — how to add a new transport or OAuth provider
