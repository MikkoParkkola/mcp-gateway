# Adding Remote MCP Backends

Remote MCP servers — anything reachable over HTTP or SSE — plug into
mcp-gateway the same way local `stdio` servers do: one entry under `backends:`
in your `gateway.yaml`. No new code, no capability YAML, no proxy glue.

This guide uses [GitMCP](https://gitmcp.io) as a worked example because it is
free, requires no auth, and instantly gives your AI a searchable view of any
public GitHub repository.

## The 30-second recipe

Add this to your `gateway.yaml`:

```yaml
backends:
  gitmcp_docs:
    url: "https://gitmcp.io/docs/sse"
    description: "GitMCP — on-demand docs + code search for any GitHub repo"
    timeout: 30s
```

Restart (or hot-reload) the gateway. That's it. Your AI can now call GitMCP's
tools through `gateway_search_tools` / `gateway_invoke`.

## How the gateway picks the transport

The gateway infers transport from the shape of the backend entry:

| Entry field | Transport | When to use |
|---|---|---|
| `command:` | stdio | Subprocess you spawn locally |
| `url:` with `http://` or `https://` | Streamable HTTP, or SSE | Remote MCP servers: the gateway POSTs first and falls back to the SSE handshake when the server answers 4xx |
| `url:` with `ws://` or `wss://` | WebSocket | Servers that speak MCP over one shared socket |

See [`src/config/mod.rs`](../src/config/mod.rs) `TransportConfig` for the exact
rules. GitMCP serves SSE at its `/sse` URL; the gateway detects that at connect, so
you get streaming notifications and long-lived sessions for free.

## Dynamic vs. repo-pinned routes

GitMCP exposes two URL shapes:

1. **Dynamic dispatcher**: `https://gitmcp.io/docs/sse`
   - One backend covers every public GitHub repo.
   - Tools take a repo URL as an argument:
     `fetch_generic_url_content`, `search_generic_code`,
     `search_generic_documentation`.
   - Best when you browse many repos.

2. **Repo-pinned route**: `https://gitmcp.io/{owner}/{repo}/sse`
   - Scoped to one repository.
   - Tools are named after the repo, e.g.
     `fetch_mcp_gateway_documentation`, `search_mcp_gateway_code`.
   - Best when the gateway backs one project and you want clean tool names.

Both variants are just different `url` values. You can even define both in
the same config:

```yaml
backends:
  gitmcp_docs:
    url: "https://gitmcp.io/docs/sse"
    description: "GitMCP — any GitHub repo (dynamic)"

  gitmcp_self:
    url: "https://gitmcp.io/MikkoParkkola/mcp-gateway/sse"
    description: "GitMCP — pinned to mcp-gateway"
```

## Calling the tools through the gateway

Once a backend is registered, the usual Meta-MCP flow applies:

```jsonc
// 1. Find the tool
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {
    "name": "gateway_search_tools",
    "arguments": { "query": "github documentation" }
  }
}

// 2. Invoke it
{
  "jsonrpc": "2.0", "id": 2, "method": "tools/call",
  "params": {
    "name": "gateway_invoke",
    "arguments": {
      "server": "gitmcp_docs",
      "tool": "fetch_generic_url_content",
      "arguments": {
        "url": "https://github.com/MikkoParkkola/mcp-gateway"
      }
    }
  }
}
```

No token cost for loading GitMCP's schemas into the model: the gateway's
Meta-MCP surface keeps discovery compact and the AI only pays for the tool it
actually calls.

## ShadowRadar before trusting remote endpoints

Use passive discovery to find remote or local MCP endpoints that bypass the
gateway:

```bash
mcp-gateway cap discover --shadow --format json
```

The `shadow_radar.v1` report lists unmanaged assets only and includes stable
IDs, source, ownership, transport exposure, trust status, data risk,
recommended action, confidence, confirmation requirement, verification step,
and rollback step. The default scan is local and passive: it reads known client
configs, environment hints, and the local process table, but it does not
handshake with discovered servers or invoke their tools.
The machine-readable schema and risk-code contract are documented in
[`SHADOW_SCAN.md`](SHADOW_SCAN.md).

Code that renders TrustCards, doctor findings, or control-plane inventory
consumes the derived `shadow_radar.handoff.v1` feed from
`ShadowScanReport::consumer_handoff()`. `mcp-gateway doctor --format json`
includes passive ShadowRadar findings as advisory warnings with category, risk,
manual review, verification, and rollback metadata; it does not trust, start, or
invoke unmanaged servers. The `/ui/api/control-plane` response and Control Plane
tab include the local passive ShadowRadar summary, unmanaged asset count,
severity, recommended action, and human-review requirement. The handoff keeps
the scan passive, preserves stable asset IDs, and carries only human-safe
evidence pointers such as sanitized endpoints, executable basenames, ports, and
config paths.

The same handoff also carries `shadow_radar.enterprise_boundary.v1`, an
explicit contract for the per-file license split. `free_core_scan` is always local,
passive, and lists network-range discovery, scheduled scans, fleet scope, tool
invocation, and config mutation under `denied_capabilities`. `enterprise_scan`
allows network-range discovery, scheduled scans, and fleet scope while still
denying tool invocation and config mutation; drift evidence, SIEM export, owner
assignment, and policy remediation remain enterprise capabilities. Evidence
export contracts are marked
`requires_enterprise_license: true` and `sensitive_values_included: false` so
downstream control planes can automate routing without carrying sensitive
values or turning local discovery into a network scanner.

For reviewed local findings, adoption is explicit:

```bash
mcp-gateway cap discover --shadow --write-config
```

Free/core includes local passive inventory and risk hints. Enterprise fleet
features are scheduled org-wide inventory, network-range discovery, drift
evidence, SIEM export, owner assignment, and policy remediation.

## Authenticated remote backends

For remote servers that need auth, add headers or OAuth:

```yaml
backends:
  my_saas:
    url: "https://mcp.example.com/sse"
    headers:
      Authorization: "Bearer ${MY_SAAS_TOKEN}"

  # The server `mcp-gateway add google-tasks` sets up; see "Google's own servers" below.
  google-tasks:
    url: "https://tasksmcp.googleapis.com/mcp/v1"
    oauth:
      client_id: "${GOOGLE_MCP_CLIENT_ID}"
      client_secret: "${GOOGLE_MCP_CLIENT_SECRET}"
      scopes:
        - "https://www.googleapis.com/auth/tasks.readonly"
        - "https://www.googleapis.com/auth/tasks"
```

`client_id` and `client_secret` take a `${VAR}` template or an `env:`, `file:` or `keychain:`
reference, as `headers` do. They are read when the gateway starts: if one in an enabled entry does
not resolve, the gateway does not start, and its error names the field and the variable. After you
change the value, restart the gateway.

Credentials require TLS. An enabled backend whose `url` or `a2a_url` is
`http://` against a host off this machine is refused at config load when its
configuration is credential-bearing — an `oauth` section (including one with
`enabled: false`), identity propagation, secret injection, any static header
whatever its name, or userinfo or a query string in the URL itself. Such a
credential is readable by every host on the path and replayable for as long as it
is valid. The test is blunt on purpose: `X-Trace-Id` and `?page=2` trip it as
surely as a bearer token, because config load cannot tell which of them carries a
secret. Loopback is exempt. To accept the exposure knowingly — a link you terminate
yourself, say — set `allow_cleartext_credentials: true` on that backend.

That opt-out does not cover OAuth. Since 4.0.0 a backend whose `oauth` section is
`enabled: true` is refused at the *transport* layer whatever
`allow_cleartext_credentials` says: the backend fails to start with `refusing to
send an OAuth token in cleartext to <origin>`, and the token is checked again at
request time against the endpoint actually being posted to. A bearer token is
replayable by anyone on the path for as long as it is valid, and no flag makes
that acceptable — the flag remains the way to accept a readable static header,
identity propagation, secret injection, or a credential-bearing URL. Loopback is still exempt: `http://localhost`,
`127.0.0.0/8` and `::1`. `http://[::ffff:127.0.0.1]` is deliberately *not*
loopback — write `http://127.0.0.1`.

See [`examples/gateway-full.yaml`](../examples/gateway-full.yaml) for the full
set of backend fields, including timeouts, idle hibernation, secret injection,
and `passthrough` mode.

## Google's own servers

Google hosts an MCP server for each of these Workspace products. **From 1 February 2027,
outside AI agents must use these servers or `gwscli` to reach Workspace data**
([Google's announcement](https://workspaceupdates.googleblog.com/2026/11/mcp-servers-cli-standardized-usage-tiers-now-available.html)).
`gwscli` is Google's own command-line tool. An organisation's own internal agents are exempt
([release notes](https://developers.google.com/workspace/release-notes)).

`mcp-gateway add <name>` writes the whole entry:

| Name | Access |
|---|---|
| `google-gmail` | read and write |
| `google-calendar` | read and write |
| `google-drive` | read and write |
| `google-docs` | read and write |
| `google-sheets` | read and write |
| `google-slides` | read and write |
| `google-tasks` | read and write |
| `google-chat` | read-only, unless you [allow sending](#let-chat-send-messages); searching for unread messages only does not work |
| `google-people` | read-only |

To let a server only read, delete the scopes in its entry that do not end in `.readonly`, before you
sign in. Keep `calendar.events.freebusy` and `userinfo.profile`: those two only read as well. Never
leave `scopes` empty: the gateway then asks for everything the server offers.

### Set it up once

Google does not register the gateway by itself, so you make one OAuth client. It serves all nine.

1. Follow [Google's setup page](https://developers.google.com/workspace/guides/configure-mcp-servers)
   to make a Google Cloud project and turn on the products you want.
   - For yourself, choose the project type **Personal**. Only the account that made the project can
     sign in.
   - For several people in one organisation, choose **Internal**.
   - Otherwise choose **External** and publish the app before anyone signs in. An app left in
     testing loses every sign-in after seven days.
2. Make an OAuth client of type **Desktop app**, and turn on its switch for use by an AI agent.
3. Put the client's id and secret in `GOOGLE_MCP_CLIENT_ID` and `GOOGLE_MCP_CLIENT_SECRET`, in a file
   listed under `env_files`. On macOS and Linux that file must be readable only by the account that
   runs the gateway, or the gateway does not start: run `chmod 600 <file>`. Names set only in your
   terminal are gone when the gateway runs as a service. Write the secret straight into that file with an editor, never on a command line: your
   shell keeps every command in its history. `add -e` refuses both names, so the secret does not end
   up in `gateway.yaml`.
4. Run `mcp-gateway add google-calendar`, and the same for each server you want. If a name is
   missing, the entry is added switched off, and the output says which name. Set it before you
   switch the entry on: an enabled entry without its two names stops the next start of the gateway.
   `mcp-gateway doctor --config <path>`, run with the service's own environment, shows which name is
   missing.
5. Sign in to each server: open the dashboard's Servers page (`/ui#servers`) and use Sign in beside
   it, or open `/ui/servers/NAME/actions` if no link shows. Each server asks for its own scopes
   only. A running gateway picks up new entries and changed values in a file under `env_files` by
   itself. Restart it only if you have just added that file to the `env_files` list.

### Let Chat send messages

An assistant that can send Chat messages writes in your name, so you add this right yourself:

1. In your Google Cloud project, [configure a Chat
   app](https://developers.google.com/workspace/guides/configure-mcp-servers#configure-chat-app).
   Google asks for one before anything can be sent, and for a Google Workspace account.
2. Add `https://www.googleapis.com/auth/chat.messages.create` to the `scopes` of `google-chat`.
3. Restart the gateway and sign in to `google-chat` again.

### If something does not work

- **HTTP 401 or 403 after you consented:** check the AI agent switch on the OAuth client first.
- **Google says "Access blocked", `Error 400: redirect_uri_mismatch`:** the OAuth client is of type
  **Web application**, which accepts only the return addresses listed in it. A **Desktop app** client
  needs no list, so the simplest way out is to make one and use its id and secret. To keep the client
  you have, set `callback_port: 8085` under the `oauth` of each Google server, add
  `http://localhost:8085/oauth/callback` to the client's **Authorized redirect URIs**. The running
  gateway picks the setting up without a restart. Then start a new sign-in, one server at a time,
  because they share that port.
- **You are signed in, but every call is refused with `uses a gateway-held OAuth login that is not
  isolated per user`:** the gateway has sign-in on and takes that to mean several people use it. If you
  are the only person who can reach this gateway, set `auth.single_user: true` and restart it; this
  needs a single API key or bearer token and no OIDC issuer. **If others can reach it, first remove
  every entry that covers `/mcp` or a path below it, such as `/mcp` or `/`, from `auth.public_paths`.**
  The settings `mcp-gateway init` writes contain `/mcp`: anyone who reaches the gateway then calls
  tools without a key, and with `single_user` on they would use your Google sign-in. Without the entry,
  your own clients must send the key too. If several people use the gateway, see
  [A gateway with several users](#a-gateway-with-several-users).
- **The gateway runs on another machine:** your browser must reach the gateway's sign-in port.
  Set `callback_port: 8085` under the server's `oauth`, run
  `ssh -L 39400:localhost:39400 -L 8085:localhost:8085 <host>`, and open the dashboard as
  `http://localhost:39400/ui`. Sign in to one server at a time. The dashboard starts a sign-in only
  when you open it as `localhost` or `127.0.0.1`.
- **The sign-in does not last after you removed a server and added it again:** Google may give no
  new refresh token to an app you already allowed. End its access at
  <https://myaccount.google.com/connections> and sign in again. This ends the access of your other
  Google servers from the same project too, so sign in to those again as well.
- **A file is missing from a Drive search:** it may still exist. Google leaves out files it does not
  let AI tools read, for example because of your organisation's rules, copy protection or client-side
  encryption, and does not say so. Downloading such a file is refused. See
  [which files qualify](https://developers.google.com/workspace/drive/api/guides/drive-mcp-server-file-eligibility).
- **An action is refused because it needs your approval:** see the next section.

### Actions that need your approval

Google decides on every call whether you must approve it first. Unless you or your administrator
chose otherwise, [it asks](https://developers.google.com/workspace/guides/mcp-elicitation#when-approvals-are-requested):

- always, before something is moved to the trash
- before a change that reaches other people, such as mail to them, an edit to a shared file or a
  calendar invitation
- sometimes, before a file is read or changed that belongs to someone else or is shared outside your
  organisation

Work that only you see, such as a draft, a private file or mail to yourself, normally needs none.

The approval form opens in your MCP client, and the gateway passes your answer to Google. Make such a
call directly: inside a chain, a playbook or a background task nobody can be asked. The client must
be able to show forms, and [some connections cannot carry one](PROTOCOL_COMPATIBILITY.md). Without a
form, Google refuses the call with an error it names `MissingRequiredClientCapability`, and the
action is not done.

### Several Google accounts

- **On your own gateway:** have one entry per account. Copy the entry `add` wrote in `gateway.yaml`
  under a second name, for example `gmail-private` and `gmail-work`, and sign in to each with its own
  account. Your AI sees them as separate servers. Both can use the same OAuth client if it accepts both
  accounts. A client from a **Personal** project accepts only the account that made it: make a second
  client with the other account, and name its id and secret in that account's entry.
- **On a gateway with several users:** each person can connect one Google account, because the gateway
  accepts only one `personal_managed` account definition for Google.

We have not tried two accounts live yet.

### A gateway with several users

An entry written by `add` is refused to everyone there until you choose one of these:

- **Each person uses their own Google account.** Replace `oauth` with `account` in each entry, as in
  [MULTI_USER.md](MULTI_USER.md). People connect their account through the session bridge. Several
  entries may name the same account definition: one consent then covers the scopes of all of them,
  and each of those servers receives a token with all those scopes.
- **Everyone uses one Google account.** Set `shared_account: true` under `oauth`. Everyone who may
  call the server then acts as that account, within the scopes granted to the server and the tools
  the gateway lets them call. Choose this knowingly.

### From the `gws_*` tools to Google's servers

The gateway's own 18 `gws_*` tools are still there and on by default. This table shows what Google's
servers offer for each. It follows Google's reference pages as of 2 January 2027. Tried against a live
account that day, with 4.0.0-beta.6 and read-only scopes: Gmail's `search_threads` and Calendar's
`list_calendars`, which is not in this table. Both worked. No other tool has been tried yet, and none
that writes. "Writes" means the server entry must keep its write scopes.

| Tool | On Google's servers | What differs |
|---|---|---|
| `gws_calendar_events` | `google-calendar`: [`list_events`](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/list_events) | Nothing, by Google's description, which does not say whether a repeating event comes back as single dates. |
| `gws_calendar_insert` (writes) | `google-calendar`: [`create_event`](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/create_event) | Google's tool mails every guest unless you set `notificationLevel`; ours has no such setting and does not say whether guests get mail. |
| `gws_chat_send` (writes) | `google-chat`: [`send_message`](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/send_message), only after you [add its right yourself](#let-chat-send-messages) | In part. The entry is read-only as it comes. To answer in a thread, it takes Google's thread id, not a thread key. |
| `gws_docs_create` (writes) | `google-drive`: [`create_file`](https://developers.google.com/workspace/drive/api/reference/mcp/tools_list/create_file) with the type `application/vnd.google-apps.document` | Nothing, by Google's description, but it is on the Drive server: `google-docs` cannot create a document. |
| `gws_docs_read` | `google-docs`: [`read_doc`](https://developers.google.com/workspace/docs/api/reference/mcp/tools_list/read_doc) | Nothing, by Google's description. |
| `gws_docs_write` (writes) | `google-docs`: [`update_doc`](https://developers.google.com/workspace/docs/api/reference/mcp/tools_list/update_doc) | Ours only adds text at the end; Google's can also replace text that is there. To add only, send an `insertText` request with `endOfSegmentLocation`. |
| `gws_drive_list` | `google-drive`: [`search_files`](https://developers.google.com/workspace/drive/api/reference/mcp/tools_list/search_files) | In part. Queries say `title`, not `name`, and only listed terms work. Sorts only by time changed or time viewed. |
| `gws_drive_upload` (writes) | `google-drive`: [`create_file`](https://developers.google.com/workspace/drive/api/reference/mcp/tools_list/create_file) | In part. It takes the content in the call, not a file path, and turns supported files into Google's own types unless told not to. Neither tool says what happens when the name is already taken. |
| `gws_gmail_forward` (writes) | `google-gmail`: [`forward`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/forward) | Nothing, by Google's description. Both mail the address you give; Google's can also copy others in. |
| `gws_gmail_reply` (writes) | `google-gmail`: [`reply`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/reply) | Google's tool can also answer everyone (`replyAll`, off by default) or the addresses you name; ours has neither choice and does not say who gets the reply. |
| `gws_gmail_search` | `google-gmail`: [`search_threads`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/search_threads) | In part. It lists conversations, not single messages: at most 50 a page, each with up to 5 messages. |
| `gws_gmail_send` (writes) | `google-gmail`: [`send_message`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/send_message) | Nothing, by Google's description. Both mail the to, cc and bcc addresses you give. |
| `gws_gmail_triage` (writes) | `google-gmail`: [`update_message_labels`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/update_message_labels) | In part. `TRASH` and `SPAM` need other tools, such as `trash_message` and `mark_message_spam`. |
| `gws_gmail_watch` (writes) | None | Google's [list of Gmail tools](https://developers.google.com/workspace/gmail/api/reference/mcp) has nothing for push notifications. |
| `gws_sheets_append` (writes) | `google-sheets`: [`append_values`](https://developers.google.com/workspace/sheets/api/reference/mcp/tools_list/append_values) | In part. Both add rows after the last one. Ours reads values as if typed unless you choose otherwise; Google's has no such choice and does not say how it reads them. |
| `gws_sheets_read` | `google-sheets`: [`get_values`](https://developers.google.com/workspace/sheets/api/reference/mcp/tools_list/get_values) | Nothing, by Google's description. |
| `gws_tasks_create` (writes) | `google-tasks`: [`create_task`](https://developers.google.com/workspace/tasks/reference/mcp/tools_list/create_task) | In part. It cannot create a subtask. The due date is `deadlineDate`; a task with `scheduledDate` and `scheduledTime` also notifies you at that time. List ids you saved from our tools do not work here: get new ones with `list_task_lists`. Without one, both use your default list. |
| `gws_tasks_list` | `google-tasks`: [`list_tasks`](https://developers.google.com/workspace/tasks/reference/mcp/tools_list/list_tasks) | Without a list id it returns the tasks of every list; set `filter.taskListId` to `"~default"` for your default list only, as ours does. List and task ids you saved from our tools do not work here: get new list ids with `list_task_lists`, and task ids from this tool. |

To work with Google Workspace from a shell instead, use Google's own command-line tool, `gwscli`.

## Undeclared argument keys

A `tools/call` whose arguments carry a key the tool's `inputSchema` does not declare, at any
depth, is refused with `isError: true` before it reaches the backend. That applies on `/mcp` and on
the direct `/mcp/{name}` route, `passthrough` backends included. The schema is the one the
caller's own `tools/list` returned. For a tool the gateway has not listed for that caller yet, it
lists the backend's tools once, as that caller, before judging the call (see
[UPGRADING-4.0.md §59](UPGRADING-4.0.md#59-a-tool-call-on-a-cold-catalogue-lists-the-backend-first)).

`input_schema_enforcement` sets the rule per backend:

| Value | Behaviour |
|---|---|
| `closed` (default) | An object level that lists `properties` or `patternProperties` without stating `additionalProperties` is closed. `{"type": "object"}` and `properties: {}` stay free maps. |
| `standard` | JSON Schema's default: only `additionalProperties: false` closes a level. |
| `off` | No check. |

On a backend with identity propagation (each caller has its own catalogue), the mode governs only
the argument keys. Whatever its value, a tool the caller's own catalogue withholds (an invalid
`inputSchema`, a poisoned description) or does not list answers JSON-RPC `-32601`, exactly as a
name the gateway does not know, and nothing is sent. The shared catalogue is never consulted for
it. See "Per-user backends answer from the caller's own catalogue" in
[the upgrade guide](UPGRADING-4.0.md).

## Tools with a poisoned description

Every tool a backend lists is checked with the tool-poisoning rule (AX-010): its descriptions and
titles at any depth, and its names and other values for hidden instructions. A tool that fails it
at blocking severity is left out of every tool list and refused by name, for every caller of the
backend, once any listing has shown it. The gateway logs a `Tool withheld` warning once per
distinct tool text, with the rule's findings and a digest.

`allow_flagged_tools` serves a tool you have reviewed, pinned to that digest:

```yaml
backends:
  my-backend:
    url: "https://mcp.example.com/mcp"
    allow_flagged_tools:
      # The digest the warning names.
      tool_name: "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab"
```

Any changed text of the tool gives a new digest, and the tool is withheld again. See UPGRADING-4.0 §75.

## Offering only some of a backend's tools

`allowed_tools` names the only tools a backend offers, to every caller:

```yaml
backends:
  my-backend:
    url: "https://mcp.example.com/mcp"
    allowed_tools: [search, "get_*"]
```

Each entry is an exact name or a trailing `prefix*`, matched on `tool` or `my-backend:tool`, the
same grammar as an API key's `allowed_tools`. A tool outside the list is left out of every tool
list and refused by name as an absent tool, including one the server adds later. The admin tools
list still shows it, marked not selected, so it can be added, and the admin config view
(`/ui/api/config`) shows each backend's list as written. The web UI's add API takes the ticked tools
(`allowed_tools` in `POST /ui/api/backends`); the preview's checkboxes come with the Servers screen.

The list narrows and never widens. A call must pass all three tool scopes: the API key's
`allowed_tools` and `denied_tools`, the backend's `allowed_tools`, and the global
`security.tool_policy`. Each is judged when a call is admitted, so a call admitted before a
narrowing reload finishes its own retries. An older binary ignores `allowed_tools` and exposes
every tool: read the rollback note in UPGRADING-4.0 before you roll back.

## First-time OAuth interactive authorization

The first time an OAuth backend is exercised, the gateway opens a browser tab
for the user. As of v2.12.0 this handshake runs on a detached `tokio::spawn`
task that survives MCP-client request cancellation — the token persists to
`~/.mcp-gateway/oauth/` even if the calling `tools/call`
times out. The second call from the client then proceeds with the cached
token.

To sign in before any client needs the backend, open the dashboard's Servers
page (`/ui#servers`) and use Sign in beside it, or open
`/ui/servers/NAME/actions` if no link shows. A warm start never begins an OAuth login, since
nobody is at the browser to finish it: for a backend that needs one, it
refreshes a refreshable grant if it can, and otherwise logs one line naming
the backend and how to sign in. The next tool call from an MCP client also
starts the login.

Listing names in `warm_start` narrows warm start to those backends: every other
backend's tools are not listed at boot. Until such a backend has been listed, a
`tools/call` to it can go out without its `Mcp-Param-*` headers, and a backend
that validates those headers rejects the call.

See [OAUTH_CONFIG.md § First-time interactive authorization](OAUTH_CONFIG.md#first-time-interactive-authorization-mik-4486)
for details and tracked under MIK-4486.
