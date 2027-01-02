# The command line

How `mcp-gateway` commands report results and failures, so scripts can rely on them.

## Output rules

- Data goes to stdout. Messages, progress and errors go to stderr, so `mcp-gateway ... > out.json` captures
  only the data.
- A JSON document the CLI writes itself, such as an error from `api --json`, carries `schema_version`.
- `audit show` and `list --json` print a bare JSON array, without `schema_version`.
- JSON passed through from the gateway, such as an `events dead-letters` answer, keeps the gateway's shape.
- An error is two lines on stderr: `error: <what went wrong>`, then what to do next. With `api --json`,
  `dashboard-link --json` or `auth status --json`, the error is one JSON document instead.
- A verify command prints its verdict document with `--json` whether the verdict passes or fails; the exit code is 0 for a pass and 1 for a fail.
- A credential (`MCP_GATEWAY_TOKEN`), a looked-up email or a page token never appears in an error. If the
  report would still show one after redaction, a fixed sentence replaces it, or nothing prints at all.

## Exit codes

`api`, `dashboard-link`, `auth status`, `events dead-letters`, `audit lookup-email`, `backends update`, `backends revive`,
`backends preview`, `cap remote` (`list`, `show`, `create`, `update`, `remove`, `validate`), `cap import` (its gateway
forms), `registry search`, `discovery list`, `discovery adopt`, `config show` and `config reload` exit with these
codes, and so do `add`, `remove` and `list --available` when they send to a gateway. Every other command exits 0 on
success,
2 when it is called wrong and 1 for any other failure. A check that answers no (`validate` with findings, a failed
`audit verify`) keeps the code it has always had.

| Code | Meaning |
| --- | --- |
| `0` | ok |
| `1` | local failure |
| `2` | usage |
| `3` | auth refused |
| `4` | not found |
| `5` | network |
| `6` | gateway |
| `7` | declined |
| `8` | uncertain outcome |
| `130` | interrupted (reserved) |

What each code tells a script:

- **1**: something on this machine failed, such as unreadable stdin or output that could not be written.
- **2**: the command, its arguments, its input or its settings are wrong. Fix them before retrying.
- **3**: no usable credential (`MCP_GATEWAY_TOKEN` is not set and there is no saved login), the saved login is for
  another gateway, the gateway refused the credential (401), or the credential lacks permission (403), or
  `auth status` found the gateway does not accept the key.
- **4**: the gateway does not have what was asked for.
- **5**: the gateway could not be reached, or its answer to a read was lost on the way. Retrying is safe.
- **6**: the gateway answered with an error, or with an answer the CLI cannot use, or `auth status` could not get a
  verdict.
- **7**: the command asked before deleting something and the answer was not yes. Nothing was changed. A command
  that would ask runs without a terminal only with `--yes`, and otherwise exits 2.
- **8**: a change was sent, but whether the gateway applied it is unknown. Check the gateway's state before
  sending it again.
- **130** is reserved and not used yet.

## Where remote commands send their request

`api`, `audit lookup-email`, `auth status`, `dashboard-link`, `events dead-letters` and `stats` talk to a running
gateway. Each takes the gateway's base URL from the first of these that is set:

1. `--gateway URL`.
2. The `MCP_GATEWAY_URL` environment variable.
3. A saved login (`mcp-gateway login`), for the typed administration commands below only.
4. The address in `--config` (`server.host` and `server.port`), else `http://127.0.0.1:39400` for `stats`.

The old spellings `--url` and `-u` still work on these six commands.

`api`, `audit lookup-email`, `auth status`, `dashboard-link`, `events dead-letters` and the commands below that
administer a running gateway send a credential; `stats` sends none. The credential is never a flag. It is the `MCP_GATEWAY_TOKEN`
environment variable when that is set (an empty value is refused). When it is unset, it is the saved login, which is
sent only to the origin (scheme, host and port) it was saved for: a command aimed at any other gateway is refused
before it sends a request. The saved login is used only with a gateway URL whose path, once parsed, is the root (a
path such as `/prefix/..` normalises to the root and is accepted; the request then goes to the origin), and which has
no query, fragment, user name or password. A gateway URL holding a user name or password is refused with either
credential. With `MCP_GATEWAY_TOKEN` set, `dashboard-link`, `events dead-letters`, `audit lookup-email` and `auth
status` refuse a gateway URL with a query or fragment too, because each appends its route (and the route's own
query) to the URL; a path prefix such as `https://host/gw` still works.

`backends update`, `backends revive`, `registry search`, `discovery list --source gateway`, `discovery adopt`,
`config show` and `config reload` administer a running gateway the same way, from steps 1 to 4. Each sends the
one request the web UI sends, once, so the gateway applies that route's permission, validation and audit; nothing is
written on this machine. If the answer to a change is lost, the command exits 8 and does not retry: check the
gateway before you send it again. `config show` prints a sanitized snapshot, not gateway.yaml text. `backends
revive` exits 6, with the gateway's answer on stdout, when the backend's transport was not rebuilt.

With neither `--gateway` nor `MCP_GATEWAY_URL`, these commands, `cap remote` and the gateway forms of `cap import`
(`--preview`, `--file`, `--digest`, `--select`) go to the saved login's gateway with the saved key, and not to the
config file's listener; `MCP_GATEWAY_TOKEN` is never sent to it. A saved login that cannot be read or used ends the
command with its own error: nothing goes to another gateway. `registry search`, `config show` and `cap remote list`,
`show` and `validate` read at once. Every other one changes something (`discovery list` too: its scan starts a
process on the gateway's host), so it asks first, naming the gateway, the command and its target; `--yes` answers
the question, and with no terminal and no `--yes` it is refused with exit 2 before anything is sent. Every one of
these commands prints one line on stderr naming the gateway it sends to and where that came from (`flag`,
`environment`, `saved login` or `config listener`). A gateway answer that echoes the saved key is printed with the
key masked.

`cap remote` edits a running gateway's capabilities the same way, from the same destination steps. `cap remote
list` and `cap remote show NAME` read them; `show` prints the capability and, on stderr, its revision.
`cap remote create NAME --file FILE` sends the YAML as a new capability, `cap remote update NAME --file FILE
--if-match REVISION` replaces it, and `cap remote remove NAME --if-match REVISION` deletes it. `cap remote validate
NAME --file FILE` checks YAML without saving it. `--file -` reads standard input. Take the revision from the `show`
you edited, quoted exactly as printed: the command sends it as given and never loads a newer one, so a change
someone else made in the meantime is refused, not overwritten. Local `cap list` and `cap validate` still read local
files.

`add`, `remove` and `list --available` work on the local config file, unless `--gateway` or `MCP_GATEWAY_URL`
names a gateway: then they send the web UI's request to it instead. With a gateway, `add` takes no `-e`,
`--env-file`, `--keep-as-text` or `--force`, and `remove` takes no `--force`. With a gateway, a command after
`--` is sent only when every argument is a plain word (ASCII letters and digits and `. _ / : = @ + -`), because the
gateway splits the command string into arguments with its own host's rules; for anything else, pass the whole
command with `--command`, quoted the way the destination gateway's argument parser splits it. `list` (without `--available`) and
`get` read the local file only and refuse a gateway destination. Sent to a gateway, `add` prints the gateway's JSON
answer; `remove` prints the gateway's JSON answer as sent: nothing for a 204 without a body, and the
gateway's JSON `note` when it answers 200
(the file kept comment lines it could not place); `list --available` prints the gateway's library as JSON.

## Checking the key: auth status

`auth status` sends the credential the other remote commands would send to `GET /ui/api/status`, once, and prints
four lines: where the key came from (`credential: MCP_GATEWAY_TOKEN` or `credential: saved login (default)`), the key
masked (`key: ****wxyz`, its last 4 characters only when it has at least 16, else `****`), the gateway as resolved,
with any path prefix, and the verdict with its reason:

- **accepted** (exit 0): the gateway signed this key in. That means signed in, not admin: a key without admin rights
  is still accepted. A client certificate never signs a caller in, so the verdict is about the key.
- **rejected** (exit 3): the gateway refused this key (401), or this key lacks permission on this gateway (403).
- **unchecked**: no verdict. Exit 5 when the gateway could not be reached or closed the connection before answering, or when a success's answer was lost (an
  answer cut short after an error status keeps that status's verdict and exit); exit 6 when
  authentication is off on the gateway, when the gateway did not check the key, when its answer has no usable auth
  facts, or for another answer (`the gateway answered HTTP <number>`, never the gateway's own text; a 404 exits 4 and
  an answer the gateway marks as possibly applied exits 8, as on every remote command).

The verdict document goes to stdout for exits 0, 3, 5 and 6 (and for the 4 and 8 above), as four lines or, with `--json`, one JSON document with
`schema_version`, `gateway`, `credential` (`source` and `masked`), `verdict` and `reason` (`null` when
accepted). Only a refusal before the probe (a bad or
blank `MCP_GATEWAY_TOKEN`, a refused gateway URL, unreadable TLS files) prints the shared error document instead. If
the key's text appears in the verdict, stdout is withheld, stderr says `auth status: output withheld because it
contained the key.` (or nothing, when that sentence holds the key too), and the exit is still the verdict's. When the reader closes stdout early, the exit is still the
verdict's.

## Saving a key you already have: login

`login --with-token --gateway <url>` reads one key from standard input (a file redirect or a pipe from a password
manager; never an argument, and a terminal is refused before anything is read), asks the gateway once whether it
accepts that key, and saves it as the login (profile `default`) only when it does. The gateway is `--gateway` or
`MCP_GATEWAY_URL` (the old `--url` spelling works too) and never the address in `--config`: a guessed address must not
receive a key, so with neither set `login` refuses (exit 2) and sends nothing. The key is at most 4096 bytes; one
trailing line end is dropped and nothing else is trimmed, and a key that is empty, starts or ends with a space, or holds
a control character is refused (exit 2): it is the same check the saved login is read back with, so a key `login`
accepts is a key every remote command sends. A key the gateway rejects exits 3; a gateway that cannot say (no answer,
authentication off, another status)
exits 8; in both cases nothing is saved. `MCP_GATEWAY_TOKEN` neither replaces the key nor blocks the login. A login over
an existing one deletes the previous key once the new one is live, so one key remains (a previous key that was not
saved by this login's own key space, such as a restored profile's, is left alone and logged); if that delete fails, the
login still succeeds, says so, and the next login or logout removes it.

## Removing the saved login: logout

`logout` takes no arguments. It removes the saved login (profile `default`) from this machine: the stored key first,
then the profile that names it. It sends nothing to any gateway, so the key stays valid there until an admin revokes
it, and it says so. When it removes a login and `MCP_GATEWAY_TOKEN` holds a non-blank value, it also says that only the
stored profile was touched; a blank value does not stop it. With no saved login it says so and exits 0. If it stops between the two
removals, run it again to finish.

## Request bodies

`api --data` takes a body inline, from `@FILE`, or from standard input (`-`), up to 16 MiB. It must be JSON, with
two exceptions chosen by the route, never by a flag: a PUT to one capability (`/ui/api/capabilities/NAME`, with or
without `?validate=1`) and a POST to its `validate` route send the body as `application/x-yaml`, byte for byte.

Saving or deleting a capability needs the revision of the copy you loaded, so a change someone else made in the
meantime is never overwritten. `api GET /ui/api/capabilities/NAME > NAME.yaml` prints the file and, on stderr, a
line `api: revision "<sha256>"; ...`. Edit the file, then
`api PUT /ui/api/capabilities/NAME --data @NAME.yaml --if-match '"<sha256>"'`, quoting the value exactly as
printed. Take the revision from the same load as the text you edited, never from the capability list. If the save
is refused because the file changed, load it again, make your change on the new text, and save with the new
revision. A delete takes `--if-match` the same way: load the file, check it is the version you mean to remove, then
`api DELETE /ui/api/capabilities/NAME --if-match '"<sha256>"'`. If the delete is refused because the file changed,
load it again and check the new version before deleting with the new revision.

## What an imported API may do: cap access

A new import is read only: tools that only read work at once, and tools that can change data are saved but off.

- `mcp-gateway cap access` shows your imports and what each may do.
- `mcp-gateway cap access NAME read-write` switches on all tools of that API; `read-only` switches those that can
  change data off again.
- `--access read-write` at the import, for example with `cap import`, switches them on from the start.

Files from imports made before this setting existed stay on, and `cap access` counts them but cannot switch them. To
make such an API read only, delete its files and import the document again. Keep a copy of files you edited; the import
does not know your changes. To switch off one tool, rename its file to `NAME.yaml.off`.

## Command classes

Every command is in one class:

- `JSON_CAPABLE` commands have a JSON form: `--json`, or `--format json`.
- `JSON_DEFAULT` commands always print JSON:
  stdout is JSON, errors are human text on stderr, and a script reads the exit code.
- `PASSTHROUGH` commands print the gateway's answer exactly as it was sent, in the route's own form (`cap remote
  show`: the capability's YAML); errors are human text on stderr.
- `PENDING_JSON` commands print data with no JSON form yet. None does today; a new one would be listed here.
- `ACTION` commands change something and print only status.
- `SCRIPT` commands print a script.

| Command | Class |
| --- | --- |
| `accounts init-store` | `ACTION` |
| `accounts migrate-credentials` | `ACTION` |
| `add` | `ACTION` |
| `api` | `JSON_CAPABLE` |
| `audit lookup-email` | `JSON_DEFAULT` |
| `audit show` | `JSON_DEFAULT` |
| `audit verify` | `JSON_CAPABLE` |
| `auth status` | `JSON_CAPABLE` |
| `backends preview` | `JSON_DEFAULT` |
| `backends revive` | `JSON_DEFAULT` |
| `backends update` | `JSON_DEFAULT` |
| `cap access` | `ACTION` |
| `cap discover` | `JSON_CAPABLE` |
| `cap import` | `ACTION` |
| `cap import-url` | `ACTION` |
| `cap install` | `ACTION` |
| `cap list` | `JSON_CAPABLE` |
| `cap pin` | `ACTION` |
| `cap registry-list` | `JSON_CAPABLE` |
| `cap remote create` | `JSON_DEFAULT` |
| `cap remote list` | `JSON_DEFAULT` |
| `cap remote remove` | `JSON_DEFAULT` |
| `cap remote show` | `PASSTHROUGH` |
| `cap remote update` | `JSON_DEFAULT` |
| `cap remote validate` | `JSON_DEFAULT` |
| `cap search` | `JSON_CAPABLE` |
| `cap test` | `JSON_CAPABLE` |
| `cap validate` | `JSON_CAPABLE` |
| `config reload` | `JSON_DEFAULT` |
| `config show` | `JSON_DEFAULT` |
| `dashboard-link` | `JSON_CAPABLE` |
| `demo` | `ACTION` |
| `discovery adopt` | `JSON_DEFAULT` |
| `discovery list` | `JSON_DEFAULT` |
| `doctor` | `JSON_CAPABLE` |
| `events dead-letters` | `JSON_DEFAULT` |
| `get` | `JSON_CAPABLE` |
| `hash-key` | `JSON_CAPABLE` |
| `identity grants grant` | `JSON_CAPABLE` |
| `identity grants list` | `JSON_CAPABLE` |
| `identity grants revoke` | `JSON_CAPABLE` |
| `import apply` | `JSON_CAPABLE` |
| `import preview` | `JSON_CAPABLE` |
| `init` | `ACTION` |
| `kubernetes apply-plan` | `JSON_CAPABLE` |
| `kubernetes controller` | `JSON_CAPABLE` |
| `kubernetes plan` | `JSON_CAPABLE` |
| `list` | `JSON_CAPABLE` |
| `login` | `ACTION` |
| `logout` | `ACTION` |
| `provenance public-key` | `JSON_DEFAULT` |
| `provenance verify` | `JSON_CAPABLE` |
| `ranking eval` | `JSON_CAPABLE` |
| `registry search` | `JSON_DEFAULT` |
| `remove` | `ACTION` |
| `runtime compile` | `JSON_DEFAULT` |
| `serve` | `ACTION` |
| `setup export` | `ACTION` |
| `setup wizard` | `ACTION` |
| `skills generate` | `ACTION` |
| `skills import` | `ACTION` |
| `skills list` | `JSON_CAPABLE` |
| `skills remove` | `ACTION` |
| `skills search` | `JSON_CAPABLE` |
| `skills show` | `JSON_CAPABLE` |
| `stats` | `JSON_CAPABLE` |
| `tls init-ca` | `ACTION` |
| `tls issue-client` | `ACTION` |
| `tls issue-server` | `ACTION` |
| `tool completions` | `SCRIPT` |
| `tool inspect` | `JSON_CAPABLE` |
| `tool invoke` | `JSON_CAPABLE` |
| `tool list` | `JSON_CAPABLE` |
| `trust generate` | `JSON_CAPABLE` |
| `trust inspect` | `JSON_CAPABLE` |
| `trust lab evaluate` | `JSON_CAPABLE` |
| `trust validate` | `JSON_CAPABLE` |
| `upgrade` | `ACTION` |
| `validate` | `JSON_CAPABLE` |

## JSON forms

Every `JSON_CAPABLE` and `JSON_DEFAULT` command has one JSON form; a `PASSTHROUGH` command prints the gateway's
answer as sent and has none. The forms added in 4.0.0 list their top-level keys; each key is
always present (`null` or `[]` when there is nothing to say), so a script can read one shape.

| Command | Flag | Shape |
| --- | --- | --- |
| `api` | `--json` | the gateway's JSON answer; errors as one JSON document on stderr |
| `audit lookup-email` | (none) | the gateway's lookup page, passed through |
| `audit show` | (none) | array of log entries |
| `audit verify` | `--json` | schema_version, ok, hmac_checked, signed_entry_seen, scope, entries_checked, segments_checked, segments_expired, failed_check, failed_at_counter, error, warnings, notes |
| `audit verify --export` | `--json` | schema_version, valid, reason, rows, truncated, integrity_failed, kid, suite |
| `auth status` | `--json` | schema_version, gateway, credential, verdict, reason |
| `backends preview` | (none) | the gateway's answer, passed through |
| `backends revive` | (none) | the gateway's answer, passed through |
| `backends update` | (none) | the gateway's answer, passed through |
| `cap discover` | `--format json` | the discovered servers |
| `cap list` | `--json` | schema_version, directory, capabilities |
| `cap registry-list` | `--json` | schema_version, capabilities |
| `cap remote create` | (none) | the gateway's answer, passed through |
| `cap remote list` | (none) | the gateway's answer, passed through |
| `cap remote remove` | (none) | the gateway's answer, passed through |
| `cap remote update` | (none) | the gateway's answer, passed through |
| `cap remote validate` | (none) | the gateway's answer, passed through |
| `cap search` | `--json` | schema_version, query, capabilities |
| `cap test` | `--json` | schema_version, capability, arguments, result |
| `cap validate` | `--json` | schema_version, name, description, provider, auth, warnings |
| `config reload` | (none) | the gateway's answer, passed through |
| `config show` | (none) | the gateway's sanitized config snapshot, passed through |
| `dashboard-link` | `--json` | schema_version, url |
| `discovery adopt` | (none) | the gateway's answer, passed through |
| `discovery list` | (none) | the gateway's answer, passed through |
| `doctor` | `--format json` | the doctor report (`doctor.v1`) |
| `events dead-letters` | (none) | the gateway's answer, passed through |
| `get` | `--json` | schema_version, name, transport, description, enabled, command, url, env, headers |
| `hash-key` | `--json` | schema_version, key_sha256 |
| `identity grants grant` | `--format json` | the grant written |
| `identity grants list` | `--format json` | the grants |
| `identity grants revoke` | `--format json` | the grant revoked |
| `import apply` | `--format json` | the apply report |
| `import preview` | `--format json` | the preview |
| `kubernetes apply-plan` | `--format json` | the apply report |
| `kubernetes controller` | `--format json` | one report per reconcile cycle |
| `kubernetes plan` | `--format json` | the plan |
| `list` | `--json` | array of backend objects |
| `provenance public-key` | (none) | jwk, thumbprint, and ml_dsa_65_sha256 when the seed has 64 bytes; with `--trust <FILE>` instead keys, a list of kid, thumbprint and ml_dsa_65_sha256 (or null) |
| `provenance verify` | `--json` | schema_version, status, accepted, kid, reason, suite |
| `ranking eval` | `--format json` | the evaluation report |
| `registry search` | (none) | the gateway's answer, passed through |
| `runtime compile` | (none) | the compiled plan |
| `skills list` | `--json` | schema_version, registry, skills |
| `skills search` | `--json` | schema_version, query, skills |
| `skills show` | `--json` | schema_version, name, description, version, effort, allowed_tools, triggers, keywords, source_path, auxiliary_files, code_blocks, body |
| `stats` | `--json` | schema_version, invocations, cache_hits, cache_hit_rate, tools_discovered, tools_available, top_tools |
| `tool inspect` | `--format json` | the tool's schema |
| `tool invoke` | `--format json` | the tool's result |
| `tool list` | `--format json` | the tools |
| `trust generate` | `--format json` | the generated TrustCards |
| `trust inspect` | `--format json` | the TrustCard |
| `trust lab evaluate` | `--format json` | the evaluation report |
| `trust validate` | `--format json` | the validation report |
| `validate` | `--format json` | the validation report |
