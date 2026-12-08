# Upgrading to 4.0.0

From any 3.x release. Your `gateway.yaml` loads unchanged — no migration edits it, and the
gateway makes no automatic change to your configuration on upgrade.

On the first `serve` after the upgrade, the gateway prints a one-time notice to stderr listing
items 1-4 below, then stamps the new version. The notice is printed rather than logged, so
`--log-level error` and `RUST_LOG` filters cannot swallow it.

The rest of the list has no startup notice, for three different reasons. Items 5 and 9 are
changes to the license and to a removed CLI surface rather than to running behaviour. Items
6-8 are decided per request or per backend, so there is no single moment at startup at which
the binary could know whether a given deployment is affected. Item 10 has no notice because it
moves no file; it only changes where new state is written.

**Items 2 and 8 refuse the gateway's start. Item 7 permanently fails the backend it names,
with one warning, and the gateway starts without it.** Read those three first if you are
upgrading a running deployment.

## What changed

| # | Change | Action needed |
|---|---|---|
| 1 | OAuth credentials are stored per issuer | Re-authorize each OAuth backend once |
| 2 | A malformed `env_files` line fails startup | Fix the line the error names |
| 3 | Protocol `2024-10-07` is no longer advertised | None for conforming clients — see below |
| 4 | Rate-limited responses no longer trip the breaker | None — this removes a failure mode |
| 5 | One license across the repository | Commercial use outside the [free permissions](../COMMERCIAL.md#free-use-and-optional-support) needs a commercial license |
| 6 | Caching requires an identifiable protocol revision | Send the version header, or `initialize` the session |
| 7 | An OAuth backend must be on TLS or loopback | Put TLS in front of it, or move it to `127.0.0.1` — no opt-out |
| 8 | A credential-bearing backend on plain `http://` is refused at load | Use TLS, or set `allow_cleartext_credentials: true` on that backend |
| 9 | The savings estimates are gone from stats | Drop `--price`; compute cost from `total_cached_tokens` yourself |
| 10 | Server state follows `MCP_GATEWAY_CONFIG_DIR` | If you set it, copy three files across once — see below |

## 1. OAuth credentials are stored per issuer

Tokens stored by 3.x are **not migrated**. Nothing is lost and nothing is silently reused
under a new key: each OAuth backend simply re-authenticates on its next use.

Expect one authorization prompt per OAuth backend, once. No config change is needed. If your
deployment is unattended, trigger each backend deliberately rather than discovering the prompt
on a user's first call.

## 2. A malformed line in an `env_files` file now fails startup

In 3.x a line that could not be parsed was skipped silently, so a typo cost one missing
environment variable and the gateway started anyway — usually failing later, somewhere
unrelated.

In 4.0.0 the same typo refuses the start and names the offending line. This is the change most
likely to surprise a running deployment, because a file that "worked" for months can hold a bad
line that never mattered until now.

Before upgrading a production gateway, start it once against your real `env_files` in a
throwaway environment. A refused start with a line number is a one-minute fix; a refused start
during a deploy window is not.

## 3. Protocol version `2024-10-07` is no longer advertised

`2024-10-07` is not a revision the MCP specification has ever defined. It was listed in the
gateway's supported set from the first negotiation commit until 4.0.0, where it was removed
(`src/protocol/mod.rs:32-37`).

The removal changes what the gateway *claims*, not how it answers. `server/discover` publishes
the supported set as the gateway's own statement of what it speaks, so an invented revision in
that list was a false claim. Negotiation itself was never affected: `negotiate_version` matches
exactly, and no conforming client can request a revision that does not exist.

Nothing is rejected. A client naming `2024-10-07` in `initialize` gets `2025-11-25` back —
the same fallback any unrecognized version string gets, before and after this release
(`tests/integration.rs:37`). There is no error and no refused session.

`2024-11-05` and every later revision negotiate exactly as before. The startup notice advises
upgrading a client that speaks only `2024-10-07`; in practice such a client would have been
getting the fallback all along.

## 4. Rate-limited backend responses no longer count as failures

HTTP 429 and its equivalents are excluded from the error budgets and from the circuit breaker
(GH #475). In 3.x a backend that was merely busy could be tripped open and taken out of
rotation — the gateway punished a backend for applying backpressure correctly.

There is nothing to change. Expect fewer spurious breaker openings, and note that a genuinely
broken backend that happens to answer 429 will now stay in rotation longer.

One boundary is deliberate and worth knowing: a capacity failure worded as a throttle — for
example `request throttled: upstream out of capacity` — is still treated as rate limiting and
therefore still exempt. Narrowing that needs a rate-limit co-signal and is not in 4.0.0.

## 5. One license across the repository

4.0.0 retires the MIT core and the per-file allowlist that enumerated it. Every first-party file
in this repository is now under the **PolyForm Noncommercial License 1.0.0**
([ADR-013](adr/ADR-013-single-noncommercial-license.md), [LICENSES.md](../LICENSES.md)).

Permitted noncommercial and nonprofit use remains free. Commercial use outside
those free permissions requires a commercial license — see
[COMMERCIAL.md](../COMMERCIAL.md). If you adopted the gateway under the previous MIT core, this
is the change to route past whoever approves your licensing, not a runtime concern.

## 6. Responses are cached only for a known protocol revision

The response cache is now keyed by the protocol revision the request was served under, and a
request whose revision cannot be identified is not cached at all
(`cache_protocol_revision`, `src/protocol/meta.rs:514`). A modern request carries its revision
in the body. A legacy request must supply it in the `MCP-Protocol-Version` header, or have
bound one by completing `initialize` on the session.

In 3.x the cache had no such key, so a response fetched for a caller that declared no revision
could be served to a caller asking under a different one. Refusing to key what cannot be
identified is the safe half of that trade, and the skip is deliberate rather than a fallback.

**This is the item most likely to surprise you.** A client that sends no
`MCP-Protocol-Version` header *and* does not run `initialize` — a bare stateless `POST`, which
is common in load generators, probes and simple scripts — loses response caching entirely on
upgrade, and that traffic goes to your backends instead. Nothing errors; throughput and backend
load change. The gateway's own rate limits (default 100 rps, burst 50) then apply to calls that
previously never reached them.

Send `MCP-Protocol-Version` on stateless requests, or complete `initialize` and reuse the
session. Either restores caching; neither requires a configuration change.

## 7. `gateway_list_servers` reports `tools_count` as null until a backend's tools are known

In 3.x, `tools_count` was always a number, and a backend whose tools had not been loaded yet
reported `0`. Agents read that `0` as "this backend serves no tools" and gave up on backends
that answer `tools/call` fine. In 4.0.0 `tools_count` is JSON `null` whenever `tools_known` is
`false`. A number, including `0`, still means a known count.

A client that parsed `tools_count` as an integer must accept `null`: treat it as "not known
yet", read `tools_known`, and call `gateway_list_tools(server)` to load the list.

## 10. Server state follows `MCP_GATEWAY_CONFIG_DIR`

In 3.x the server wrote `usage.json` (the usage counts that rank search results),
`transitions.json` and `costs.json` under `~/.mcp-gateway` even when
`MCP_GATEWAY_CONFIG_DIR` pointed somewhere else. 4.0.0 writes them under that directory, as it
already did for the upgrade stamp. A relative value resolves against the gateway's working
directory.

If you do not set `MCP_GATEWAY_CONFIG_DIR`, or set it to the full path of
`.mcp-gateway` in your home directory, nothing changes (a literal `~` is not expanded).
Otherwise the first 4.0.0 start begins with empty usage, transition and cost history. To keep
it, stop the 3.x gateway and let it exit (it writes the files on a graceful shutdown), then copy
whichever of `usage.json`, `transitions.json` and `costs.json` exist in `~/.mcp-gateway` into
your configured directory before that start.

`costs.json` holds today's spend against the daily budgets. 4.0.0 and 3.5.2 put it back on
start, so a restart no longer resets a daily cap; without the copy, the first 4.0.0 start
begins the day's budgets at zero. A file saved on an earlier day is not carried over.

## After upgrading

- Confirm the version stamp advanced: the notice prints once and not again.
- Re-authorize OAuth backends at a time you choose rather than on a user's first call.
- If startup is refused, read the error — item 2 is the one that refuses rather than warns.

## Rolling back

Downgrading to 3.x loads the same `gateway.yaml`, because 4.0.0 never edited it. The upgrade
leaves the 3.x token files in place — its migration prints the notice and stamps the version,
and touches no credential (`src/commands/upgrade.rs:264`). A rollback therefore picks those
files back up rather than prompting again, unless the tokens expired in the meantime. What 4.0.0
wrote under the per-issuer key is simply not read by 3.x.

Item 10 rolls back the same way: 3.x reads `usage.json`, `transitions.json` and `costs.json`
from `~/.mcp-gateway` again, so history 4.0.0 recorded under `MCP_GATEWAY_CONFIG_DIR` is not
seen until you stop 4.0.0 and copy those files back.

Personal account custody does not roll back the same way. Back up the custody store's
authority and record directories before upgrading. The authority manifest gains an
`authorization_generations` field once an account is connected, disconnected, marked for
reconnection or fenced, and older versions refuse a manifest that carries it rather than read
it. The same holds for `revocation_sequence` and `subject_fences`, written once a provider
account is disconnected, and for the `provider_subject` an entry gains when its grant names the
provider account. A manifest in which none of these has been written is written exactly as
before.
