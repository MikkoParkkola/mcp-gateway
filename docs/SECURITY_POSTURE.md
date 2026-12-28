# Security posture

This page lists which protections are on in a default install, which ones you turn on yourself
and how, what each one protects against, and what none of them covers. The per-risk mapping,
with source files, is in the [OWASP Agentic AI self-assessment](OWASP_AGENTIC_AI_COMPLIANCE.md).

## On by default

| Layer | What it protects against |
|---|---|
| Loopback bind (`server.host: 127.0.0.1`) | Other machines reaching the gateway. The gateway refuses to start on a network address with auth off, unless `server.allow_unauthenticated_network_bind` says that something in front of it authenticates callers |
| Strict config loading | Running on a config it does not fully understand. The gateway refuses to start on an unknown key, on a config or env file that other users can read, or when a secret reference resolves to nothing. Two references are checked later instead: a missing `server.metrics_token` leaves `/metrics` answering 401, and a personal account's `client_secret_ref` fails when a token is requested |
| Request firewall (`security.firewall`) | Shell injection and path traversal in tool arguments. High-severity findings are blocked and medium ones are logged as warnings |
| Response firewall | Credentials leaking out in tool results, which are redacted. Prompt-injection text in a result is flagged and stays in place |
| Memory-poisoning scanner | Control tokens and role-confusion text written through memory tools such as `remember` and `kv_set` |
| Tool policy (`security.tool_policy`) | A fixed list of high-risk tool names, such as `write_file`, `run_command`, `drop_table` and `shutdown`, is refused. Any other name is allowed unless you add it to the deny list |
| Backend tool selection (`backends.<name>.allowed_tools`, opt-in) | A backend offering tools you did not choose, including ones its server adds later. Unset, every tool is offered. With an API key's tool lists and `tool_policy` it is one of three scopes a call must pass, each judged when the call is admitted |
| SSRF guard (`security.ssrf_protection`) | Tool arguments that point the gateway at private, loopback, link-local or cloud-metadata addresses |
| Tool-description screening | Backend tools whose descriptions carry poisoning patterns. They are withheld from tool lists |
| Per-caller visibility | A credentialled caller seeing or reaching backends it was not granted, once auth is on |
| Destructive-call confirmation | A destructive meta-tool running without the user agreeing to it |
| Capability pin check | Tampering with a pinned capability file. A file whose `sha256:` pin no longer matches is refused |
| Process limits for CLI capabilities | A CLI capability starting arbitrary programs. It runs only if it is pinned and its command is on `capabilities.process_commands`, with no shell, in a private directory, with a cleared environment, an output cap and a timeout. Unset, the list admits the commands the shipped catalogue runs: `gws`, `openpencil-mcp`, `pact-mcp`, `pyghidra-mcp` and `skill-scanner scan`. Setting the key replaces that list, so keep the entries you still need |
| Response inspection and context integrity | Nothing is blocked by default. Both observe tool output and record what they find. Above a 64 KiB threshold, context integrity classifies only the start and end of a tool answer |

## Opt-in

| Setting | Turn it on | What it adds |
|---|---|---|
| Authentication | `auth.enabled: true` with API keys or a bearer token ([Multi-User Setup](MULTI_USER.md)) | Callers on paths outside `auth.public_paths` must identify themselves, and each key reaches only its listed backends. The config `mcp-gateway init` writes has auth on but lists `/mcp` in `auth.public_paths`, so tool calls stay anonymous; remove `/mcp` from that list to require credentials for tools. A public path skips the credential requirement, not the credential: a request that presents a key, bearer or any other `Authorization` header which does not validate is refused 401, on HTTP and on streams alike; only a request that presents nothing is served anonymously, and a dashboard cookie that has ended is cleared, not refused. With auth on, the gateway also requires the audit log below and refuses plain HTTP on a network address unless `server.cleartext_http` says how traffic is protected |
| Audit log | `security.transparency_log.enabled: true` | A hash-chained record of every call. A failed write withholds the result |
| Hardened posture | `security.posture: hardened` | Several controls raised together: context integrity at `team_shared` or stricter and not bypassable, the firewall and anomaly blocking on, backends confined by the SSRF guard (list exceptions in `security.hardened.private_backends`), and message signing required. Needs a restart |
| Context integrity | `security.context_integrity.preset: team_shared` | Tool output that fails the baseline is withheld instead of delivered. Above a 64 KiB threshold only the start and end of an answer are classified, so content in the middle cannot by itself get it withheld |
| Response inspection blocking | `security.response_inspection.action_mode: true` | Anomalous responses are blocked instead of logged |
| Anomaly detection | `security.firewall.anomaly_detection: true`, plus `anomaly_block_threshold` to block | Unusual tool-call sequences. Calls with no caller identity are refused |
| Relay detection | `security.firewall.collusion` with `action: observe` or `block` | Content delivered to one caller that another caller then sends out |
| Message signing | `security.message_signing.enabled: true` with a `shared_secret` | An HMAC signature on `gateway_invoke` responses, which the client must verify to detect tampering. Replay protection needs a nonce from the client; `require_nonce: true` makes it mandatory |
| mTLS | `mtls.enabled: true` ([Deployment Guide](DEPLOYMENT.md)) | Callers without a valid client certificate |
| Identity headers from a proxy | `security.caller_identity` | Spoofed identity headers. They count only from listed proxy addresses or Cloudflare Access |
| Remote backend provenance | `security.remote_server_signing` | A remote backend whose URL or identity was swapped |
| Boundary-call attestation | `GATEWAY_ATTESTATION_MODE=enforce`, plus non-blank `GATEWAY_ATTESTATION_SIGNING_KEY` and `GATEWAY_ATTESTATION_AUDIENCE`: without either, the gateway refuses to start ([upgrade item 46](UPGRADING-4.0.md#46-attestation-enforce-enforces-on-every-route)) | Calls outside their signed task scope |
| Capability pinning | `mcp-gateway cap pin <file>` | Edits to a capability file you have pinned. Unpinned files still load |

To turn CLI capabilities off entirely, set `capabilities.process_execution: disabled`.

## What is post-quantum and what is not

A large quantum computer could one day break today's public-key cryptography. Traffic recorded
now could then be decrypted, so key exchange matters first. Signatures matter once such a machine
exists, because it could then forge them.

### Connections

This table is about the key exchange. There is nothing to turn on for it: the gateway uses what
the other side supports.

| Connection | Post-quantum? |
|---|---|
| Outgoing HTTPS and secure WebSocket: backends, REST capabilities, agent-to-agent, sign-in, event callbacks, skill downloads, `doctor` checks, the daily heartbeat | Yes, when the other server supports it, even if it prefers a classical key exchange. The fallback for older servers is described below |
| Incoming connections with `mtls.enabled: true` | Yes, when the client supports X25519MLKEM768, wherever it lists it |
| Incoming connections through a reverse proxy | Decided by the proxy and the client |
| Plain HTTP, such as the default loopback listener | Not encrypted at all |
| Stdio backends such as `npx` and `uvx` servers | Decided by that program for its own connections |

Outgoing connections start with a post-quantum-only offer: X25519MLKEM768, SecP256r1MLKEM768 or
SecP384r1MLKEM1024. A server counts as old if it rejects this offer, hangs up, or has not completed the TLS
handshake 3 seconds after it began, even if it is only slow. It then gets a second connection that
allows classical key exchange, and for the next hour the gateway allows it from the start. For
HTTPS that hour covers every service on the same host name, for WebSocket only that host and port. A log
line with the server's name reports this. A caller that gives up on an unfinished handshake after a
second or more has the same effect.

Your request travels only over the connection that succeeds, so the server receives it once. With a
proxy, a repeat means another `CONNECT` if the failed attempt already ran through the proxy's tunnel.
If the TLS connection to the proxy itself failed, no `CONNECT` had been sent yet.

This protects against recording now and decrypting later. It does not stop someone who can block
your traffic: by breaking the first attempt they can cause the classical fallback. The server's
certificate is still checked then.

The certificates that prove who is at the other end still use classical signatures (RSA or
ECDSA), on every connection.

### Signatures and keys

| What | Algorithm | Post-quantum? |
|---|---|---|
| Message signing, signed audit log entries, attestation tokens, the receipt's own seal, webhook signatures | HMAC-SHA256 | Yes, with a random secret of 32 bytes or more |
| Stored account tokens | AES-256-GCM | Yes |
| Agent tokens signed with a shared secret | HS256 | Yes, with a random secret of 32 bytes or more |
| Agent tokens signed with a key pair | RS256 | No. The gateway warns when it accepts one; use HS256 |
| Public signature on receipts and Activity exports, with a 64-byte signing seed | Ed25519 and ML-DSA-65 | Yes, for a verifier whose trust entry holds both keys, because it then requires both signatures. See [Post-quantum signature](provenance-public-key.md#post-quantum-signature) |
| The same signature with a 32-byte seed | Ed25519 | No |
| Signature chain, remote backend provenance | Ed25519 | No |
| Identity assertions the gateway sends to backends, and the client assertion (`private_key_jwt`) it signs for token exchange | ES256 | No |
| Sign-in tokens from an identity provider | RSA or ECDSA, chosen by the provider | No |
| Certificates from `mcp-gateway tls` | ECDSA P-384 | No |

## Known limits

- **The starter config leaves tools open.** `mcp-gateway init` turns auth on for the dashboard
  and admin actions, but keeps `/mcp` in `auth.public_paths`. Any process that can reach the
  port can call tools until you remove it.
- **Prompt injection is flagged, not removed.** The response firewall warns about injection text
  but delivers it. Withholding it needs context integrity at `team_shared` or the hardened
  posture, and even then only the start and end of an answer over the 64 KiB threshold are
  checked: injection text in its middle cannot by itself get the answer withheld.
- **Configured backend URLs are trusted.** The SSRF guard does not re-check URLs you put in
  `backends:` unless you set `security.trust_configured_backends: false` or use the hardened
  posture.
- **Failed logins are limited per address, not in total.** Ten different wrong credentials within
  a minute block new logins from that address, normally until the minute ends; one IPv6 /64
  network counts as one address. A credential already accepted from that address keeps working
  during a block. A block can end sooner when more than 4,096 addresses fail at once, and a
  company token already being checked can still get in. Someone with many addresses gets that
  many tries from each, so use long random keys.
- **Legacy HTTP clients skip destructive confirmation** when they cannot answer it. They get a
  warning instead.
- **A stdio caller is always admin**, because it started the gateway process itself.
- **CLI capabilities are confined, not sandboxed.** They run as the gateway's own user. Give
  that user least privilege.
- **Relay detection matches verbatim text only, and is probabilistic on large results.** It
  compares the first and last 3 KiB of each result whole and only a thinned sample of the rest
  (at most 4,096 fingerprints per delivery), so a relay from deep inside a large result can be
  missed: a 500-char relay from the middle of a 1 MiB result is missed 78% of the time, and a
  200-char relay out of a 900 KiB plan step 88% (relay design §14.3, B1′ and B1″). Paraphrased
  or re-encoded content goes unseen.
- **Downstream tools keep their own risks.** The gateway screens calls and results. It cannot
  make an unsafe backend safe.

<a id="env-parser-buffers"></a>
**Env-file parser copies are not wiped.** The gateway overwrites its own buffers of an env
file's text and of the values in it before it frees them. The `dotenvy` library that parses
those files keeps line buffers of its own while it reads, and those copies are not overwritten:
they are freed as they are.

<a id="yaml-parse-copies"></a>
**YAML parse copies are not wiped.** The gateway overwrites its buffers holding the whole text
of `gateway.yaml` and of the identity grants file. Parsing that text into settings copies
individual values inside the YAML and JSON parsers and into the loaded config, and those
copies are not overwritten.

For the full list of what changed in 4.0, see [UPGRADING-4.0.md](UPGRADING-4.0.md).
