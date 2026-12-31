# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.5.8] - 2027-01-01

### Security

- **An imported OpenAPI document can no longer take a key or a secret that is
  not its own.** A header or query parameter named like a secret reference
  (`env.NAME`, `keychain.NAME`) was filled in by the gateway and sent to the
  document's server, and a line break in some names or addresses could add
  fields to the generated file. Some paths, and some server addresses in a
  document fetched from a URL, sent the key to another host. The importer now refuses such documents and writes every
  name as plain text, and a call whose path leaves the host in `base_url` is
  refused before any key is read. Key names now have two underscores after the
  host (`API_GITHUB_COM__BEARERAUTH_TOKEN`), so that no two hosts share one.
  The shared key name affects 2.0.1 up to 3.5.6, and in 3.5.7 still two hosts
  that differ only in punctuation, such as `api.github.com` and
  `api-github.com`; the rest affects 2.0.1 up to 3.5.7, with capabilities
  imported from an OpenAPI document. The 3.5.7 entry below names 2.10.0 as the
  first release with a shared key name, but earlier ones gave every import that
  needs a key `API_TOKEN`. OAuth imports shared one `oauth:` entry in the same
  way, and only imports without `--auth-key` were affected by the shared name.
  Files imported earlier stay as they are, and a key set under the name in such
  a file keeps working. That holds for files from 3.5.7 too, but a new import
  gives them the new name, so set the key again under it. What to do after the
  upgrade:
  1. Search the directory that holds your imported files:
     `grep -rnE '\{(env|keychain)\.' capabilities/`. Files written by the
     importer carry the tags `openapi` and `generated`. A match under `headers:`
     or `params:` in such a file, unless you added it yourself, means the
     document asked for that secret. If the tool was ever called, the secret
     went to the address in `base_url`, and perhaps on to wherever that address
     redirected: replace it, and delete the file.
     `mcp-gateway cap validate FILE` and the start-up log name the same fields
     as CAP-015, in files that still carry both tags.
  2. Look at `path:` in the same files. One that does not start with `/` can
     change the host: if the tool was called before, replace its key. A
     `base_url` with `{…}` before the path, such as `https://{domain}/v1`, lets
     the caller choose the host: write the real host there, and replace the key
     if the tool was called.
  3. Import the documents again, set each key under the name in the new file's
     `auth.key`, and remove the old variable. The name ends in 16 more
     characters when the host alone does not tell the address apart: a port,
     plain `http`, an IP address, a hyphen in the host, or a document without an
     address. Two documents with the same title that name no server still get the
     same key name, and so do two APIs on one host whose documents use the same
     scheme name: give each its own with `--auth-key`.
  4. If one key was set while two imported APIs read the same name, replace it.

  An import that is now refused says why. When the server address leaves the
  host open, as `https://{domain}/v1` does, and a key would be sent there, it
  says "the document's server address names no single host, so no key can be sent
  there safely". Put the real address in `servers` in the document and import it
  again; `--auth-key` does not get past it. A `servers` entry must be a whole
  address or a path that starts with `/`.

- **What a caller types for a REST tool's address can no longer leave its own
  place.** Text for a placeholder in `base_url`, `path` or `endpoint` used to be
  pasted in unescaped. With the right characters a caller could make the gateway
  spend the tool's credential on a different resource of that service, and, for
  tools with a placeholder inside the server name, on a different server. This
  affects every REST tool with a placeholder in its address, in 2.0.1 up to
  3.5.7. The tools we ship need no change. In your own tool files:
  1. **Path**, `/items/{id}`: the value is encoded, and an empty one, `.` or `..`
     is refused. Where a value holds a `/` on purpose, use one argument per part:
     `/repos/{owner}/{repo}`. Send values as plain text: one that is already
     encoded is encoded again. Some servers turn `%2F` back into `/` before they
     look at the path, and there the encoding does not hold a caller in place.
  2. **Query**, `?q={q}`: the value is encoded.
  3. **Server**, `https://{region}.example.com`: only letters, digits, hyphens
     and dots, with no dot at either end. Write `https` and the port in the file:
     a placeholder there lets the caller choose them. Two arguments in a row,
     `{base}{path}`, both follow this rule: write `{base}/items/{id}`.
  4. **One argument as the whole server or address**, `https://{host}/items`,
     `{base}/items` or `endpoint: "{url}"`: the caller still picks the server, and
     the tool's key goes there. When the tool sends a key, write the host in the
     file, or at least its ending. `https://api.{host}` is not enough.

  If people you do not trust could call such a tool, replace its key: in every
  case when a placeholder is in the server name, because the old key may have
  reached another server; otherwise when the key opens more than the tool needs.

- **A redirect no longer takes a tool's key to another server.** When the
  service behind a tool answered with a redirect, the gateway followed it to
  other hosts too. A key in a header with a name of its own, such as
  `X-API-Key`, went along, and after a 307 or 308 so did the text sent with the
  call. Such a call now stops with an error that names the new server. A
  redirect on the same server is still followed; another port, or `https`
  instead of `http`, counts as another server. Calls to agents reached through
  A2A stop too, but their error does not name the new server. A request that
  renews a token follows no redirect at all.
  This affects 2.0.1 up to 3.5.7. What to do when a tool reports "refusing a
  redirect to another origin": check that the new server belongs to the service,
  then put its full address in the tool file, taken from the service's own
  documentation and not from the error. If it does not, replace the tool's key.

- **A saved sign-in stays with the server that issued it.** For each backend
  with an OAuth sign-in, the gateway now remembers the sign-in server and the
  host that renews its tokens. Saved tokens, client secrets and sign-in codes go
  nowhere else. The gateway checks each address it contacts for a sign-in. The
  sign-in page opens in your browser: if its address uses `https` and a name, the
  gateway does not look up where that name leads. Sign-in codes are also gone
  from the debug log. This affects 2.0.1 up to
  3.5.7, with a backend that uses OAuth, and a client secret set in the
  configuration from 2.10.1. What to do: upgrade.
  Existing sign-ins carry on; the first start notes the server in use then, also
  if it is a wrong one and nobody has signed in yet: the error names the files to
  remove. Where a proxy looks up the name, a sign-in address given by name is not
  checked. Library code: `OAuthClient::new` no longer uses the HTTP client you
  pass in, so its proxy, certificates and headers do not apply.
  What changes: a few setups that worked before now get an error. They are:
  - **Unencrypted `http` beyond your own network.** Switch the backend, or the
    sign-in address it gives, to `https`. Inside your network `http` is fine.
  - **An internal sign-in server behind a public backend address.** Put the
    backend's internal address in the configuration. With a proxy in between,
    list that address in `NO_PROXY` too, provided the gateway can connect
    without the proxy. If the error stays, write the proxy by its IP address in
    the proxy variable.
  - **A proxy and a sign-in address that share a host name.** Give the proxy's
    IP address in `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` and restart.
  - **Redirects from the token or registration address.** Only the provider can
    fix this, by publishing the address the redirect leads to.
  - **A different sign-in server or token host than before.** This happens when
    a provider moves, and also when a backend that offers several servers puts
    another one first. Ask whoever runs the backend whether the change is
    intended, and do not sign in until you know. If it is: shut down all
    gateways sharing `~/.mcp-gateway/oauth`, enter the new client id and secret
    if yours are in the configuration, remove the files listed in the error,
    and sign in once more after the restart.
  - **A damaged or unreadable record of the server.** Fix the file's
    permissions or bring it back from a backup. Failing that, confirm the
    backend's sign-in server is the one you expect, then remove the listed files
    and sign in as described for a move.
  - **A sign-in folder the gateway cannot write to.** Allow writing for one
    start. Afterwards read-only works until a token is due for renewal.

### Fixed

- **A yes to the question before `gateway_kill_server` now runs it.** The
  gateway read a client's yes as a no, so the server stayed in use. A
  decline, a cancel, an error or an unclear answer still leaves it in use.
- **A repeated tool call now runs again unless the tool only reads.** With the
  response cache on, which is the default, the gateway answered an identical
  call within 60 seconds from its cache for any tool. A second write reported
  success and never ran. A capability with its own `cache:` block did the same
  for as long as that block's `ttl`. Only a tool whose server marks it
  `readOnlyHint: true`, or a capability marked `read_only: true`, is answered
  from a cache now. Other calls run each time, also when they only read. If a
  capability of your own has a `cache:` block and only reads, add
  `read_only: true` under `metadata` to keep its cache.
  A capability that switches its cache off with `strategy: none` is now asked
  afresh on every call; before, an answer such as a video's status could be up
  to 60 seconds old.
  Reported with a fix by @terafin in
  [#3773](https://github.com/MikkoParkkola/mcp-gateway/pull/3773).

## [3.5.7] - 2026-12-25

### Security

- **A key set for one imported API can no longer be sent to another.** The
  OpenAPI importer named a credential after the security scheme in the document
  alone, so two APIs that both call their scheme `bearerAuth` both read
  `BEARERAUTH_TOKEN`, and two OAuth ones the same `oauth:` entry. A key set for
  the first then went out with calls to the second. The name now starts with the
  host the tools call (`API_GITHUB_COM_BEARERAUTH_TOKEN`), or with the
  document's title when it names no host. Affected: 2.10.0 up to 3.5.6, with
  capabilities imported from two or more OpenAPI documents with the same scheme
  name and without `--auth-key`. What to do: upgrade, import those documents again, set each key
  under its new name and remove the old variable. If a key was set while two
  such APIs were in use, replace it. Files imported earlier keep their old names
  until then.

## [3.5.6] - 2026-12-25

### Security

- **A caller's argument can no longer make a capability send the gateway's own
  secrets.** An argument holding `{env.NAME}` or `{keychain.NAME}` was replaced
  with that environment variable or keychain entry when a template put it into
  a query parameter, a header or a body, and went out with the request. An
  argument named `env.NAME` could also take the place of the template's own
  reference. In those places an argument is now plain text: it is not expanded
  as a reference or as the name of another argument. Affected: 2.0.1 up to
  3.5.5 (`{keychain.NAME}` from 2.1.0), with a capability that puts an argument
  into one of those places. What to do: upgrade; if callers or agents you do not trust could call such a
  capability, replace the secrets the gateway process can read from its
  environment and keychain.
  References in the capability's own templates and in its `static_params`
  resolve as before. What changes: a caller that passed a reference on purpose
  now sends that text, except where the text looks like an unfilled
  placeholder: a query parameter whose value starts with `{` is left out, and
  so is a JSON body field whose whole value is in braces with no space, both
  as before; and a reference whose name is itself built from another
  value, `{env.{name}}`, no longer resolves.

- **A capability's own key no longer appears in error texts.** When a call
  failed to send, or its answer broke off or was not the expected format, the
  error named the full URL, and the caller and the gateway's log both got it.
  An ordinary web page in place of JSON was enough. For a capability that sends
  its key in the URL's query, that text held the key. These errors no longer
  show that URL. The debug log also held the URL of every REST call as the
  capability's endpoint gives it, with any key written there; it no longer
  does. Affected: up to 3.5.5, with a capability that sets `auth.param`
  or puts a secret in `params` or in its endpoint; five of the bundled ones do
  (`gemini_embedding`, `image_to_text`, `screenshot_url`, `wolfram_llm`,
  `youtube_search`). What to do: upgrade; if such a capability has failed
  before, treat its key as seen by the caller and by anyone who reads the log,
  and replace it. Do the same for a key in a REST endpoint if debug logging was
  on.

- **A call to an A2A backend no longer shows its address.** The error for a
  backend that has to be started another way held the whole `a2a_url`. It now
  names the backend only. What to do: upgrade; if you put a key into an
  `a2a_url`, replace it.

- **A failed token exchange no longer shows the endpoint's address.** For a
  backend with a `token_exchange_endpoint`, a request that failed, or an answer
  that was not the expected JSON, put that whole address into the refusal. With
  `required: true` the caller got it, and the transparency log recorded it. The
  refusal now gives the kind of failure only. Affected: 3.1.0 up to 3.5.5. What
  to do: upgrade; if you put a key into a `token_exchange_endpoint`, replace it.

- **Two warnings about a failed sign-in request no longer show its address.**
  When renewing a capability's sign-in failed, the log held the whole
  `auth.token_endpoint`. When the key server could not fetch an issuer's
  discovery document or signing keys, the log and the key server's audit event
  held the address it had asked. Only someone who reads those logs could see
  them; the caller got neither. Affected: up to 3.5.5, from 2.5.0 for the
  renewal and from 2.4.0 for the key server. What to do: upgrade; if you put a
  key or a login into one of these addresses, and others can read the logs,
  replace it. The key server's debug lines can still hold its addresses.

### Fixed

- **The release pipeline signs the `-full` image again.** The step that checks
  the default image's signature printed its whole SBOM into the job log, and
  the job stalled there until its time limit, so the later steps never ran.
  The `-full` images of 3.5.4 and 3.5.5 therefore carry no signature or SBOM
  attestation and stay unsigned. `-full` images from this release on are
  signed; if you check signatures, move to a `-full` image of this release.
  The checks now discard that output and keep errors visible.

## [3.5.5] - 2026-12-24

### Security

- **The `-full` image no longer carries npm's vulnerable node-tar.** Its tar
  had 18 known vulnerabilities, among them CVE-2026-140229, CVE-2026-140118
  and CVE-2026-140119, denials of service while npm unpacks an archive.
  npm now uses node-tar 8.2.0, and npm and npx behave as before. Replace a
  `-full` image with one built from this release; the default image is not
  affected.

- **The `-full` image no longer carries npm's vulnerable `http-cache-semantics`
  (CVE-2026-93750).** npm's copy is replaced with 4.3.0, checked against a
  pinned hash. Replace a `-full` image with one built from this release; the
  default image is not affected.

- **A configured key presented on a public path such as `/mcp` is held to its
  own rate limit and circuit breaker.** The public-path branch skipped both
  checks, so a key with a low quota could bypass it by calling a public path.
  Anonymous callers on a public path are unchanged. Affects v3.5.x releases;
  upgrade, and until then do not rely on a per-key quota or client breaker to
  limit a key on a public path.

### Fixed

- **A gateway that accepts identity assertions from a gateway keeps the
  person's login provider.** Before, two people with the same user id at two
  login providers were one person on the receiving gateway and could share
  grants, permissions and cached exchanged tokens. This needs a gateway with a
  `key_server.oidc` entry for issuer `mcp-gateway` whose sending gateway signs
  people in through two or more login providers. The person's issuer is now
  `mcp-gateway:<n>:<tenant>`, the sender's login provider included; rules on
  issuer `mcp-gateway` still match every such person, and an assertion without
  a `tenant` claim is refused (every gateway since 3.0.0 sends one). What to
  do: every gateway with that entry, whatever its number of providers, gets
  new ids for these people and must rewrite identity grants written for the
  bare `mcp-gateway` issuer. For example, for people who sign in through
  `https://accounts.google.com` at the sending gateway, a grant's
  `subject.authority` becomes `mcp-gateway:27:https://accounts.google.com`
  (27 is that address's length in bytes). In a chain, upgrade the middle
  gateway before the
  receiving one; an assertion relayed by an older gateway is refused. A chain
  still on 3.5.3 or older that uses email rules cannot follow both this order
  and 3.5.4's "receiving key servers first": stop its assertion traffic and
  upgrade both gateways together. Gateways without that entry need nothing,
  unless a `key_server.oidc` issuer is written in the now reserved form
  `mcp-gateway:<n>:<text>`, which is refused at start.

- **One person's key-server tokens draw on one rate limit and one breaker.**
  Each new token exchange used to start a fresh quota and a closed breaker for
  the same person. A temporary token is now counted against its verified
  issuer and subject, like a delegated bearer for that person.

- **Per-client rate limits and circuit breakers are keyed by the credential,
  not the display name.** API keys that shared a name, or had none, shared one
  rate-limit bucket and one breaker, so one noisy key could lock out the
  others. Each key now has its own state; an identity without a credential
  keeps a separate name-labelled bucket.

## [3.5.4] - 2026-12-12

### Security

This release fixes two advisories in the key server.

- **GHSA-vx6f-j6gr-v958: key-server token exchange could mint tokens wider
  than the matched policy.** A requested scope lying entirely outside the
  matched rule was narrowed to an empty list, which downstream means every
  backend and every tool; and a requested glob was compared with the policy's
  prefix, so a policy item ending in `**` granted a wider glob. Such a request
  is now refused with 403, a requested glob passes only when it lies inside
  the policy's glob, and a partial overlap still issues just the overlap.
- **GHSA-v6p4-fhpp-5mpc: email-based authorization trusted unverified or
  non-authoritative email claims.** Fixed by the email-trust rule described
  under Changed; read it before upgrading, because an email or domain rule on
  a provider that is not trusted for email stops granting access.

### Changed

- **Email-based authorization follows one rule, and email trust is opt-in per
  provider.** Key-server `allowed_domains`, policy `email`/`domain` matches
  and control-plane role-mapping `email`/`domain` discriminators now read an
  address only when the provider is trusted for email:
  - A provider counts once its `key_server.oidc` entry sets
    `email_trusted: true`, and then only for a token whose `email_verified` is
    `true` (or `"true"`). Set it only for a provider that verifies the
    addresses it signs and does not let users edit them.
  - Google needs no setting: an address counts when Google verified it and
    its `hd` (Workspace domain) claim names the address's domain, or when the
    address is on gmail.com or googlemail.com.
  - Addresses are compared with the domain lowercased and a trailing dot
    dropped; the part before `@` compares exactly. An address with more than
    one `@`, whitespace, control or non-ASCII characters, or an invalid
    domain never matches, and neither does a blank one.

  **What an upgrade changes.** A rule that matches on email or domain stops
  evaluation when it reaches an identity without a trusted address: the
  key server refuses the token exchange and the control plane gives no role
  (`auditor`), instead of trying the rules behind it. The same happens, with
  more than one provider configured, for a policy email or domain rule that
  names no `issuer`. Startup and every reload log a warning naming each such
  rule and the line that fixes it; changes to `key_server` settings take
  effect at the next restart (control-plane role mappings apply on reload).
  A provider with `allowed_domains` that is not trusted for email refuses
  every sign-in until it opts in. Before replacing its `allowed_domains`
  with issuer-scoped `group` rules, check every policy rule and role mapping
  that can match that issuer, including ones with no `email` or `domain`:
  the allowlist was the only gate in front of them.

  **Identity assertions.** The gateway-signed identity assertion now carries
  `email` only when the address is trusted, with `email_trusted: true`; a key
  server reading such an assertion (provider issuer `mcp-gateway`, opted in)
  trusts its `email` only with that mark. Upgrade the receiving key servers
  first: an upgraded receiver refuses email rules for an earlier sender's
  assertions until that sender is upgraded, while an earlier receiver
  given an upgraded sender's assertion without an address can pass over an
  email rule to a broader one behind it. Exchanges that depend on email
  rules fail until both sides run this release.

  **Cutover.** Issued key-server tokens live in memory and keep the scopes
  they were minted with until they expire. The new rule fully applies once
  replicas running the earlier release are drained and the tokens they
  issued have expired; clients may need to sign in again. Raw ID tokens
  presented as bearers are judged on every request, from the first request
  after the upgrade.

  **Library users.** `VerifiedIdentity` has a private field: build one with
  `VerifiedIdentity::new` (its email is never trusted), and read the trusted
  address with `trusted_email()`. `KeyServerProviderConfig` has the new
  `email_trusted` field.

- **Duplicate key-server issuers are named at startup.** Two `key_server.oidc`
  entries with the same issuer log a warning on every load and reload: only
  the first is used, so the second's `allowed_domains`, `email_trusted` and
  `audiences` are ignored. Merge them into one entry.

- **The registry entry lists every install route** (the Docker image, the npm
  package and the crate) under a plain description.

### Fixed

- **The MCP Registry listing no longer waits for the whole CI run.** v3.5.2
  and v3.5.3 were never listed because an image-signature check in the Docker
  job stalled until GitHub's 6-hour limit. Every `cosign verify` now stops
  after 2 minutes and is tried at most three times before the release fails,
  and the Docker job has a time limit. The listing moved to the Release
  workflow, which waits for the release's image on ghcr, skips prereleases,
  and checks that the registry lists the release (a higher version may stay
  the latest).

## [3.5.3] - 2026-12-07

### Added

- **An anonymous daily heartbeat.** Every release build sends one small report
  a day with six fields: project, event, version, runtime, an install id and
  the install date. Official releases (release binaries, images and crates.io
  installs) report the plain version; a release build you compile yourself
  adds `+source` (for example `3.5.3+source`). Debug builds, CI runs, Windows,
  hosts with a proxy variable set and pods deployed by the Helm chart send
  nothing, and `DO_NOT_TRACK` or
  `NO_TELEMETRY` turns it off. Startup and requests never wait for it. The
  README's Privacy section has the details.
  ([#5181](https://github.com/MikkoParkkola/mcp-gateway/pull/5181))

### Fixed

- **A stop no longer hangs on an open HTTP connection.** The HTTP server waited
  without limit for every accepted connection to close, and a streaming
  response never does, so a stop ran into the container's kill timeout and the
  teardown after it (in-flight drain, `stop_all`, shutdown saves) never ran.
  The wait is now bounded by `server.shutdown_timeout`. By
  [@terafin](https://github.com/terafin)
  ([#5043](https://github.com/MikkoParkkola/mcp-gateway/pull/5043)), ported in
  [#5116](https://github.com/MikkoParkkola/mcp-gateway/pull/5116).

### Security

- **Dependency advisories.** serde_json 1.0.157 (RUSTSEC-2026-0649, -0650);
  chacha20 and pin-project-lite, both yanked, moved to their current patch
  releases. ([#5678](https://github.com/MikkoParkkola/mcp-gateway/pull/5678))
- **url 2.5.9** (RUSTSEC-2026-0592).
  ([#5653](https://github.com/MikkoParkkola/mcp-gateway/pull/5653))
- **quinn-proto 0.11.19 and quinn-udp 0.5.16** (RUSTSEC-2026-0523, -0524,
  -0538). ([#5116](https://github.com/MikkoParkkola/mcp-gateway/pull/5116))
- **The `-full` image's node-tar CVEs are excepted until 2027-01-02.** They
  come from the `tar` bundled with npm, and no npm release ships a fixed `tar`
  yet. The default image does not carry npm.
  ([#5654](https://github.com/MikkoParkkola/mcp-gateway/pull/5654))
- **node-tar CVE-2026-140229 in the `-full` image's npm is excepted until
  2027-01-02.** The exception accepts a denial of service while that npm
  extracts an affected package archive, one that the operator's config chose
  to fetch. No npm release can use the fixed `tar` 8 yet; a move to pnpm is
  planned.
  ([#5678](https://github.com/MikkoParkkola/mcp-gateway/pull/5678))
- **RUSTSEC-2024-0449 stays excepted, now until 2027-06-30.** It flags
  `unsafe-libyaml` as unmaintained, not as a vulnerability; the exception holds
  until the move off `serde_yaml`. 4.0 still uses `serde_yaml` too, so that
  move covers both lines.
  ([#5678](https://github.com/MikkoParkkola/mcp-gateway/pull/5678))

### Removed

- **`cloudflare_manage`, a built-in capability that failed on every call.** It
  declared a stdio server (`npx @anthropic/cloudflare-mcp`), which 3.x
  capabilities cannot start, so every call failed with `URL "" is not
  absolute` while search still listed the tool. The package it named was not
  available on the npm registry when checked in November 2026, and its npm
  scope belongs to an unrelated project, so the
  capability is removed rather than repointed. Nothing that worked is lost.
  3.5 now ships 118 built-in capabilities. ([#5168](https://github.com/MikkoParkkola/mcp-gateway/pull/5168))

## [3.5.2] - 2026-10-26

### Added

- **A `-full` image variant for stdio backends.** The default image carries no
  language runtimes, so a backend started with `npx`, `uvx` or `git` could not
  run in it. The `-full` variant adds Node.js 24 from NodeSource (its signing
  key checked by fingerprint, npm pinned), `uv` pinned by digest, and `git`,
  and runs under `tini`. Started
  as root (`--user root`), it installs any `EXTRA_APT_PACKAGES` and runs
  `/docker-entrypoint.d` drop-ins, then drops privileges to the gateway user;
  an apt option or a package removal in `EXTRA_APT_PACKAGES` is refused.
  Under the image's default non-root user, packages are not installed and the
  drop-ins run as that user. It is published beside
  the default image with a `-full` suffix, and CI builds, scans and smokes it
  on every pull request. A new image variant in a patch release: the default
  image is unchanged. By [@terafin](https://github.com/terafin)
  ([#644](https://github.com/MikkoParkkola/mcp-gateway/pull/644),
  [#729](https://github.com/MikkoParkkola/mcp-gateway/pull/729),
  [#744](https://github.com/MikkoParkkola/mcp-gateway/pull/744)), ported in
  [#4156](https://github.com/MikkoParkkola/mcp-gateway/pull/4156) and
  [#4157](https://github.com/MikkoParkkola/mcp-gateway/pull/4157).

### Fixed

- **The classic UI's buttons work for names that hold a quote, and no longer
  build handlers from names.** A backend or capability name with a quote ended
  the attribute of an inline handler, so its buttons stopped working. Names now
  travel in `data-` attributes read by one delegated listener, `esc()` escapes
  both quote characters, and every interpolation inside an attribute goes
  through it. The unused capability editor, whose Save and Revert replaced the
  capability page's own, is removed.
  ([#4820](https://github.com/MikkoParkkola/mcp-gateway/pull/4820))
- **Concurrent `npx` installs no longer break each other.** Every stdio
  backend whose command runs `npx`, `npm`, `pnpm`, `yarn` or `bunx` gets its
  own package-manager cache, keyed on its full name, in the variable each
  runner reads. Two backends installing at once used to tear one shared cache,
  and every later start then failed as "Backend timeout" with zero tools. A
  cache path the child cannot use goes to no runner, with one warning, and an
  operator's own setting wins in any spelling its runner reads. Each backend's
  first start after the upgrade installs into its new cache from cold. By
  [@terafin](https://github.com/terafin)
  ([#622](https://github.com/MikkoParkkola/mcp-gateway/pull/622)), ported in
  [#4140](https://github.com/MikkoParkkola/mcp-gateway/pull/4140),
  [#4142](https://github.com/MikkoParkkola/mcp-gateway/pull/4142),
  [#4148](https://github.com/MikkoParkkola/mcp-gateway/pull/4148),
  [#4151](https://github.com/MikkoParkkola/mcp-gateway/pull/4151) and
  [#4153](https://github.com/MikkoParkkola/mcp-gateway/pull/4153).
- **A backend whose npm cache cannot install repairs itself.** An npm or npx
  install that fails on a damaged cache with a missing module is recognised
  from the child's stderr, which is kept in memory and never logged; the
  gateway clears the cache it assigned and retries once. The startup sweep deletes only caches the gateway itself
  marked, never an operator's directory. By
  [@terafin](https://github.com/terafin)
  ([#1759](https://github.com/MikkoParkkola/mcp-gateway/pull/1759)), ported
  in [#4144](https://github.com/MikkoParkkola/mcp-gateway/pull/4144),
  [#4146](https://github.com/MikkoParkkola/mcp-gateway/pull/4146) and
  [#4147](https://github.com/MikkoParkkola/mcp-gateway/pull/4147).
- **Six non-secret npm settings reach stdio backends.** `npm_config_allow_git`,
  `npm_config_cafile`, `npm_config_prefer_offline`, `npm_config_offline`,
  `npm_config_strict_ssl` and `npm_config_loglevel` are forwarded from the
  gateway's environment; a backend's own spelling wins. It is an allowlist, so
  no credential setting can be forwarded by accident. By
  [@terafin](https://github.com/terafin)
  ([#1759](https://github.com/MikkoParkkola/mcp-gateway/pull/1759)), ported
  in [#4155](https://github.com/MikkoParkkola/mcp-gateway/pull/4155).
- **A restart no longer resets the daily cost budgets.** Totals were saved to
  `costs.json` on shutdown but never read back, so an agent that had hit its
  daily cap could spend again after a restart. Today's totals are now restored
  on start; an earlier day's are not carried over, and an unreadable file
  starts at zero with one warning naming it.
  ([#4161](https://github.com/MikkoParkkola/mcp-gateway/pull/4161))
- **The state directory is always absolute.** A relative
  `MCP_GATEWAY_CONFIG_DIR` resolves against the gateway's working directory, so
  a backend started elsewhere sees the same directory.
  ([#4139](https://github.com/MikkoParkkola/mcp-gateway/pull/4139))
- **A config edit keeps `${VAR}` references as written.** A dashboard edit to
  one backend wrote every other backend's referenced header back as its
  resolved value. Edits now read the file literally. If a dashboard edit put a
  resolved secret in `gateway.yaml`, restore its `${VAR}` reference and rotate
  the secret.
  ([#4174](https://github.com/MikkoParkkola/mcp-gateway/pull/4174))
- **An edit refuses a `gateway.yaml` that does not load.** The dashboard,
  `add` and `setup` built their edit on the built-in defaults and wrote them
  over the file; `list` and `get` showed an empty config. Every command now
  reports the load error and leaves the file unchanged. A missing file still
  starts from the defaults.
  ([#4174](https://github.com/MikkoParkkola/mcp-gateway/pull/4174))

### Security

- **An edit no longer writes `MCP_GATEWAY_*` environment overrides into
  `gateway.yaml`.** A value set only in the environment, such as
  `MCP_GATEWAY_AUTH__BEARER_TOKEN`, was merged into the struct an edit writes
  back, so the token landed in the file in plain text. An edit now reads the
  file alone; the overrides still apply at runtime. If you edited the config
  from the dashboard or with `add`, `remove` or `setup` while such a variable
  was set, check `gateway.yaml` for the value and rotate any token found there.
  ([#4174](https://github.com/MikkoParkkola/mcp-gateway/pull/4174))
- **An overflowing or saturated total in `costs.json` no longer resets an
  exhausted daily budget.** Restore skipped a valid per-tool total that would overflow the global sum
  and restored a saturated counter as zero; both reopened a cap after a
  restart. Every in-range total now comes back, and a saturated one stays
  saturated. ([#4176](https://github.com/MikkoParkkola/mcp-gateway/pull/4176))
- **Dependency advisories.** Lockfile-only bumps: tokio 1.53.3
  (RUSTSEC-2026-0386), ctutils 0.4.5 (RUSTSEC-2026-0385), webpki-roots and
  webpki-root-certs 1.0.10 (RUSTSEC-2026-0381, -0383), rustls-webpki 0.103.16
  (RUSTSEC-2026-0382), rustls 0.23.46 (RUSTSEC-2026-0285, -0346, -0348,
  -0349) and quinn-proto 0.11.18 (RUSTSEC-2026-0338 to -0342).
- **More dependency advisories.** Lockfile-only bumps: rustix 1.1.6
  (RUSTSEC-2026-0486), block-buffer 0.12.1 (GHSA-qwgh-2vcv-g2f7) and hyper
  1.12.0, which drops its dependency on pin-utils (RUSTSEC-2026-0441,
  unmaintained). ([#4822](https://github.com/MikkoParkkola/mcp-gateway/pull/4822))
- **RUSTSEC-2024-0449 stays excepted, renewed to 2026-12-31 by operator
  decision.** It flags `unsafe-libyaml`, reached through `serde_yaml`, as
  unmaintained (an informational advisory); there is no patched release. The
  exception covers the 3.x line until 4.0, which has no `serde_yaml`, replaces
  it, and is removed if the 3.x line is retired earlier.
- **Supply-chain hardening of the release workflow.** Every action is pinned to
  a commit SHA, including `cosign-installer` v4.1.2 and `download-syft`
  v0.24.3. The MCP Registry publisher binary is pinned to v1.8.1 and its
  checksum verified before it runs. One guarded publisher pushes images: it
  publishes the image it
  scanned, and `latest` goes only to the highest stable tag, so a 3.5.x
  release never takes `latest` from a newer line.
- **No plugin registry is configured by default.** `plugin search` and
  `plugin install` used a built-in registry address when
  `marketplace.marketplace_url` was unset. They now refuse until you name a
  registry, with `marketplace.marketplace_url` or `--marketplace-url`, and say
  so. If you relied on the old default, set `marketplace.marketplace_url` to the
  registry you trust.
  ([#4819](https://github.com/MikkoParkkola/mcp-gateway/pull/4819))

### Deprecated

- **`config_persistence::load_config_or_default`**, also re-exported from
  `gateway::ui::backend_ops`, for library users. It edits an unloadable file as
  the defaults; use `load_existing_or_default`, which returns the error.
  Nothing in the gateway calls it, and 4.0 removes it.

### Changed

- **Internal material removed from the public tree.** Internal design notes,
  research papers and plans that had been published with the source are gone,
  and CI now refuses private content and paths in the tree, commit messages
  and pull request descriptions. No shipped behaviour changes.
  ([#4171](https://github.com/MikkoParkkola/mcp-gateway/pull/4171))

### Notes

- **Both image tag styles.** As with 3.5.1, images are tagged both `3.5.2` and
  `v3.5.2`.
- **Known limit.** An edit validates the config struct before writing it, but
  does not yet reload the written bytes with the full loader before the atomic
  rename. No case is known where the two disagree; a later 3.5 release closes
  the gap.

## [3.5.1] - 2026-09-04

### Changed

- **`gateway_search` returns L0 by default** (MIK-7084): tool name, one-line purpose, and score. `detail=l1` adds signature, when-to-use, and required params; `detail=l2` returns the full `input_schema`. `include_schema=true` still maps to L2 and is deprecated, not removed. Ranking diagnostics (`ranking` reasons and signals) are omitted unless `explain=true`. `gateway_search_tools` also omits `ranking` unless `explain=true`.
### Fixed

- **`prompts/list` and `resources/list` no longer stall on a slow or hung
  backend.** Both handlers aggregated every backend sequentially, so a single
  backend that was slow to answer held the whole request for its full transport
  timeout (often 120s). On a gateway with 50+ backends this blew past client
  connect timeouts on every (re)connect, and the gateway's late response
  surfaced as an "unknown message ID" error. Backends are now fetched in
  parallel and each fetch is bounded by a short timeout, so a slow or hung
  backend is skipped instead of blocking the list. Reported and fixed by
  [@terafin](https://github.com/terafin) from a 56-backend deployment, in
  [#465](https://github.com/MikkoParkkola/mcp-gateway/pull/465).
- **The aggregation timeout is configurable** via
  `meta_mcp.prompts_resources_fetch_timeout` (default `10s`). Operators with
  unusually slow backends can raise it without a code change.
  ([@terafin](https://github.com/terafin), [#465](https://github.com/MikkoParkkola/mcp-gateway/pull/465))
- **A cancelled transport request no longer strands its `pending` entry.**
  When an outer timeout drops an in-flight stdio or WebSocket request before
  the transport's own request timeout fires, a RAII guard removes the entry
  from the transport's `pending` map on drop, so a late response finds no
  dangling sender and the map does not grow across reconnect loops.
  ([@terafin](https://github.com/terafin), [#465](https://github.com/MikkoParkkola/mcp-gateway/pull/465))
- **Unreadable gateway config now reports a diagnosis** instead of a generic
  failure, so a permissions or parse problem is visible at startup.
  ([#461](https://github.com/MikkoParkkola/mcp-gateway/pull/461))
- **Sampling POST-backs are bound to the prompted session**, so a late
  sampling response cannot land on a different client.
- **Glob L0 ranking drops disabled tools** and still assigns a score, so
  search results do not advertise tools the operator turned off.
  ([#470](https://github.com/MikkoParkkola/mcp-gateway/pull/470))

## [3.5.0] - 2026-08-28

### Added

- **`mcp-gateway init` generates an admin credential for the install** and
  writes it into `gateway.yaml`, along with `auth.public_paths` covering
  `/health` and `/mcp` so tool calls keep working. This is what makes the
  credential requirement below survivable on a new install: management needs a
  credential, and now there is one.

  An upgrade does not rewrite an existing config. If you manage the gateway
  today with authentication off, see the BREAKING note below for the edit to
  make by hand.

- **A way into the dashboard that a browser can actually use.** A browser
  cannot attach an `Authorization` header to a navigation, so `serve` prints a
  link once:

  ```
  DASHBOARD (opens once, then remembered in this browser):
    http://127.0.0.1:39400/dashboard?bootstrap=...
  ```

  Opening it exchanges a single-use value for a session cookie and redirects,
  so nothing stays in the address bar. The value in the link is **not** the
  admin credential; it works once, dies with the process, and is redeemable only
  from this machine, so a link left in a shell history is spent.

  Locality is established from the connection's peer address rather than from
  the `Host` header, which the caller writes and a reverse proxy rewrites —
  nginx's default for a bare `proxy_pass` is the upstream address, so a
  forwarded request used to arrive carrying a loopback `Host`. A request with a
  forwarding header is refused as well, since a proxy on this same machine also
  connects from loopback. A proxy that strips those headers remains
  indistinguishable from a local browser; the printed value is sensitive. The cookie carries
  an opaque handle rather than the credential, `HttpOnly` and
  `SameSite=Strict`, and `Secure` when the listener speaks TLS. Details in
  [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#opening-the-dashboard).

- **Config files are written readable only by you** (`0600`) on Unix, on every
  path that writes one — `init`, the dashboard's edits, and the config-export
  command. The file holds this gateway's credentials, and until now it
  inherited the process umask.

  Windows has no equivalent here and the file takes the directory's inherited
  permissions; stated rather than silently implied by the sentence above.

  An existing file is **reported, not changed**: the startup log names it, its
  mode, and the `chmod` to fix it. Silently re-permissioning a file you own is
  its own surprise. It does not stay wide forever either — writes replace the
  file from a scratch file created `0600`, so the next config write tightens
  it.

### Security

- **Origin validation on the HTTP surface (CWE-346).** Reported by Avishai
  Gonen, Pluto Security. `mcp-gateway serve` accepted requests on `/mcp`
  without checking `Origin` or `Host`, and the identity used when
  authentication is disabled carried admin rights and access to every backend.
  A web page could therefore reach the gateway's local port and call its tools
  with whatever credentials the gateway holds.

  A related shape is worth stating precisely, because the mechanism that
  closes it is not the obvious one. The handler accepts a request body without
  requiring a JSON content type, a session, or a prior `initialize`, so a
  cross-origin form POST can reach `tools/call` without triggering a preflight.
  That vector is closed by the origin check below and by nothing else: a form
  POST from a browser carries `Origin`, and the request is refused on it. No
  content-type requirement was added, because non-browser MCP clients do not
  reliably send one and refusing them would break the callers this gateway
  exists to serve.

  Separately, the checks below apply to browsers only; a process running under
  the same user account is not constrained by them.

  Two changes, both required:

  - `Origin`, `Host`, the HTTP/2 `:authority` and `Sec-Fetch-Site` are checked
    ahead of authentication, so a cross-site request is refused before an
    identity is assigned. A request without `Origin` is not refused on that
    ground, since non-browser MCP clients do not send one — but the `Host`
    check applies to every request regardless, so a client that reaches the
    gateway by a name it does not answer to is refused whether or not it is a
    browser. `Sec-Fetch-Site` covers the no-CORS GET, which the Fetch standard
    omits `Origin` from.
  - The identity used when authentication is disabled no longer carries admin.

- **A playbook step now faces the caller's own permissions.** Found while
  reviewing the fix above, and pre-existing rather than introduced by it. The
  per-caller checks — backend scope, tool allow-list, global tool policy,
  certificate policy and agent scope — ran at the HTTP router, which inspects
  the incoming request. A playbook's steps come from the stored playbook, so
  their targets never appeared in that request and the router had nothing to
  check: a restricted client could reach a backend through a playbook that it
  could not reach directly.

  The check moved to the single point every backend invocation passes through,
  ahead of every side effect, so a refused call reads no cached result, consumes
  no replay nonce, mints no credential and charges no budget. Code-mode steps
  and surfaced tools pass the same check.

  Operator-visible consequences:

  - A client with `backends` or `allowed_tools` set may now see a playbook step
    refused that previously ran. That is the fix working; widen the client's
    scope if the access was intended.
  - A refused call answers HTTP `403` rather than `200` with the refusal in the
    body.
  - Under `on_error: continue`, a refused step is recorded in a new
    `step_errors` field on the playbook result, keyed by step name, alongside
    the existing `steps_failed`. A run that fails nothing omits the field
    entirely, so successful output is unchanged. A refusal is never retried,
    since retrying a permission denial cannot change the answer.
  - `PlaybookResult` gained that field and is now `#[non_exhaustive]`. Code
    constructing it with a struct literal must change; code reading it need not.

  Standing limitation, unchanged: a process running under the same user account
  is not constrained by any of this.

- **stdio gained the tool-policy check it never had.** The stdio transport
  applied the global tool policy to `gateway_invoke` alone, so a playbook or
  code-mode step reached a backend with no policy check. Every dispatch shape
  now passes the same check. Certificate policy is deliberately not applied
  there: stdio presents no certificate, so evaluating it would refuse every
  call once any certificate rule existed.

### Changed

- **BREAKING: an agent's key material is checked at startup.** With
  `agent_auth.enabled = true`, a config that previously loaded is now refused
  when an agent:

  - sets an `hs256_secret` shorter than the 32-byte minimum, or one whose
    `env:` variable is unset. `DecodingKey::from_secret(b"")` is a valid key,
    so an empty secret verifies a token anyone can sign — that agent
    authenticates the world. A secret that is merely short is not forgeable by
    inspection, but it falls under the project's minimum and is refused on the
    same line;
  - sets both `hs256_secret` and `rs256_public_key`. The algorithm is read
    from the token header, so the caller picks which key verifies it and the
    agent is only as strong as the weaker one. Configure exactly one;
  - sets neither, and so can verify nothing.

  The refusal names the agent and the reason. To upgrade: rotate any secret
  below 32 bytes, and drop one key from any agent holding both.

- **BREAKING: server management requires a credential.** With `auth.enabled =
  false`, `gateway_kill_server`, `gateway_revive_server`,
  `gateway_reload_config` and `gateway_reload_capabilities` are unavailable.
  Those four change the gateway for every session. `gateway_set_profile` and
  `gateway_set_state` are NOT gated: each writes only the caller's own session
  and cannot widen what that caller reaches, and gating the first stopped
  nothing anyway, since a profile can be chosen at `initialize` through the
  same call with no credential. This applies to callers over HTTP. A stdio
  caller is treated as admin, because the client that spawned the process
  already holds whatever the operator holds and could edit the config file
  directly; withholding it there would remove management from exactly the
  single-user setup this protects. `/dashboard` and the
  management endpoints under `/ui/api/` return `403`. So does `/api/costs`,
  which reports spend across every key and session and was previously open —
  note that is the top-level route, not `/ui/api/costs`, which already required
  admin. `/ui/api/status` returns counts without backend names, and
  `/health` returns a backend count and overall health rather than names.
  Ordinary tool invocation is unchanged, so local MCP clients are unaffected.

  To restore them on an existing install, set `auth.enabled = true` with a
  bearer token — and list `/health` and `/mcp` under `auth.public_paths` at the
  same time:

  ```yaml
  auth:
    enabled: true
    bearer_token: "<your token>"
    public_paths: ["/health", "/mcp"]
  ```

  The second half is not optional. Turning authentication on gates **every**
  path, so enabling it alone makes the MCP client you already configured start
  failing — a worse outcome than the missing dashboard it was meant to fix.
  `mcp-gateway init` writes this shape for a new install; an upgrade does not
  rewrite your config, so this is the step to take by hand. The startup log
  says the same.

  Without a credential the gateway cannot distinguish its operator from any
  other caller that reaches the port, so admin now follows an explicit
  credential.

- **The gateway refuses to serve when its tools are reachable without a
  credential.** Reachable means a non-loopback bind, or a `server.public_url`
  declaring a name a proxy or tunnel answers to; open means authentication is
  off, or an entry in `auth.public_paths` covers the `/mcp` tool surface. Public
  paths are matched by prefix, so `""`, `/`, `/m` and `/mcp` all count, while
  `/health` and `/metrics` do not. The refusal happens
  before the listener binds, so such a configuration never opens a port. It
  names which of the two conditions fired and how to fix that one. Where
  authentication terminates in front of the gateway — a sidecar, a mesh, a
  reverse proxy — set `server.allow_unauthenticated_network_bind = true`, which
  is logged on every start while it remains set.

  This is a real break for a deployment that binds wide with authentication
  off. It is the shape a browser or any other caller on the network can drive
  today, which is why it now stops rather than warns.

  **The shipped deployment templates were that deployment.** The Helm chart and
  the Kubernetes base bind `0.0.0.0` — a pod that binds loopback receives
  nothing — and carried no `auth` section at all, so an unmodified install would
  now exit at startup instead of serving. Both now require a credential and read
  it from a Secret:

  ```yaml
  # values.yaml
  auth:
    existingSecret: mcp-gateway-auth   # kubectl create secret generic ...
    secretKey: token
  ```

  **Upgrading the chart therefore needs that Secret created first.** Without it
  Kubernetes stops the pod with `CreateContainerConfigError`, naming the Secret
  and key it could not find — the container never starts, so there are no
  gateway logs to read.

  If a service mesh authenticates before anything reaches the pod, set
  `auth.mode=mesh`. That renders `server.allow_unauthenticated_network_bind`
  AND removes the credential and its Secret reference; setting the override on
  its own leaves credential mode active and the pod still demanding a token.

  **Both templates now also declare `server.public_url`.** On a `0.0.0.0` bind
  the Host gate admits a NAME only when it is declared, so an install that did
  not declare one answered the kubelet's numeric probes — staying green —
  while refusing every caller that dialled the Service DNS name. The chart
  derives the name from the release and namespace; the raw Kubernetes base
  carries the default `mcp-gateway` namespace and a comment saying to edit it.
  **Applying the base into another namespace, or fronting it with an ingress,
  means editing that one line**, and a refusal is logged with the Host it
  rejected.

  The Docker Compose template needed no credential: it publishes to
  `127.0.0.1:39400` on the host, so the container's `0.0.0.0` is the container's
  own interface. It now says so with
  `MCP_GATEWAY_SERVER__ALLOW_UNAUTHENTICATED_NETWORK_BIND`, which stops being
  true the moment that publish is widened.

  It is also a break, less obviously, for a reachable gateway whose
  `auth.public_paths` contains a blank entry — a stray `-` in that YAML list.
  Because public paths match by prefix, a blank entry is a prefix of every path
  and makes the whole gateway public, `/mcp` included, whatever `auth.enabled`
  says. Such a config previously started and read as protected. It now refuses,
  and the message names the list. Remove the empty entry.

- `server.public_url` is re-read on each request, so a configuration reload
  takes effect without a restart — **unless applying it would leave the tools
  reachable without a credential**, in which case the reload is refused and
  no backend is started or stopped and no configuration is published.

  It does not claim more than that. Reading a config file applies any
  `env_files` it names to the process environment before the file is validated,
  so a refused reload is not a complete no-op, and that is true of every failed
  reload rather than only this one.

  The refusal is judged against the configuration that would be **in force**,
  not against the file. `auth` and the override are not applied by a reload —
  the router snapshots them at startup — so declaring a `public_url` and
  enabling authentication in one edit does not pass the check.

  It then says which of two things a restart does with that same file, because
  they differ. A file that also enables authentication would not be refused for
  this reason on a restart: set both and restart, and that is the documented
  fix. A file that only declares the name will *refuse* at the next start,
  planned or not, so revert it or close the tool paths.

  Not refused *for this reason* is the whole promise. A restart reads the whole
  file, so a missing `env:` reference or an unreadable certificate can still
  stop it — this check answers its own question and no other.

- The startup log states what the anonymous identity cannot do and how to
  restore it, reports when the gateway binds to a non-loopback address while
  authentication is disabled, and warns on every start while
  `server.allow_unauthenticated_network_bind` is set — including when
  authentication is enabled with tool paths left public, which is the shape that
  escape hatch is most often reached from.

### Fixed

- **A config file reached through a symlink now reloads when its target is
  written.** The watcher followed the path it was given and nothing else, so a
  deployment that points `gateway.yaml` at a released file and rewrites that
  file in place produced no matching event, and the gateway kept serving the
  configuration it started with. The link is resolved on every filesystem
  event, so repointing it at a new release and editing that file is picked up
  too, as long as the new target sits in a directory watched at startup — the
  link's own directory and the directory of the target it pointed at then. A
  retarget outside those directories is tracked in #453. A plain config file is
  unaffected: it resolves to itself.

## [3.4.0] - 2026-07-27

### Added

- **`stop_when_idle_for`: release backend processes the gateway started, after
  they go unused (#392).** The gateway starts backends lazily but never stopped
  one once started, so every backend touched even once stayed resident for the
  life of the process. Measured on a six-day-uptime machine: `codex` held 37 MB
  for 21 hours to do 1.8 seconds of work; `trvl` 67 MB for 11.6 hours to do 7.6
  seconds.

  ```yaml
  backends:
    tavily:
      command: "npx -y tavily-mcp@0.1.4"
      stop_when_idle_for: 5m
  ```

  Valid **only for a backend the gateway starts itself** — one declared with a
  `command`. For a backend reached over a URL the gateway can close its client
  connection, but that does not stop the server on the other end, so the setting
  is **rejected at config load** rather than silently accepted. Locality does not
  grant ownership: a local HTTP MCP server on `127.0.0.1` is still not ours to
  stop. Absent means never stop, so upgrading changes no behaviour.

  Configurable per backend in the admin panel, which offers the control only
  where it applies and refuses it with an explanation elsewhere.

  Adds a third lifecycle state. A backend stopped on purpose is neither healthy
  nor failed: `Dormant` does not trip or heal a circuit breaker and is not probed
  by the health loop, so a sleeping backend no longer reports as degraded. A real
  fault still wins — an open breaker reports `Unhealthy` even for a backend that
  opted into stopping.

  In-flight work is refused rather than interrupted: a sweep that finds a request
  running declines, and the next one retries.

### Changed

- **BREAKING for library users: four config-writing functions moved module.**
  `write_config_and_reload`, `write_config_and_reload_outcome`,
  `mutate_config_and_reload`, and `ConfigMutation` now live in `config_reload`
  instead of `config_persistence`. Rust code calling them by the old path stops
  compiling and needs one import changed; `load_config_or_default` and
  `write_config` did not move. Nothing changes for anyone running the binary.

  The two modules referenced each other in a cycle, which no Rust build
  complains about and which made both harder to reason about. No compatibility
  re-export is provided, because a re-export from `config_persistence` would
  recreate the cycle it removes. The break is documented here rather than
  deferred to 4.0.0 deliberately: two of the four names are new in this release
  and never shipped, and crates.io lists no reverse dependencies on this crate
  (`/api/v1/crates/mcp-gateway/reverse_dependencies`, total 0, checked
  2026-07-27). Private consumers outside the registry cannot be ruled out.

- **`failsafe.retry.max_attempts` now means attempts, not retries.** It was
  passed straight to `backon`, which counts retries, so every backend made
  `max_attempts + 1` calls: a configured `3` produced four, and the shipped
  default of `3` has always meant four.

  The two user-facing statements of this setting already contradicted each
  other — `examples/gateway-full.yaml` documented it as "Total attempts
  (1 original + 2 retries)" while the struct doc said "Maximum retry attempts".
  The code now matches the example and the name.

  **Action required if you tuned around the old behaviour:** backends make one
  fewer call per request than before. Raise `max_attempts` by one to keep the
  previous number of calls. `max_attempts: 0` clamps to a single attempt rather
  than none.

- **A config-file reload now logs once, on completion, instead of twice.** The
  file watcher had its own copy of the reload sequence, and that copy logged
  `Config reload: applying patch` with the change summary before applying and a
  bare `Config reload: complete` afterwards. The watcher now runs the same
  reload used by the meta-tool and the admin UI, so a single line is emitted
  when the reload finishes, carrying the same change summary plus whether a
  restart is required. **If you grep logs for `applying patch`, that string is
  gone**; match on `Config reload: complete` and read the `changes` field. A
  reload that finds nothing to do logs at debug level, as before.

- **Helm charts track the 3.4.0 release.** `deploy/helm/mcp-gateway` and
  `deploy/helm/mcp-gateway-crds` `appVersion` and the default image `tag` move
  to `3.4.0`; both chart `version`s go to `0.1.2` for republishing. Bumped
  in the same commit as the crate version rather than at release time, so the
  repository never describes a 3.4.0 gateway that Helm would install as 3.3.2.

### Removed

- **`BackendConfig::idle_timeout` removed** (Rust API only; config files unaffected). The field was
  parsed, documented in `examples/gateway-full.yaml` as "Hibernate after 5 min
  idle", and read by exactly one thing in the codebase: a `Debug` formatter.
  Nothing enforced it. Operators set it in good faith — one real config carried
  `idle_timeout: 10m` on a stdio backend whose child then ran for over three days
  and burned 10.4 CPU-hours.

  Two attempts to implement it were reviewed and rejected. The blocker is not
  difficulty: the name spans stdio child-process lifetime, per-user session TTL,
  HTTP connection pooling, and remote scale-to-zero. Closing an HTTP client
  transport does not scale down the service behind it, so no single
  implementation can be correct for every transport.

  **Impact on existing configs: none at load time.** Config parsing tolerates
  extra keys, so files carrying `idle_timeout` keep loading unchanged. The
  gateway now logs a warning naming the key so its inertness is visible rather
  than silent. Note that any command which rewrites the config will drop the key
  along with surrounding comments, since the writer re-serialises from memory —
  delete it by hand first if you care about the comments.

  **Impact on API consumers:** code constructing `BackendConfig` with a struct
  literal that sets `idle_timeout` will no longer compile. Remove the field.

  **Why this is a minor bump and not a major one.** Removing a `pub` field is
  an incompatible change to the Rust library API, and that argues for 4.0.0.
  Two things argue the other way and win. The field was dead: setting it did
  nothing, so no behaviour changes for anyone. And the versioned surface of this
  project is the CLI and the config format, not the Rust library API — the crate
  ships a binary, the `pub` types exist for modularity and testing, and
  crates.io reports zero reverse dependencies. That scope is now stated
  explicitly in the README's **Versioning and stability** section rather than
  left to be inferred, which is the part that was genuinely missing before.

  The counter-argument was taken seriously: a policy published in this release
  cannot retroactively bind the promise made in 3.3.2, and zero reverse
  dependencies shows nobody HAS broken, not that breaking is permitted. It loses
  on cost. A major number spent on removing a field that never did anything
  makes every future major number mean less. Embedders should pin an exact
  version.

  The versioned surfaces are unaffected either way: configs carrying the key
  keep loading, and no command changes behaviour.

  **A replacement is planned: `stop_when_idle_for` (#392).** It does what
  `idle_timeout` claimed to do — stop a backend process the gateway started once
  it has been unused for a given time, and restart it on the next request — but
  scoped correctly. It is valid only where the gateway owns the process
  lifecycle (a backend with a `command`), and is rejected at config load for
  externally managed HTTP endpoints, because closing a client connection does
  not stop a server the gateway did not start. Local HTTP MCP servers are
  included in that exclusion: locality does not grant ownership.

  It also introduces a third health state. A backend stopped on purpose is
  neither healthy nor failed, and without `Dormant` a sleeping backend trips its
  own circuit breaker and shows as degraded.

### Fixed

- **The deployment guide said the Prometheus endpoint was off by default.** It
  has been on in a default build, and it is unauthenticated, so an operator
  following the guide could be exposing `/metrics` without knowing. The feature
  table now says so and points at the section explaining how to keep it off the
  public internet.

  The same section now lists `mcp_backend_idle_stop_close_failures`, the counter
  `stop_when_idle_for` raises when a backend refuses to shut down, together with
  the alert rule to watch it and what an operator does when it fires. A backend
  that will not stop can leave its child process alive, and until now nothing
  told anyone that had happened.

- **Two admin UI config edits at once could lose one of them silently.** Saving
  a config wrote the file first and took the reload lock afterwards, and every
  save on Unix used the same temp filename, `<config>.tmp`. Two saves arriving
  together therefore wrote the same temp file: whichever renamed first shipped
  the other's bytes while reporting its own edit saved, and the second rename
  failed with `Failed to replace config file: No such file or directory`. A
  test that runs eight concurrent saves reproduces it on the first iteration.
  Temp filenames are now unique per write, and the write happens inside the
  same lock as the reload, so a save reloads its own bytes.

  The same symptom had a second cause one layer up: each admin UI save read the
  whole config, changed one backend, and wrote the whole thing back, and the
  read happened before the lock. Two saves therefore both started from the
  pre-edit config, and the second wrote the first person's change out of
  existence while telling both callers it had saved. Adding, removing, and
  editing a backend now do the read, the change, the write, and the reload
  under one lock, so an edit that waits its turn builds on what it waited for.
  A test queues one edit behind another and fails if the queued edit erases it.

  Both bugs predate this release; they are fixed here because the reload work
  is what made the boundary visible.

- **Concurrent config reloads could orphan a backend process (#397).** A reload
  stops a modified backend and then registers its replacement, and registration
  replaces by name. Nothing serialized reloads, and four paths can trigger one
  at the same time: the `gateway_reload_config` meta-tool, the admin UI reload
  button, every admin UI backend edit, and the config-file watcher that fires
  when the file changes on disk. Two reloads racing could each
  register a replacement; the second registration discarded the first, and if
  ordinary traffic had started that first replacement in the gap, its child
  process was left running with nothing holding a handle to it — the exact leak
  `stop_when_idle_for` exists to prevent. A reload now holds a lock across the
  whole transaction — reading the config file, comparing it against the live
  one, applying the difference, and publishing the result — so the next reload
  compares against a config that already includes the previous one's work.
  Holding the lock only around the apply step is not enough: both reloads would
  have already decided "backend added" against the same stale live config
  before they queued, and both would still register.

- **Duration parsing rejected every `ms` value.** The parser tested the `"s"`
  suffix before `"ms"`, so `100ms` took the seconds branch and failed to parse
  `100m` as an integer. Affected every duration field in the config. Values
  using `ms` failed the config load outright rather than being misread, so no
  config that previously loaded changes meaning.

- **Config writes could park an admin request forever.** A save waited on the
  reload lock with no bound, and that lock is held across a whole reload:
  stopping backends, re-registering, republishing. One slow backend shutdown
  parked every settings-panel edit indefinitely, with retries queueing behind
  it. A write that is *waiting* for the lock now gives up after five seconds and
  answers 503, which is a refusal the caller can retry rather than a request
  that never returns. The bound covers the wait only. Once a write wins the
  lock it still runs the reload to completion, so the one edit that triggers a
  slow backend shutdown can still take as long as that shutdown takes; what no
  longer happens is every other edit queueing behind it forever. Reloads stay
  unbounded on purpose: refusing one would silently drop a change already
  written to disk, and a refused write changed nothing.

- **The scratch file a config save writes through could be silently reused.**
  The name came from a counter private to one process, and it was opened in a
  mode that truncates whatever is already there. A second gateway process, a
  leftover from a crashed run, or a wrapped counter put two writers on one file.
  The save now claims the file exclusively and moves to the next name rather
  than truncating a file someone else holds. It never deletes a scratch file it
  did not create, since a live writer may own it.

- **On Windows the config was written in place, so a crash mid-write truncated
  it.** Every other platform wrote to a scratch file and renamed it into place,
  which is atomic; Windows took a separate branch that did not, and no test
  reached it. Both branches are gone, replaced by one path every platform takes,
  with a bounded retry for the sharing violations Windows raises when another
  handle is momentarily open. The remaining Windows-specific piece, classifying
  OS error 32 as transient, is unverified on Windows itself.

- **A config write could block a runtime worker thread.** The rename retry above
  slept between attempts, in a synchronous function reached from an async task
  that holds the reload lock, lengthening the exact wait the five-second bound
  exists to cap. It also retried on permission errors, which are permanent on
  Unix, paying every sleep before failing anyway. Retries are immediate now.

- **The alert rule this release documents is now tested, offline.** Prometheus'
  own `promtool` checks it on four cases: silent when the counter is flat, firing
  after a single increment, resolving once that increment ages out of the window,
  and firing per backend rather than across all of them. The rules and their
  tests live in `deploy/prometheus/`. A test also covers the export half of the
  counter's path, that the recorder carries this metric name and its `backend`
  label through to scrape output. It issues the counter directly rather than
  driving a real failing shutdown, so it pairs with the existing pool tests
  covering the increment itself; neither half was observed before.

## [3.3.2] - 2026-07-15

### Fixed

- **OAuth: send the RFC 8707 resource indicator on every OAuth request (#369).**
  The MCP authorization spec (rev 2025-06-18) requires clients to include the
  `resource` parameter on the authorization request and on every token request
  so the authorization server can audience-bind the issued token to the target
  MCP server. The gateway discovered the protected-resource metadata but never
  sent `resource` back, so spec-strict providers (e.g. kapa.ai) rejected the
  login flow with `server_error`. The discovered resource identifier (falling
  back to the configured MCP endpoint URL when a server publishes no
  protected-resource metadata) is now threaded into all four OAuth requests:
  the authorization URL, the `authorization_code` exchange, `refresh_token`,
  and `client_credentials`. Reported by @crepererum.

### Changed

- **Helm charts track the gateway release.** `deploy/helm/mcp-gateway` and
  `deploy/helm/mcp-gateway-crds` `appVersion` and the default image `tag` now
  point at `3.3.2` (were stale at `2.19.0`); both chart `version`s bumped to
  `0.1.1`.

## [3.2.1] - 2026-07-07

### Changed

- **Internal refactor (MIK-6863).** Split the 3038-line `src/backend/mod.rs`
  into focused submodules (`pool`, `lifecycle`, `ops`, `metadata`,
  `cached_metadata`, `registry`, `annotations`, plus `tests`/`pool_tests`) so no
  file exceeds the 800-line hygiene cap. Pure move refactor: no behavioural or
  public-API change, identical test coverage.

## [3.2.0] - 2026-07-07

### Added

- **Per-user transport/session pool (MIK-6735).** Each caller identity now gets
  its own isolated upstream MCP transport slot instead of sharing a single
  connection. One identity's reconnect or failure no longer disrupts others on
  the same backend. Pool keys are `Shared | PerUser{binding}`; the `Shared`
  path is byte-identical to prior single-transport behaviour for backends that
  do not opt into per-user isolation.
- **Per-slot failsafe isolation.** The circuit breaker, rate limiter, and
  health tracker now live on each pool slot rather than a single backend-wide
  instance. A per-user slot tripping its circuit breaker Open can no longer
  reject another identity's healthy slot.
- **Identity-aware notifications.** `notify_with_headers()` routes client
  notifications to the caller's own pool slot. Notifications resolve the
  caller's session-bucket binding only and stay within the caller's identity
  (fire-and-forget, no response body, no cross-tenant path).
- **Pool telemetry.** `mcp_backend_pool_slots` gauge plus debug slot-count
  logging on slot creation and idle eviction.

### Changed

- Idle per-user pool slots are evicted after a TTL (300s, 60s sweep) to bound
  resource growth under many distinct identities.
- Config now accepts per-user isolation settings (previously rejected),
  retaining the http-required and oauth-conflict fail-closed validation.

## [3.1.3] - 2026-07-06

### Security

Hardening from a pre-release security audit. Four independent findings, no
externally observed exploitation.

- **Bearer token and API key comparison is now constant-time (CWE-208).** The
  auth layer compared the presented credential against configured secrets with
  `==`, whose early-exit on the first differing byte leaks match-prefix length
  through timing. Comparison now uses `subtle::ConstantTimeEq`, matching the
  existing constant-time path in the key server. Accepted and rejected
  credentials are indistinguishable by timing.

- **`tools/list` responses are now scanned by the firewall (OWASP ASI01
  tool-poisoning).** Backend-supplied tool `description`/metadata strings
  reached the client without passing through the response scanner that already
  guards the `tools/call` path, so a malicious backend could smuggle prompt
  injection or embedded credentials in tool metadata. Both the direct
  `tools/list` route and the aggregated discovery surface (`gateway_list_tools`
  / `gateway_search_tools`) now run the same `Firewall::check_response`
  scan-and-redact pass. The check is a no-op when the firewall feature or
  response scanning is disabled, so behavior is unchanged when unconfigured.

- **`TokenInfo` no longer leaks OAuth secrets through its `Debug` output.** The
  derived `Debug` impl printed `access_token`, `refresh_token`, and
  `client_secret` verbatim, so any log line or panic message that formatted a
  `TokenInfo` exposed live credentials. `Debug` is now a manual impl that
  redacts the three secret fields while preserving the non-sensitive fields for
  diagnostics.

- **`OpenApiConverter::convert_url` now validates its target against the SSRF
  deny list before fetching.** Converting an OpenAPI spec from a URL fetched
  the address with no private/reserved/loopback check, while every other
  capability fetch path (jsonrpc, graphql, executor, discovery, transport)
  already gated on `validate_url_not_ssrf`. A spec URL supplied on the CLI is
  untrusted input, so the converter now runs the same guard unconditionally,
  rejecting link-local, private, and loopback targets before any request.
  Beyond the literal pre-check, both `convert_url` and the OpenAPI import HTTP
  endpoint (`POST /ui/api/import/openapi`, admin-only, `fetch_spec`) now build
  their reqwest client with `PinningResolver` (validates every resolved IP,
  closing the DNS-rebinding TOCTOU window) and a redirect policy that
  re-validates each hop and stops at >=5 redirects, so a hostname that resolves
  to — or 3xx-redirects into — an internal address is rejected. On the UI
  endpoint these guards stay gated on the operator's `ssrf_protection` flag.


## [3.1.2] - 2026-07-06

### Security

- **Passthrough upstream session id is now partitioned per caller identity
  (MIK-6785).** This closes the second code path of the session-sharing class
  fixed for the minting path in 3.1.1 (MIK-6784). In Passthrough mode the direct
  backend route left the caller identity key unset, so every passthrough caller
  shared the empty-key default upstream-session bucket. Against a stateful
  upstream that binds data to the `MCP-Session-Id` rather than the bearer token,
  one passthrough caller could be served another caller's session-bound data.
  The forwarded backend credential is now hashed at its single read point via
  SHA-256 into a stable, collision-safe per-caller bucket key; the raw token is
  never logged or stored except as that one-way in-memory session-map key. Each
  distinct passthrough credential selects its own session bucket, the same
  credential reuses its bucket, and the no-credential non-required path keeps the
  shared default bucket, so single-tenant behavior is unchanged. With this the
  entire upstream session-sharing class is closed across both code paths and no
  follow-up remains.

## [3.1.1] - 2026-07-06

### Security

- **Upstream MCP session id is now partitioned per caller identity (MIK-6784).**
  One `HttpTransport` instance is shared across all gateway users for a given
  backend, and the upstream `MCP-Session-Id` was held in a single shared slot.
  It was written from the first caller's response and then attached to every
  other caller's outbound request. Against a stateful upstream that binds data
  to the session id rather than the bearer token, one user's session-bound data
  could be served to another. Session state is now keyed by the caller's stable
  identity binding and never stored on shared transport state; the empty-key
  default bucket keeps single-tenant behavior unchanged. Session expiry evicts
  only the affected caller, and transport close terminates every per-identity
  session. Also folded in: a startup warning when single-user mode coexists with
  an OAuth-enabled backend, and config-load rejection of an enabled OIDC
  provider that has an empty audience list. Passthrough mode still uses the
  shared default bucket (the trusted-internal path the audit scoped out) and is
  tracked as a follow-up.

### Fixed

- **stdio serve boots without a mounted config (Glama build).** An explicit
  `--config <path>` that does not exist was a hard error, so
  `mcp-gateway serve --stdio --config /config.yaml` exited non-zero when the
  file was absent — the exact shape of Glama's container build smoke-test,
  which passes that placeholder while the generated Dockerfile never writes the
  file. The stdio serve path now downgrades a missing explicit `--config` to
  the normal no-config resolution (fallback locations, env vars, then defaults)
  with a stderr warning. Scoped to stdio only: the HTTP server path stays
  fail-loud so a missing intended config can never silently start with
  authentication disabled.

## [3.1.0] - 2026-07-05

### Added

- **RFC 8693 token-exchange identity propagation** (MIK-6729). A backend can
  opt in per backend with `strategy: token_exchange`. The gateway exchanges a
  gateway-signed subject assertion for a scoped downstream token at the
  backend's token-exchange endpoint, then injects that token on the call. The
  gateway stores no credential. Exchanged tokens live in process memory keyed
  by subject and audience with per-entry expiry, and the client assertion is
  minted fresh for each call. The strategy stays dormant until a backend opts
  in.

### Fixed

- **`/auth/token` now uses standard OAuth form-encoding.** The key server's
  `POST /auth/token` endpoint accepted a JSON request body. The key server is
  disabled by default, and this endpoint is opt-in; even so, the JSON body
  did not match RFC 8693 / RFC 6749 §4.1.3, which specify
  `application/x-www-form-urlencoded`. Off-the-shelf OAuth clients already
  send form-encoded requests, so this aligns a dormant, opt-in endpoint with
  the standard. A JSON body now gets HTTP 415 Unsupported Media Type.

## [3.0.2] - 2026-07-05

### Fixed

- **Fail closed when identity propagation is required but the transport cannot
  carry it.** A backend configured with `identity_propagation.required` on a
  non-HTTP transport (stdio/websocket) previously minted and audited an
  identity token that the transport then silently dropped, letting the call
  proceed unauthenticated under the shared gateway static credential. Added
  `Transport::carries_identity_headers` (default false, HTTP overrides true)
  and the dispatch path now refuses before minting when propagation is
  required and the transport cannot carry it.
- **Bounded transparency-log reads to prevent memory exhaustion (MIK-6710).**
  `log_contains_signed_entry`, `verify_log_inner`, and `show_session_entries`
  loaded the entire audit log into memory with no size bound, so an
  unbounded or attacker-grown transparency log could exhaust gateway memory
  on every audit verify or show call. Reads are now capped at 256 MiB and
  fail closed instead of allocating an oversized buffer. Crash recovery
  (`recover_chain_state`, run on every logger open) no longer reads the whole
  file either; it now scans backward from the last 4 MiB to find the final
  complete line, so recovery time no longer scales with total log size.
  Hash-chain verification logic is unchanged.
- **Pinned the admin-UI htmx CDN script with Subresource Integrity.** The
  bundled web UI loaded htmx from unpkg with no integrity attribute, so a
  compromised CDN could serve altered JavaScript. The script tag now carries a
  SHA-384 SRI hash and `crossorigin=anonymous`. The web UI is opt-in and
  normally localhost-bound, so severity is low.

## [3.0.1] - 2026-07-03

Security hardening fast-follow for the 3.0.0 end-user identity-propagation
feature. No API changes; both items close latent gaps on the per-user
credential path.

### Security

- **Fail-closed provider adapter (MIK-6741).** `McpProvider::invoke` now
  refuses to dispatch a backend configured with `identity_propagation.required`,
  because the `Provider` trait carries no per-user identity and would otherwise
  fall back to the shared gateway session. No live route reaches this adapter
  today; the guard is a tripwire so a future wiring cannot become a silent
  identity bypass. (`src/provider/mcp_provider.rs`)
- **Tamper-evident credential-propagation audit (MIK-6740).** The direct
  `/mcp/{name}` route now writes redacted `idp_mint` / `idp_refuse` events to
  the transparency log at the mint and refuse decision points. Entries carry
  only subject / backend / audience / reason — never token or assertion bytes
  (enforced structurally and by a canary-secret regression test). Audit writes
  are best-effort and never fail the user request; the mint/refuse decision
  itself remains fail-closed. (`src/gateway/router/backend_handlers.rs`)

> **Breaking change.** The default OAuth posture changes: a gateway with
> `auth.enabled: true` no longer serves one stored backend token to every
> caller (see `src/oauth/storage.rs`). See "Added" and "Security" below,
> and `docs/UPGRADING-3.0.md` for the upgrade path.

### Added

- **Per-user OAuth isolation as the fail-closed default** (ADR-008, MIK-6742; see `docs/adr/ADR-008-multi-user-oauth-isolation.md`). On a multi-user gateway, a backend that requires a per-user OAuth identity now refuses a call that lacks a verified end-user identity instead of falling back to a shared stored token. Two invariants are enforced end to end:
  - **INV-1**: a per-user backend never falls back to a shared or other-principal token. Required-and-unresolved always refuses.
  - **INV-2**: a multi-user gateway never serves a gateway-held OAuth token to an arbitrary caller, unless the operator explicitly opts a backend into `oauth.shared_account: true` (logged). Multi-user detection is itself fail-closed: auth enabled implies multi-user unless the operator declares `auth.single_user: true`; more than one API key or any OIDC issuer overrides that declaration.
  - Coverage spans both call paths that resolve an OAuth token: MCP backends (`MetaMcp::enforce_oauth_isolation`) and capability-backed REST connectors (`validate_oauth_isolation` in `src/capability/execution_context.rs`). (#316, #317)
- **RFC 9728 protected-resource metadata + refresh-task lifecycle** (MIK-6750; #316). The gateway now advertises per-backend OAuth requirements so a capable MCP client can run its own browser-based login and attach its own token per request instead of relying on a gateway-held credential. OAuth refresh tasks are scoped to transport lifetime and are aborted when a transport is discarded, closing an orphaned-task leak.
- **Client-supplied OAuth passthrough** (MIK-6746). A caller can attach its own backend credential on the request; the gateway forwards it without storing a copy, covering the direct backend route (`/mcp/{name}`) as well as meta-MCP dispatch.
- **v3.0.0 upgrade posture-notice migration** (#318, MIK-6742). Read-only: on first startup after upgrading, the gateway backs up the existing `gateway.yaml` to `gateway.yaml.bak.<old_version>`, detects whether the deployment declares a multi-user posture, and prints a one-time notice. No config field is changed automatically. See `docs/UPGRADING-3.0.md`.
- **End-user identity propagation to backend MCP servers** (MIK-6704 epic; ADR-007 framework-first). The gateway can mint a per-user credential for a backend configured with `identity_propagation` and attach it on the wire, instead of forwarding only a shared static credential. A strategy-agnostic async `IdentityPropagation` trait with a first-party `SignedAssertionStrategy` (ES256 assertions signed by the gateway key) is wired across every invocation surface: meta-MCP dispatch (`gateway_invoke`), Code Mode (`gateway_execute`, single + chain), and the direct backend route (`/mcp/{name}`).
  - **Fail-closed (IDP.2):** a `required` backend refuses the call (never a static-credential fallback) when there is no verified identity, no strategy wired, minting fails, or a minted header does not parse. Non-HTTP transports (stdio/websocket) cannot carry the credential header and are rejected at config load. #317 extends this fail-closed behavior to every direct-route method.
  - **Tenant isolation (IDP.3):** per-request credential headers are passed by value and never stored on the shared transport.
  - **Identity-aware caching (IDP.8):** a collision-safe `cache_binding` (user + audience) is mixed into the response and idempotency cache keys, so per-user results cache in isolation rather than leaking across users or being dropped.
  - Deferred as tracked follow-ups (not in this release): additional strategies token-exchange (MIK-6729) and vault (MIK-6730), per-user transport/session pooling (MIK-6735, `session_mode: per_user` stays fail-closed until then), transparency-log audit of propagation events (MIK-6740), and `McpProvider` adapter hardening (MIK-6741).

### Changed

- **Major version bump to 3.0.0** ("Trust Fabric"): per-user OAuth isolation (ADR-008), identity propagation (ADR-007), transparency-log per-entry HMAC verification (MIK-6700), control-plane read-reflects-store (MIK-6701), collision-safe role-mapping hot-reload (MIK-6702), and server-run SIEM evidence export (MIK-6703).
- **Default OAuth posture on auth-enabled gateways.** Previously, any gateway with `auth.enabled: true` served each backend's stored OAuth token to every authenticated caller. Now a backend requiring per-user identity refuses calls lacking one. Existing `gateway.yaml` files load unchanged; the upgrade migration only backs up the file and prints a notice (see Added, above). To keep the previous shared-credential behavior, add one line: `auth.single_user: true` for a personal gateway, or `oauth.shared_account: true` under a specific backend for an intentionally shared service account.

### Security

- **Cross-user OAuth token exposure closed** (ADR-008, MIK-6742, MIK-6751, MIK-6752). Before this release, a shared/multi-user gateway stored one OAuth token per `(backend, resource)` and attached it caller-agnostically, so one user's call to a personal-OAuth backend (for example Gmail) could be served with another user's login. This predates 3.0.0 and is closed by the INV-1/INV-2 guards described above.
- Bump `cmov` 0.5.3 → 0.5.4 (GHSA-3rjw-m598-pq24). Bump `quick-xml` 0.40 → 0.41 (RUSTSEC-2026-0194/0195, MIK-6731).

## [2.19.0] - 2026-06-08

### Added

- **Capability response projection applied at dispatch** (MIK-3534, closes the MIK-3530 epic): a capability may now declare a canonical `projection: ProjectionSpec`, and `gateway_invoke` applies it to the dispatched response — mapping backend fields onto the canonical schema (`actor`/`subject`/`env_time`/`url`/`body`) while preserving the untouched payload under `_raw`. The descriptor field added in MIK-3531 (`Tool.projection`) is now surfaced from the capability via `to_mcp_tool`, and the projection engine from MIK-3533 is now wired into the live path. Projection is applied **last** — after `response_transform` and output-schema validation — so it is leak-safe by construction: `_raw` is built from the already-redacted, already-validated payload, so a field redacted by `response_transform` can never reappear. It rides the same `_full` opt-out as `response_transform` (so the response cache and idempotency layers inherit correctness), operates on the inner capability payload rather than the MCP envelope (avoiding bug #167), never projects error envelopes, and passes the response through untouched when the spec resolves no fields (fail-fast). Internal orchestration (chain / playbook steps) requests the unprojected payload so step-output interpolation is unaffected. Covered by tests for the redaction-leak guard, `_full` bypass, text-envelope fail-fast, error-envelope skip, and inner-payload targeting.

## [2.18.0] - 2026-06-08

### Added

- **Projection engine** (MIK-3533): `projection::project(response, spec)` maps a backend response onto the canonical schema (`Actor`/`Subject`/`EnvTime`/`Url`/`Body`) using a `ProjectionSpec`'s per-field dotted source paths (e.g. `assignee.email` → `Actor.email`). The original payload is always preserved under `_raw`. **Fail-fast:** if a spec resolves no canonical fields against a response, the original response is returned unchanged rather than an empty projection — a projection never silently drops data. Pure, no behavior change yet (not wired into the dispatch path; that is the per-backend-mappings step, MIK-3534). Covered by tests for leaf projection, fail-fast, empty spec, partial resolution, and scalar stringification.

## [2.17.0] - 2026-06-08

### Added

- **`list_tools` role filter** (MIK-3532): `gateway_list_tools` accepts an optional `role` argument (`selector` / `extractor` / `enricher` / `action`) and returns only tools of that role, in both the single-backend and aggregate paths. A tool's effective role is its explicit `role` tag (MIK-3531) if present, otherwise inferred conservatively from its name + `readOnlyHint` (read-only `search`/`list`/… → selector, `get`/`read`/… → extractor, everything else → action — the safe default). So the filter is useful immediately without every tool being hand-tagged. An invalid `role` value is rejected (fail-fast) rather than silently returning everything. The `gateway_list_tools` meta-tool is itself tagged `selector`. Covered by unit tests for inference, explicit-tag precedence, matching, and argument parsing.

## [2.16.0] - 2026-06-08

### Added

- **Tool descriptor carries `role` + `projection`** (MIK-3531, completes the foundation): the MCP `Tool` descriptor now has two optional fields — `role` (`selector`/`extractor`/`enricher`/`action`) and `projection` (a `ProjectionSpec`). Both default to `None` and are omitted from the wire for untagged tools, so existing payloads serialize and deserialize byte-for-byte as before. This is the descriptor surface the projection epic consumes: `list_tools` role filtering (MIK-3532) and response projection (MIK-3533/3534) build on it. No behavior change. Serialization-contract tests assert untagged tools omit the fields and pre-existing JSON still parses, and that tagged tools round-trip role + projection.

## [2.15.1] - 2026-06-08

### Fixed

- **Stdio-mode warm-start never prefetched backend tools** (MIK-4649): in `serve --stdio` mode (how Claude Code / Codex connect), warm-start started each backend but **skipped tool prefetch** — that step was gated on HTTP mode only. Subprocess MCP backends (e.g. `codex`) were therefore left with an empty tool cache, and since discovery skips empty-cache backends, their tools never appeared in `gateway_search` / `tools/list`. Tool prefetch now runs in both transport modes. Root-caused empirically against the live gateway: `codex mcp-server` serves `tools/list` fine, but the gateway logged only pings for it and never a tool fetch. Regression test asserts prefetch occurs in both modes.

## [2.15.0] - 2026-06-08

### Added

- **Projection layer foundation** (MIK-3531, part of the MIK-3530 epic): new `src/projection/` module with the canonical projection vocabulary — `Actor`, `Subject`, `EnvTime`, `Url`, `Body`, a `Projected<T>` wrapper that always preserves the untouched backend payload under `_raw`, a `ProjectionSpec` (declarative canonical-field → source-path mapping), and a `Role` enum (`selector` / `extractor` / `enricher` / `action`, defaulting to `action`). Types and serialization contract only — no behavior change. Subsequent PRs wire `role`/`projection` onto the tool descriptor and add the projection logic that consumes a `ProjectionSpec` (MIK-3532 / MIK-3533 / MIK-3534). Covered by round-trip serialization tests.

## [2.14.0] - 2026-06-08

### Added

- **Response-projection safety: `_full` opt-out + fail-fast warning** (MIK-3533): the gateway already supports per-capability `response_transform.project` (trimming proxied responses to listed fields). This release makes it safe to rely on:
  - **`_full: true`** — passing `_full: true` in a tool call's arguments bypasses response projection and returns the unprojected payload. The flag is a gateway directive: it is stripped before the request reaches any backend, and a `_full` call bypasses the response cache and idempotency replay so its (unprojected) result can never be served to, or replayed from, a normal projected call.
  - **Fail-fast warning** — if a projection would empty a previously-populated payload (e.g. the spec names fields absent from this particular response), the gateway logs a warning and still applies the projection. It does **not** fall back to the full response, because `project` can be a privacy/allowlist boundary and a fallback would risk leaking the dropped fields; callers who want the full payload pass `_full: true`.

  Covered by deterministic tests (`json_is_populated` truth table, projection-to-absent-field empties payload, healthy-projection passthrough).

## [2.13.0] - 2026-06-08

### Added

- **Retry transient outbound transport errors with backoff** (MIK-5081): capability calls run inside the gateway's own tokio runtime, so a momentary connect/timeout failure reaching an upstream (e.g. `api.linear.app` under host load) previously surfaced straight to the caller as a `BACKEND_ERROR`. Outbound REST, GraphQL, and JSON-RPC requests now retry transient connection/timeout failures up to 3 attempts with exponential backoff (100ms, 200ms). HTTP error *statuses* (4xx/5xx) are not retried. Covered by a deterministic regression test.
- **`/health` reflects real backend health, not just the circuit breaker** (MIK-5080): `/health` derived overall health solely from circuit-breaker state, so a backend timing out under load reported healthy until the breaker tripped Open. Registry `BackendStatus` now carries `healthy`, `consecutive_failures`, and `latency_p95_ms` from the health tracker, and the **in-process capability backend** (previously absent from `/health` entirely, and the source of the original incident) now has its own health tracker: it records every capability execution outcome and is folded into overall health and exposed as a `capability_backend` field in the admin `/health` payload. Overall health now requires a non-Open circuit *and* live health trackers across both registry and capability backends.

## [2.12.2] - 2026-06-08

### Fixed

- **stdio logs corrupted the JSON-RPC stream** (#224): `serve --stdio` wrote tracing output to stdout, interleaving log lines (with ANSI escapes) among the newline-delimited JSON-RPC frames and breaking MCP clients such as Claude Desktop. `setup_tracing` now writes all log output to stderr regardless of mode, so stdout carries protocol only. Added a regression test that spawns `serve --stdio` and asserts every stdout line is valid JSON. Thanks to @robn for the report and the `strace` diagnosis.
- **`tool list` hard-failed on a missing capability directory** (#225): the command errored with "Capabilities directory does not exist" when its local capability-YAML directory was absent, and its naming implied it reflected the running gateway's config (it does not — it ignores `-c gateway.yaml` and `capabilities.enabled`). `tool list` now degrades gracefully (empty catalogue, exit 0) with a one-line note clarifying it scans a local catalogue independent of server config; the `--help` text and command description were corrected to match. Thanks to @robn for the report.

## [2.12.1] - 2026-05-25

### Fixed

- **`linear_get_issue` cache TTL** (#205): set TTL to 0 to fix claim-protocol read-after-write failures where `verify_claim` returned `Missing` immediately after `linear_create_comment` due to stale cached issue JSON.
- **Capability hot-reload watcher race at startup** (#188): watcher exited early with "No capability directories to watch" because it read `backend.watched_directories()` before the async loader had registered paths. Fix: synchronous `register_directories` call before the async loader spawns, so the watcher always sees populated paths from boot.
- **Capability count drift** (#199): synced `capability_count` 112→113 across `benchmarks/public_claims.json`, `capabilities/README.md`, `docs/COMMUNITY_REGISTRY.md`, and `docs/BENCHMARKS.md`; restores `public_claims_validation` test suite to 7/7.

### CI / Build

- **npm trusted publishing + provenance attestation** (#203): replaced `NPM_TOKEN` secret with OIDC trusted publishing; npm packages now carry provenance attestation.
- **Automated package + formula publish** (#201): release workflow now publishes the npm package and Homebrew formula automatically on tag push.
- **Dropped NPM_TOKEN fallback** (#202): removed the legacy secret fallback after trusted publishing was confirmed live.
- **Least-privilege CI workflow permissions** (#214): top-level `permissions: contents: read` added to `ci.yml`, resolving CodeQL `actions/missing-workflow-permissions` findings.
- **Dependabot bumps**: `serde_json` 1.0.149→1.0.150, `jsonwebtoken` 10.3.0→10.4.0, `tower-http` 0.6.10→0.6.11, `rcgen` 0.14.7→0.14.8; CI actions: `docker/build-push-action` 7.1→7.2, `docker/setup-buildx-action` 4.0→4.1, `actions/setup-node` 5.0→6.4, `docker/metadata-action` 6.0→6.1, `trufflesecurity/trufflehog`.

### Docs

- **README "vs Anthropic MCP Tunnels" section** (#204, MIK-4696): added comparison section for users evaluating the official Anthropic tunneling offering.

## [2.12.0] - 2026-05-20

### Added

- **OAuth cancellation-survival** (MIK-4486): the interactive browser handshake for OAuth-enabled backends now runs on a detached `tokio::spawn` task. When the calling MCP request future is cancelled (e.g. the client times out before the user finishes browser auth), the OAuth task continues to completion and persists the token to `~/.mcp-gateway/oauth/`. The next call from the client finds the cached token and skips re-authorization. Previously, request cancellation killed the callback server and any browser auth that landed afterwards went nowhere. Docs: `docs/OAUTH_CONFIG.md § First-time interactive authorization`.
- **OAuth discovery progress at INFO level** (MIK-4486): `Discovering …` and `Discovered …` log lines in `src/oauth/metadata.rs` promoted from DEBUG to INFO so operators can see the full handshake progression in the default log without flipping `RUST_LOG`.
- **OAuth cancellation-survival regression test** (MIK-4486): new `tests/oauth_cancellation.rs` pins the `tokio::spawn`-survives-outer-drop semantics the fix relies on.
- **Windows x86_64 release artifact**: release workflow now builds and publishes `mcp-gateway-windows-x86_64.exe` for `x86_64-pc-windows-msvc`.
- **MCP tool annotation policy** (MIK-2985): ADR-003 documents the hybrid pass-through/fill policy; gateway meta-tools now carry annotation titles plus all four MCP 2025-11-25 behavior hints.

### CI / Build

- **Windows compile coverage in CI**: `ci.yml` now runs `cargo check --all-features` on `windows-latest` in addition to the existing Linux checks.

### Docs

- **README Windows install path**: install table and direct-download section now include the Windows MSVC release binary.
- **`docs/always-load-pins.md`** (MIK-3639): client-side pin-set rationale for Claude Code v2.1.121 `alwaysLoad` flag — recommends a small set of hot-path always-loaded MCP servers with rollback procedure.

### Tests

- **Windows path regressions**: added coverage proving Windows-style path separators do not bypass tool-poisoning detection and do not destabilize capability hash pinning.

### Fixed

- **Proxy-time SSRF check trusts configured backends** (MIK-3529): the guest-side SSRF re-check in `authorize_destination` no longer rejects operator-declared backend URLs that resolve to loopback or private IP ranges. A new `security.trust_configured_backends` flag (default `true`) exempts URLs matching a configured backend host from the proxy-time guard; set to `false` to restore strict re-checking. Dynamic/unconfigured destinations continue to be SSRF-validated. Resolves the regression where the gateway blocked traffic to its own configured `127.0.0.1` MCP backends.

## [2.11.0] - 2026-04-25

### Changed

- **Dual licensing introduced** (Path C, MIK-3034 / MIK-3036): designated Enterprise Edition modules are now licensed under PolyForm Noncommercial 1.0.0; everything else remains MIT. See [LICENSE-EE.md](LICENSE-EE.md) and the License section of the README for the full file list.
- Every EE-designated source file now carries an `// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` header.
- Releases prior to v2.11.0 remain entirely MIT and stay MIT forever; the new license terms apply only to commits in v2.11.0 and later that touch EE-designated paths.

### Added

- **Output schema enforcement** in `MetaMcp::invoke`: tool results are validated against the capability's declared output schema for both meta-MCP and backend-routed dispatch paths. Non-conforming results return an LLM-readable "Tool result validation failed" error so agents can self-repair.

## [2.10.0] - 2026-04-16

### Security

- **Destructive confirmation gate** (OWASP ASI09): Meta-tools annotated as destructive now require explicit user confirmation before execution, preventing unintended data loss from autonomous agents.
- **HMAC-SHA256 message signing** (OWASP ASI07, ADR-001): Inter-agent messages carry HMAC-SHA256 signatures with nonce-based replay protection, ensuring message integrity and authenticity across the gateway mesh.
- **Anomaly blocking gate** (OWASP ASI10): Anomaly detector promoted from warn-only to active blocking — anomalous tool invocation patterns are now rejected, not just logged.
- **Response content inspection**: Outbound responses scanned for credential exfiltration patterns (API keys, tokens, secrets) before reaching the AI client.
- **Tool poisoning validator**: Hash-pinned capability definitions detect tampering in OpenAPI-imported tool schemas.

### Added

- **A2A transport adapter — Phase 1**: Google Agent2Agent (A2A) protocol support with types, client, translator, and provider. Proxy A2A agents as native MCP backends. Feature-gated behind `a2a` (included in defaults).
- **Upgrade command** (`mcp-gateway upgrade`): Version-stamp tracking, what's-new registry with arrow-style output, config backup before migrations, and post-upgrade migration framework.
- **`gateway_reload_capabilities` meta-tool**: Agent-callable hot-reload of capability definitions without gateway restart.
- **FSM state-gated tool visibility** (#113): Finite state machine controls which tools are surfaced based on session state, enabling multi-step workflows where tools appear/disappear as the conversation progresses.
- **Structured self-healing error responses** (#115): Tool invocation errors now include structured recovery hints (retry, fallback tool, parameter correction) for autonomous agent self-repair.
- **Response transforms wired into `gateway_invoke`** (#118): Per-capability field projection and PII redaction now applied inline during tool invocation, not just in playbooks.
- **Universal protocol adapters**: GraphQL and JSON-RPC 2.0 adapters join HTTP REST — backends speaking any of the 3 protocols are proxied transparently.
- **SKILL.md / agentskills.io compatibility** (#114): Parser, registry, and CLI for the emerging agent skills specification.
- **Multi-platform MCP guides**: Prompts and annotations tailored for Claude, GPT, Gemini, and other LLM clients.
- **Trawl web extraction capability**: Structured web content extraction as a built-in capability.
- **8 knowledge capabilities**: Gzip/deflate/brotli compression added to reqwest; 8 new knowledge-domain capabilities bundled.
- **OAuth refresh improvements**: `client_id`/`client_secret` sent on token refresh; Google capabilities migrated to new auth flow.
- **Kani formal verification proofs**: State machine and kill-switch budget decision correctness proved with Kani.

### Changed

- **Unified error handling**: Router, SSE, WebUI, webhook, and middleware error responses consolidated into shared HTTP error builders with consistent JSON-RPC error codes.
- **Config runtime contract**: Reload outcomes now distinguish restart-required vs. hot-reloadable changes; restart-required outcomes exposed to callers.
- **Backend metadata cache**: Coalesced cache refreshes with shared snapshots reduce redundant backend queries.
- **Meta-MCP prompt cache**: Isolated into dedicated module for testability.
- **Prometheus metrics hardened**: Install and export logic made more robust.

### Fixed

- Missing `KeyInit` import for HMAC message signing.
- Clippy `doc_markdown` warnings in invoke.rs.
- Skills parser doc comment incorrectly compiled as doctest.
- Stale "4 meta-tools" claims removed from all public surfaces.
- JSON-RPC response serialization and contract hardening.
- Stdio request parsing alignment and pending-write clearing on failure.
- Backend notification routing via `notify`.
- Provider tool content preservation.
- Transform chain error context propagation.
- HTTP close header contract alignment.
- Public capability count claims updated (93 to 101).

### Docs

- **OWASP Agentic AI compliance matrix**: 8/10 Top 10 items covered, with per-item status and mitigation references.
- **ADR-001**: Inter-agent message signing design (OWASP ASI07).
- **ADR-002**: A2A transport adapter design.
- **AP2/Galileo evaluation**: Independent agent protocol evaluation results.
- **README**: Agent-first install flow, OWASP 8/10 badge, independent review links (Ruach Tov), VS Code / Cursor one-click install badges, tool count corrections.
- **CODEOWNERS** added.

### CI / Build

- TruffleHog secrets scanning job.
- Workflow action SHAs pinned.
- Release workflow lint fix and pre-publish gate.
- Published crate contents curated (`include` list).
- Dependabot automation added.
- Smithery manifest added.

### Tests

- Firewall action resolution proof.
- Kill-switch budget decision proof.
- Kani state machine proofs.
- Meta-MCP tool-count assertions updated for `gateway_reload_capabilities`.
- README startup claim guards.

## [2.9.1] - 2026-03-24

### Changed

- **refactor: extract `build_meta_mcp` helper** — ~110 lines of duplicated Meta-MCP construction logic consolidated into a single reusable function.

### Fixed

- **Notion capability `database_id` parent type** — `notion_create_page.yaml` now correctly supports `database_id` as a parent type in addition to `page_id`.

### Dependencies

- **tokio-tungstenite** bumped to 0.29.0.

### Tests

- **6 new stdio edge-case tests** — covers malformed JSON, empty lines, oversized payloads, concurrent requests, graceful shutdown, and partial reads (2576 total).

## [2.9.0] - 2026-03-24

### Added

- **Native stdio transport** (`mcp-gateway serve --stdio`): gateway now reads newline-delimited JSON-RPC from stdin and writes responses to stdout, enabling direct use as a Claude Code / MCP stdio subprocess without a bridge script. Supports all MCP methods (`initialize`, `tools/list`, `tools/call`, `prompts/*`, `resources/*`, `logging/setLevel`, `ping`) and batch requests. Reuses the same `MetaMcp` dispatch logic as the HTTP server.
- **5 new capability YAML files**:
  - `capabilities/productivity/notion_create_page.yaml` — create a Notion page under any parent page or database
  - `capabilities/finance/stripe_create_payment_intent.yaml` — create a Stripe PaymentIntent (modern payments API)
  - `capabilities/developer/github_create_issue.yaml` — create a GitHub issue with labels, assignees, and milestone
- **`capabilities/developer/` directory** — new top-level category for developer-tool capabilities

## [2.7.3] - 2026-03-16

### Added

- **WebUI: Cost tracking dashboard** — new "Costs" tab at `/ui#costs` showing aggregate spend, per-key and per-session breakdowns with stat cards and tables. Backed by `GET /ui/api/costs` endpoint (admin-only, feature-gated behind `cost-governance`).

## [2.7.2] - 2026-03-15

### Fixed

- **Dependency minimum versions raised** — `Cargo.toml` version constraints now exclude all known vulnerable ranges: `bytes` ≥1.11.1 (RUSTSEC-2026-0007), `chrono` ≥0.4.20 (RUSTSEC-2020-0159), `rustls` ≥0.23.18 (RUSTSEC-2024-0399), `time` ≥0.3.47 (RUSTSEC-2026-0009), `tracing-subscriber` ≥0.3.20 (RUSTSEC-2025-0055).

### Added

- **Glama registry metadata** — `glama.json` for MCP server registry scoring and author verification.
- **Automated crates.io publishing** — release workflow now auto-publishes to crates.io on tag push.

## [2.7.1] - 2026-03-14

### Fixed

- **WebUI: JS syntax error breaking all views** — orphaned code block with top-level `return` statements caused `Uncaught SyntaxError: Illegal return statement`, preventing the entire UI from loading in any browser.
- **WebUI: missing Cache-Control header** — `/ui` response now sends `no-cache, no-store, must-revalidate` to prevent browsers from serving stale HTML after gateway rebuilds.
- **WebUI: confusing auth indicator** — when authentication is disabled, the auth bar now auto-detects this and shows a green "Auth disabled" status instead of the misleading red "Not authenticated" with a non-functional "Set API Key" link.

## [2.7.0] - 2026-03-14

### Added

- **Intelligent Tool Surfacing** (RFC-0081): Static tool pinning via `surfaced_tools` config — operators can expose high-value backend tools directly in `tools/list` for one-hop invocation while preserving ~95% context token savings for the rest.
- **Tool Annotations** (MCP 2025-11-25): All meta-tools now carry `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` annotations. `gateway_search_tools` includes `outputSchema`.
- **"Did You Mean?" suggestions**: Levenshtein-based typo correction on both meta-tool dispatch (`handle_tools_call`) and backend tool invocation (`gateway_invoke`).
- **Dynamic meta-tool descriptions**: Tool and server counts are live (`format!()`) instead of static "150+".
- **Enhanced initialize instructions**: Discovery-first pattern with "use `gateway_search_tools` FIRST" emphasis and dynamic counts.
- **SEP-1821: Filtered `tools/list`** (behind `spec-preview` flag): Optional `query` parameter triggers semantic search returning filtered tools with full schemas.
- **SEP-1862: `tools/resolve`** (behind `spec-preview` flag): Deferred schema loading — resolve a tool's full `inputSchema` by name on demand.
- **Dynamic promotion** (behind `spec-preview` flag): Session-scoped auto-surfacing of tools after successful `gateway_invoke`, with FIFO eviction at configurable max (default: 10).
- **`notifications/tools/list_changed`**: Gateway now sends the notification it already advertised — fired on backend connect/disconnect and config reload. Fixes MCP spec compliance gap.
- **Config path discovery**: Auto-detect `gateway.yaml` / `config.yaml` in cwd, `~/.config/mcp-gateway/`, and `/etc/mcp-gateway/` when `--config` is omitted.
- **Config validation**: `Config::validate()` checks port, backend name validity, and HTTP URL parseability at load time.
- 8 new synonym groups in search ranking (12 → 20 total).
- 78 new tests across both RFCs.

### Changed

- **Config split** (RFC-0080): `config/features.rs` (650 lines) split into 10 focused modules under `config/features/`.
- **Error handling overhaul**: 48 of 58 `Error::Internal(String)` replaced with 6 typed variants (`ConfigValidation`, `CircuitOpen`, `ToolNotFound`, `OAuth`, `Tls`, `ConfigWatcher`).
- **3 dependencies removed**: `dialoguer` (replaced with stdin prompt), `md5` (replaced with `sha2`), `open` (replaced with `std::process::Command`).
- `derive(Default)` applied where manual impl was equivalent (`UsageStats`).
- Surfaced tools respect routing profiles — blocked backends never leak through surfacing.
- Collision detection prevents surfaced tool names from shadowing meta-tools.

### Fixed

- 112 `collapsible_if` clippy warnings for Rust 1.93 stable compatibility.
- MSRV bumped to 1.88 (matching Docker image and CI).
- `criterion` 0.7→0.8, `metrics-exporter-prometheus` 0.16→0.18.

## [2.6.0] - 2026-03-13

### Added

- **Cost Governance** (RFC-0075): Per-tool, per-key, and global daily budgets with configurable alert thresholds (log, notify, block). Live spend dashboard at `/ui/api/costs`.
- **Security Firewall** (RFC-0071): Bidirectional request/response scanning with credential redaction (AWS keys, GitHub tokens, JWTs), prompt injection detection, shell/SQL/path traversal detection, per-tool glob rules, and NDJSON audit logging.
- **Config Export** (RFC-0070): Export sanitized gateway config as YAML/JSON. Supports Claude Code, Cursor, Windsurf, and Zed client formats via `mcp-gateway config export`.
- **Auto-Discovery** (RFC-0074): Discover MCP servers from npm, pip, and Docker sources with quality scoring and deduplication via `mcp-gateway discover`.
- **Semantic Search** (RFC-0072): TF-IDF ranked tool search across all tool names and descriptions with relevance feedback learning.
- **Tool Profiles** (RFC-0073): Usage analytics per tool with latency histograms, error categorization, usage trends, and persistent storage.
- 19 cross-feature integration tests covering all RFC combinations.
- Performance benchmarks for all v2.6.0 features (Criterion): firewall <1us, cost enforcer <100ns, semantic search <50us.
- Complete example config (`examples/gateway-full.yaml`) with all options documented.

### Changed

- **13 dependency upgrades**: reqwest 0.12->0.13, rand 0.9->0.10, rcgen 0.13->0.14, jsonwebtoken 9.3->10.3, quick-xml 0.37->0.39, x509-parser 0.16->0.18, axum-server 0.7->0.8, md5 0.7->0.8, dialoguer 0.11->0.12, clap_complete 4.5->4.6, tokio-tungstenite 0.28, rustls 0.23, time 0.3.
- rcgen 0.14 `Issuer` API migration -- removed ~60 lines of manual DER parsing in JWKS endpoint.
- rand 0.10 `RngExt` API migration across 4 modules.
- All 7 features compile-time gated with `#[cfg(feature)]` -- disable any with `--no-default-features`.

### Fixed

- `--no-default-features` build failure: `add`/`remove` commands gated behind `webui` feature.
- GitHub push protection false positive for Slack token test patterns in firewall redactor tests.

## [2.5.0] - 2026-03-12

### Added

- **Embedded Web UI** (`/ui`): htmx SPA with 5 views (Dashboard, Tools, Servers, Capabilities, Config), hash routing, search, YAML editor with line numbers. Feature-gated behind `webui`.
- **Operator Dashboard** (`/dashboard`): Server-rendered HTML with backend health matrix, cache hit rates, top tools. Auto-refreshes every 5 seconds.
- **Web UI Management API**: Server management, capability management, OpenAPI import via `/ui/api/*` endpoints.
- **WebSocket transport** for MCP backends.
- **Plugin CLI**: `plugin install`, `plugin list`, `plugin search`, `plugin uninstall` with marketplace support.
- **Setup wizard** (`mcp-gateway setup`) with 48-server registry.
- **CLI server management**: `add`/`remove`/`list`/`get` commands (Claude/Codex compatible syntax).
- **Doctor command** (`mcp-gateway doctor`) for configuration diagnostics.
- **MCP protocol version negotiation** for stdio transports.
- Load test suite and deployment documentation.

### Changed

- Agent-scoped tool permissions via OAuth 2.0 JWT identity.
- Cache key propagation for backend tool invocations.
- Engram-inspired O(1) tool registry with prefetching.
- Secret injection proxy with OS keychain integration.
- Durable capability chains with step-level checkpoint/retry.

### Fixed

- FD exhaustion from streaming session leak + unpooled connections.
- Split 12 oversized files under 800 LOC limit.
- All clippy pedantic warnings resolved.

## [2.4.0] - 2026-02-25

### Added

- **FastMCP 3.0 Provider Transforms & Playbook Engine** (#32): Dynamic tool transformation
  engine for FastMCP 3.0-compatible backends. `Provider` trait with `McpProvider`,
  `CapabilityProvider`, and `CompositeProvider` implementations. `TransformChain` with
  namespace, filter, rename, and response transforms.
- **LLM Key Server — OIDC to Scoped API Keys** (#43): Convert OIDC identity tokens to
  short-lived, capability-scoped API keys. `InMemoryTokenStore` with dual DashMap indices
  for O(1) validation and revocation. Background reaper for expired tokens. RFC 8693 token
  exchange endpoint with constant-time admin token comparison.
- **mTLS Authenticated Tool Access** (#51): Certificate-based authorization for tool
  execution. Client certificate verification against configured CAs. Per-capability mTLS
  enforcement with policy engine and cert identity extraction.
- **O(1) Tool Registry Lookup** (#78): `IndexedCapabilities` with `HashMap<String, usize>`
  name index. `get()` and `has_capability()` now O(1). Pre-built MCP Tool cache eliminates
  per-request `to_mcp_tool()` computation. Load dedup reduced from O(n²) to O(n).
- **Query Parameter Auth Injection** (`auth.param`): APIs requiring credentials as query
  parameters (e.g., `?apiKey=...`) now supported natively. No YAML workarounds needed.

### Fixed

- **Static Parameters in GET Requests**: `static_params` defined in capability YAML were
  merged into the substitution context but never appended as actual query parameters.
  Weather, recipe search, and other capabilities now send all configured static params.
- **XML Response Parsing**: Added `quick-xml` for XML-to-JSON conversion. Executor
  auto-detects XML `Content-Type` and parses accordingly. ECB exchange rates (29 EUR
  currency pairs) now working.
- **Stats Endpoint Performance**: `gateway_get_stats` replaced sequential `get_tools().await`
  loop (24 backends × 30s timeout worst case) with non-blocking `cached_tools_count()`.
  Response time reduced from >30s to ~0.1s.
- **Registry Test Assertions**: Updated capability count and metadata assertions to match
  post-dedup state (38 bundled capabilities).
- **Merge Conflict Resolution**: Resolved 6 conflict markers across Cargo.toml, config.rs,
  server.rs, and router.rs from stale stash pop.

### Changed

- **Capability YAML Naming Convention** (CAP-010): All capability YAML files renamed to
  match the `name` field declared in their configuration.
- **Capability Validator**: Support for non-REST services, complex placeholders, and
  runtime-injected auth placeholder whitelisting.

## [2.2.0] - 2026-02-13

### Added

- **Validate CLI** (`mcp-gateway validate`): Lint capability YAMLs against 9 built-in rules.
  SARIF output for CI integration. `--fix` flag auto-corrects common issues.
- **Response Transforms**: Per-capability field projection and PII redaction applied before
  the response reaches the AI client. Configured via `transform` block in capability YAML.
- **Playbooks**: Multi-step tool chains defined in YAML. Executed via the
  `gateway_run_playbook` meta-tool. Steps can reference previous outputs with `$prev`.

## [2.1.0] - 2026-02-13

### Added

- **Response Caching**: Tool responses cached with configurable TTLs.
  Per-capability `cache_ttl` override. Configurable `default_ttl` and `max_entries`.
- **Usage Statistics & Cost Tracking**: Real-time token savings tracking via
  `gateway_get_stats` meta-tool and `mcp-gateway stats` CLI command.
- **Capability Registry**: Install community capabilities with
  `mcp-gateway cap install <name>`. Search, list, and fetch from GitHub.
- **Smart Search Ranking**: `gateway_search_tools` results ranked by usage frequency.
  Persisted across restarts in `~/.mcp-gateway/usage.json`.
- **Keychain Integration**: Store API keys in macOS Keychain or Linux secret-service
  via `{keychain.name}` syntax. Session-cached for performance.
- **42 Starter Capabilities**: 25 zero-config (weather, Wikipedia, geocoding, Hacker News,
  npm/PyPI, country info, public holidays, etc.) and 17 free-tier (Brave Search, stock
  quotes, movies, IP geolocation, recipes, package tracking).
- **OpenAPI Import**: `mcp-gateway cap import spec.yaml` generates capability YAMLs
  from OpenAPI/Swagger specs automatically.
- **Metacognition Verification**: Capability for AI self-verification workflows.
- **Integration Tests**: Full test suite covering all 5 major features.
- **87 Unit Tests**: Comprehensive coverage across the codebase.

### Changed

- **Consolidated capabilities**: Registry and capabilities merged into single
  `capabilities/` directory as source of truth.
- **Large files split**: All source files refactored to 800 LOC or fewer.

### Fixed

- Resolved all 243 clippy pedantic warnings; `#![warn(missing_docs)]` enabled.

## [2.0.0] - 2025-01-25

### Changed

- **BREAKING**: Complete rewrite from Python to Rust
- Now requires Rust 1.85+ (Edition 2024)

### Added

- **Rust Implementation**: Full async/await with tokio runtime
- **MCP Protocol**: 2025-11-25 (latest specification)
- **Authentication**: Bearer token and API key auth with per-client rate limits
  and backend restrictions. Supports `auto`, `env:VAR`, or literal tokens.
- **Streaming / SSE**: Real-time backend notifications via Server-Sent Events.
  Notification multiplexer routes backend events to connected clients.
- **OAuth Support**: Per-backend OAuth configuration with dynamic client registration.
- **Failsafes**:
  - Circuit breaker with configurable thresholds
  - Exponential backoff retry (backoff crate)
  - Rate limiting (governor crate)
  - Concurrency limits per backend
- **Transport Support**:
  - stdio: Subprocess with JSON-RPC over stdin/stdout
  - HTTP: Streamable HTTP POST with session management
  - SSE: Server-Sent Events parsing
- **Architecture**:
  - Axum HTTP server with graceful shutdown
  - DashMap for lock-free concurrent access
  - Health checks and idle backend hibernation
  - Signal handling (SIGINT/SIGTERM)
- **Environment**: `env_files` config field loads `.env` files with `~` expansion
  before variable resolution.
- **Docker Support**: Official container image at `ghcr.io/mikkoparkkola/mcp-gateway`.
- **Homebrew**: `brew install MikkoParkkola/tap/mcp-gateway`.
- **JSON Logging**: `--log-format json` for structured log output.
- **Prometheus Metrics**: Optional `--features metrics` for request count, latency,
  circuit breaker state changes, and rate limiter rejections.

### Removed

- Python implementation (see v1.0.0 for Python version)
- Pydantic configuration (replaced with figment + serde)

## [1.0.0] - 2025-01-24

### Added

- Initial release of MCP Gateway (Python implementation)
- Meta-MCP Mode: 4 meta-tools for dynamic tool discovery
- Transport support: stdio, HTTP, SSE
- Configuration via YAML with Pydantic validation
- systemd/launchd service templates

[3.5.8]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.7...v3.5.8
[3.5.7]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.6...v3.5.7
[3.5.6]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.5...v3.5.6
[3.5.5]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.4...v3.5.5
[3.5.4]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.3...v3.5.4
[3.5.3]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.2...v3.5.3
[3.5.2]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.1...v3.5.2
[3.5.1]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.5.0...v3.5.1
[3.5.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v3.4.0...v3.5.0
[2.10.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.9.1...v2.10.0
[2.9.1]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.9.0...v2.9.1
[2.9.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.8.1...v2.9.0
[2.7.3]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.7.2...v2.7.3
[2.7.2]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.7.1...v2.7.2
[2.7.1]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.7.0...v2.7.1
[2.7.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.2.0...v2.4.0
[2.2.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/MikkoParkkola/mcp-gateway/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/MikkoParkkola/mcp-gateway/releases/tag/v1.0.0
