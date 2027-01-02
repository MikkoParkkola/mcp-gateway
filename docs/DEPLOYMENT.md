# Production Deployment Guide

For quick-start and development usage, see the [README](../README.md). For every config option with defaults, see [`examples/gateway-full.yaml`](../examples/gateway-full.yaml).

## System Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| **Rust** | 1.95+ (edition 2024) | Latest stable |
| **OS** | Linux (x86_64, aarch64), macOS (ARM64) | Linux for production |
| **Memory** | 64 MB | 256 MB+ (scales with backends) |
| **Disk** | 50 MB (binary + config) | 200 MB (with capabilities) |

The gateway is a single binary with no runtime dependencies beyond libc. Rustls is compiled in. Node.js is only required for stdio backends that use `npx`; the built-in filesystem, memory and sequential-thinking servers (2.0.0) recommend Node.js 24 or later.

## Building from Source

```bash
git clone https://github.com/MikkoParkkola/mcp-gateway
cd mcp-gateway
cargo build --release
# Binary: target/release/mcp-gateway (~7 MB, stripped with LTO)
```

The release profile applies: `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`.

### Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `webui` | Yes | Embedded web dashboard at `/ui` and `/dashboard` |
| `metrics` | Yes | Prometheus metrics endpoint at `/metrics`, behind its own scrape token `server.metrics_token` (see [Prometheus Metrics](#prometheus-metrics)) |

```bash
cargo build --release                          # Default features, including metrics
cargo build --release --no-default-features    # Minimal (no web UI, no metrics)
```

## Single-Node Templates

Reusable templates for Docker Compose, Linux systemd, and macOS launchd live in
[`deploy/single-node`](../deploy/single-node/README.md). They all consume the
same `gateway.yaml` and `capabilities/` directory emitted by
`mcp-gateway init --profile local`.

From a repo checkout, validate the template paths and native start behavior:

```bash
scripts/dev/service-template-smoke.sh
```

## Docker Deployment

```bash
mcp-gateway init --profile local
docker build --target runtime -t mcp-gateway:latest .
# Linux bind mounts: prepare a dedicated owner-only copy for container UID 1001.
install -m 600 gateway.yaml gateway.container.yaml
# init stored the admin token on this host and wrote a reference to it; the
# container cannot read that path. Point the copy at an environment variable
# and read the token out as docs/QUICKSTART.md ("Read the admin token for a client") shows.
sed -i 's|^\( *bearer_token: *\).*|\1"env:MCP_GATEWAY_TOKEN"|' gateway.container.yaml
export MCP_GATEWAY_TOKEN="$(cat '/absolute/config-dir/secrets/NAME')"
sudo chown 1001:1001 gateway.container.yaml

docker run -d --name mcp-gateway --stop-timeout 31 \
  -p 127.0.0.1:39400:39400 \
  -e MCP_GATEWAY_TOKEN \
  -e MCP_GATEWAY_SERVER__ALLOW_UNAUTHENTICATED_NETWORK_BIND=true \
  -e MCP_GATEWAY_SERVER__CLEARTEXT_HTTP=host_local_publish \
  -e MCP_GATEWAY_SERVER__HOST=0.0.0.0 \
  -v ./gateway.container.yaml:/config.yaml:ro \
  -v ./capabilities:/capabilities:ro \
  -e TAVILY_API_KEY=tvly-xxx \
  mcp-gateway:latest \
  --config /config.yaml --port 39400
```

The container must bind `0.0.0.0` or the published port reaches nothing, and
the config `init` writes keeps `/mcp` public — a pairing the gateway refuses
unless `allow_unauthenticated_network_bind` is set. The boundary is the publish
address: `127.0.0.1:39400` means only this host reaches the port. The same
boundary is why `server.cleartext_http: host_local_publish` is honest: `init`
turns authentication on, and its credential crosses the container's `0.0.0.0`
in plain HTTP, which the gateway otherwise refuses (UPGRADING-4.0 item 38).
Publishing on `0.0.0.0` instead requires configuring authentication and TLS first.

On Linux, the image runs as UID/GID 1001. Bind-mount an owner-only deployment
copy that this identity can read; do not change ownership on your working
config or make a credential-bearing config world-readable. The same
requirement applies to the Compose example below: create its `gateway.yaml`
deployment copy with `install -m 600 <working-config> gateway.yaml && sudo chown
1001:1001 gateway.yaml`. Docker Desktop handles bind-mount identity differently
on macOS and Windows.

### Docker Compose

```yaml
services:
  mcp-gateway:
    # `:latest-full` instead if any backend is declared `npx`/`uvx` — those
    # spawn a runtime this tag does not carry. See below.
    image: ghcr.io/mikkoparkkola/mcp-gateway:latest
    restart: unless-stopped
    stop_grace_period: 31s  # see Stop grace below
    command: ["--config", "/config.yaml", "--port", "39400"]
    ports: ["127.0.0.1:39400:39400"]
    volumes:
      - ./gateway.yaml:/config.yaml:ro
      - ./capabilities:/capabilities:ro
    environment:
      MCP_GATEWAY_SERVER__HOST: "0.0.0.0"
      MCP_GATEWAY_LOG_LEVEL: info
      MCP_GATEWAY_LOG_FORMAT: json
      MCP_GATEWAY_SERVER__ALLOW_UNAUTHENTICATED_NETWORK_BIND: "true"
      MCP_GATEWAY_SERVER__CLEARTEXT_HTTP: host_local_publish
    healthcheck:
      test: ["CMD", "wget", "--spider", "-q", "http://127.0.0.1:39400/livez"]
      interval: 30s
      timeout: 5s
      retries: 3
    deploy:
      resources:
        limits: { memory: 512M, cpus: "1.0" }
```

Stdio backends spawn child processes. If those backends use `npx` or `uvx`,
either use the `-full` image variant or run them as HTTP sidecar containers.

The default image is the gateway binary and libc. The `-full` variant adds the
runtimes a stdio backend shells out to — Node.js 24, `uv`, `git` and
`openssh-client` (for `git+https://` and `git+ssh://` package specs). It also
leaves `curl` behind, which the builds above it use, and picks up `python3` as
a hard dependency of the NodeSource package; neither is there to be spawned.
`pnpm`, `yarn` and `bunx` are not installed. A backend that needs one of them —
or a deployment that needs a package the image has no reason to carry, such as
`iproute2` to route a backend's egress through a tunnel — has two ways to get it
without forking the image.

**Declare the packages.** `EXTRA_APT_PACKAGES` names apt packages the entrypoint
installs before the gateway starts:

```bash
docker run --user root --stop-timeout 31 -e EXTRA_APT_PACKAGES="iproute2 net-tools" \
  ghcr.io/mikkoparkkola/mcp-gateway:latest-full
```

Installing needs root, so the container runs as root and the entrypoint drops to
the gateway user before exec'ing it. Run as the image's own user, it says on
stderr that the packages were not installed and starts without them. The install is non-interactive and bounded at five minutes, and an
update or install that fails, or that outlives the bound, stops the container
instead of starting without the packages it was told to carry. The variable takes
package names only, optionally pinned (`name=version`). A word that starts with `-`
is an apt option and is refused, as is a word that ends in `-`: `apt-get install`
reads `name-` as "remove name", so a list could otherwise uninstall a package and
still start the container.

That couples startup to the apt mirror and resolves versions at every start, so
a restart can pick up a different build of a package. Name a version
(`EXTRA_APT_PACKAGES="iproute2=6.12.0-1"`) when that matters. Where neither
trade is acceptable — and in every Helm deployment, whose chart runs non-root
with a read-only root filesystem, where this cannot work at all — derive an
image instead: two lines, reproducible, and never running as root.

```dockerfile
FROM ghcr.io/mikkoparkkola/mcp-gateway:latest-full
USER root
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*
USER gateway
```

**Mount the startup steps.** Executable `*.sh` files in `/docker-entrypoint.d`
run, and `*.envsh` files are sourced, in name order, before the gateway starts.
A container that starts as root runs them as root, after the packages are
installed and before it drops to the gateway user, so a step that needs root — a
route, a NAT rule — works; a container run as the image's user runs them as that
user. A file that is not executable is skipped with a message rather than
half-run, and a step that fails stops the container. A step that changes routes
or NAT rules also needs `--cap-add=NET_ADMIN`; root alone does not grant it. Both
follow the convention nginx and postgres ship:

```bash
docker run --user root --stop-timeout 31 -e EXTRA_APT_PACKAGES="iproute2" \
  -v ./startup:/docker-entrypoint.d:ro \
  ghcr.io/mikkoparkkola/mcp-gateway:latest-full
```

Mount the directory read-only and own it as root: its steps run with the
privileges the container started with, so write access to it is write access to
root's next startup step.

A sourced `.envsh` runs in the entrypoint's shell immediately before the gateway
is exec'd, so a variable it exports is part of the environment the gateway
inherits, and one it only assigns is not. One exception: in a container started
as root the gateway is exec'd with `HOME=/home/gateway`, so an exported `HOME`
does not reach it. It is a startup step, not a configuration channel; the
gateway's own settings belong in `-e` or the config file.

**Stopping during startup.** The `-full` image runs `tini -g` as PID 1 in front
of the entrypoint, so `docker stop` sends `SIGTERM` to every process in the
entrypoint's process group: the install, a `*.sh` step, and the command a sourced
`.envsh` step is running. The container then stops at once with exit status 143.
A step that ignores or traps `SIGTERM` and is still running when Docker's stop
timeout (`--stop-timeout`, 10 s by default) runs out is ended with a `SIGKILL`
(exit status 137).
Once the gateway is running, tini passes the stop to it, and the gateway
coordinates its backends' shutdown; each stdio backend runs in its own process
group, so tini does not signal it directly. The default image is unchanged: the gateway itself is PID 1.

The `-full` health check allows 60 s before an unanswered probe counts. An
install that takes longer can still finish (it is bounded at 300 s), but the
container reads as unhealthy meanwhile; raise the start period with
`--health-start-period` when a deployment's packages take that long.

```bash
docker pull ghcr.io/mikkoparkkola/mcp-gateway:latest-full
```

Node 24 rather than Debian's packaged 20.19.2, because the floors stdio
backends declare sit above it — `@sentry/mcp-server` wants `>=22.13`,
`outline-mcp-server` wants `>=24`, and 20.x is past end of life — and npm only
warns (`EBADENGINE`) when a floor is not met, so the mismatch surfaces as a
backend that fails at spawn rather than at install.

`git+ssh://` package specs need more than the client: mount the key and a
`known_hosts`, or set `GIT_SSH_COMMAND` in that backend's `env:` to name the
key and disable host-key checking. A spawned backend inherits only `PATH`,
`HOME` and `TMPDIR` from the gateway, so `SSH_AUTH_SOCK` never reaches it —
an agent-held key will not be used.

The variant exists because nothing else keeps that toolchain in step with the
gateway: a hand-written layer is fixed at the moment someone wrote it, and
nothing tells them when it has fallen behind the image it fronts. The release
publishes `latest-full`, `<version>-full` and `<major>.<minor>-full`, each
naming the same commit as the tag it mirrors, and `sha-<commit>-full` — the
provenance tag its manifest list is composed under, the same one the default
image carries, which is what lets the list be signed before any release name
exists. As on the default image, `latest-full` and `<major>.<minor>-full` move
only for a stable release. A push to a branch builds, scans and smoke-tests the
variant but publishes nothing for it: there is no `<branch>-full`, and
`--target runtime-full` builds the variant from any commit in one command. It
costs nothing if you carry no such backend; the default tag is smaller.

### Container Verification

Use the same doctor command for local and container deployments:

```bash
mcp-gateway doctor --config gateway.yaml --format json
curl -sf http://localhost:39400/readyz > /dev/null
scripts/dev/docker-smoke.sh  # repo checkout: container health + routed tool call
scripts/dev/usability-smoke.sh  # repo checkout: no prompts + safe export + routed tool call
scripts/dev/service-template-smoke.sh  # repo checkout: service template paths + native start smoke
```

**Network use.** Doctor warns when a stdio backend pins a registry npm package
to a version npm marks deprecated. That lookup is on by default: it sends only
package names from the gateway's own registry to registry.npmjs.org (never
backend names, versions or settings), and npm sees this host's IP address.
Skip it with `--no-registry-check` or `security.posture: hardened`; a failed lookup prints nothing and never
fails doctor. This skips the gateway's own npm registry lookup; it does not stop npx or other servers started by --start-stdio from contacting npm, so air-gapped hosts should not use --start-stdio.
The lookup uses only the proxy named by `HTTPS_PROXY` or `ALL_PROXY` (either case; an
`http`/`https` proxy without credentials, honouring `NO_PROXY`), never an OS proxy setting,
and trusts only the bundled Mozilla root certificates, never the system store. With no
proxy variable set it connects directly. Behind a TLS-inspecting proxy, or a proxy setting
that is unusable or unreadable, it makes no request and prints nothing.

Client configs are still generated on the host, not inside the container:

```bash
mcp-gateway setup export --target all --dry-run --config gateway.yaml
mcp-gateway setup export --target all --config gateway.yaml
```

Applied exports print any backup file and a rollback command. Use that rollback command before deleting or hand-editing a generated client config.

## Stop grace

On SIGTERM the gateway stops in order. It refuses new connections, lets open
requests finish, saves its state, closes each stdio backend's stdin and stops
it, then flushes its log. The whole stop is bounded by the gateway's stop
timeout, counted from the signal: 30 s by default (an HTTP gateway refuses one
below 13 s). Whatever sends the signal must wait at least that timeout + 1 s
before its SIGKILL. A kill that lands sooner cuts the saves or the backend stop
short.

The timeout covers the process's own exit too. A stop that still has work
running when its time is up (a write stuck on a stalled disk, a log that cannot
drain) exits with status 75 instead of 0, at most half a second after the
timeout, so the + 1 s grace is never what ends it. A service manager that
restarts on failure treats 75 as one.

Every template in this repository gives the gateway 31 s:

| Runner | Its own default | Setting | Where it is set here |
|---|---|---|---|
| `docker run` | 10 s | `--stop-timeout 31` | every `docker run` example in these docs |
| Docker Compose | 10 s | `stop_grace_period: 31s` | deploy/single-node/docker-compose.yaml, the example above |
| systemd | 90 s | `TimeoutStopSec=31s` | deploy/single-node/mcp-gateway.service, the example below |
| launchd | 20 s | `ExitTimeOut` 31 | deploy/single-node/com.mikkoparkkola.mcp-gateway.plist |
| Kubernetes | 30 s | `terminationGracePeriodSeconds: 31` | the Helm chart, deploy/kubernetes/enterprise-alpha/base/deployment.yaml |

The systemd unit also sets `KillMode=mixed`. With the default, `control-group`,
systemd sends SIGTERM to every process in the unit at once, so the stdio
backends are signalled before the gateway can close their stdin and stop them
in order. With `mixed` only the gateway gets the SIGTERM; at the timeout systemd
still sends SIGKILL to every process left in the unit.

If your configuration raises the gateway's stop timeout (UPGRADING-4.0 item 88),
raise the grace with it. The Helm chart does this itself from the config it
renders. A config file you mount, or an environment file the unit reads, is out
of the templates' sight: set the grace by hand.

## Replica Count and per-process state

**Run one replica unless `server.modern_protocol` is off and neither the key server
nor managed accounts is enabled.** Several kinds of state live in one process's
memory or on its own disk. The gateway cannot see how many replicas run, so the
count is a declaration, `server.replicas` (default 1), which the Helm chart writes
from `replicaCount`. Above 1, the gateway refuses to start, and the chart refuses to
render, when any feature marked "refuses" below is on (UPGRADING-4.0 item 37).

**Without the chart, declare the count yourself.** A hand-written Deployment,
compose file or systemd fleet that runs more than one process must set
`server.replicas` to the number it runs. The default of 1 is a declaration made on
your behalf, not a detection, so a multi-process deployment that leaves it at 1 is
never refused.


| State | Where it lives | Above one replica |
|---|---|---|
| Key-server tokens and revocations | `InMemoryTokenStore`, one process | **Refuses** when `key_server.enabled`: a token minted on one replica is a 401 on another, and a revoke reaches one |
| Managed accounts custody | `accounts.deployment: single_process`, one process's store and keys | **Refuses** when `accounts.enabled` |
| Task records (tasks extension) | Each pod's task store, under the `state` volume | **Refuses** while `server.modern_protocol` is on (the default), the only path that reaches it: a task created on one pod is not found on another |
| Continuations (retries) | Per-process key material and ledger | Degrades: a retry succeeds only on the replica that minted it |
| Admin email lookup page tokens | The same continuation keyring and ledger, one process | Needs no limit of its own: the lookup exists only with the key server, which already refuses more than one replica. A restart ends every outstanding token: the next page answers `the page token is not valid; run the lookup again`, so run the lookup again. A page response lost on the wire has already spent its token: run the lookup again. Spent tokens share the continuation ledger's 65,536-entry capacity, which refuses rather than evicts when full: a lookup holds at most about 50 entries (ten a minute, five minutes each), under 0.1% of it |
| MCP sessions, elicitations | One process | Degrades: a follow-up routed elsewhere does not find them |
| Rate-limit buckets, idempotency admission | One process | Degrades: limits and de-duplication apply per replica |
| Admitted signing nonces | One process's memory | Degrades: a replayed nonce is refused only by the replica that admitted it. A restart forgets them all |
| Record key (MIK-8697) | Each pod's `<data dir>/record-principal.key`, created on first start | Degrades: one credential's records carry a different `who.principal` and `credential:rp:` value on each pod. Set `security.record_principal_key` from one shared secret only if you need them to match. Event subscription handles derive from the key; the events store records it in `record-key.id` and, if it changes, adopts the new key at startup with one warning (every handle changes). Back the key up with the data directory |
| Cost-governance spend | Each process's `costs.json` in its data directory, saved every 5 minutes and on graceful shutdown (for stdio, when the client closes stdin), reloaded at start | Degrades: each replica counts its own spend, so a daily budget applies per replica |
| Spend history | Each process's `spend-history.json`, written in the same save as its `costs.json` and read back at start | Degrades: a replica's cost charts show only what that replica served |

While any of the three is on, the modern protocol included, the chart renders the
Deployment with `strategy: Recreate`, because a rolling update runs the old and new
pod side by side, each with its own store. An upgrade then has a short outage. With
the modern protocol off and neither feature on, the chart keeps `RollingUpdate`.
The enterprise-alpha manifest uses `Recreate` for the same reason.

`kubectl scale` and a HorizontalPodAutoscaler change the pod count without touching
`server.replicas`, so neither check sees them. Don't scale this way. In the
enterprise-alpha manifests, `spec.replicas` in `base/deployment.yaml` and
`server.replicas` in `base/configmap.yaml` must be changed together; a test checks
they agree.

To stop scaling at the cluster, an admission rule can deny it. This Kyverno policy is
an **example**, not shipped or tested here; adapt the selector to your release:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: mcp-gateway-single-replica
spec:
  validationFailureAction: Enforce
  rules:
    - name: one-replica
      match:
        any:
          - resources:
              kinds: ["Deployment", "Deployment/scale"]
              selector:
                matchLabels:
                  app.kubernetes.io/name: mcp-gateway
      validate:
        message: "mcp-gateway holds per-process state; run one replica (UPGRADING-4.0 item 37)."
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.replicas || `1` }}"
                operator: GreaterThan
                value: 1
    - name: no-hpa
      match:
        any:
          - resources:
              kinds: ["HorizontalPodAutoscaler"]
      validate:
        message: "mcp-gateway holds per-process state; do not autoscale it."
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.scaleTargetRef.name }}"
                operator: Equals
                value: "*mcp-gateway*"
```

The chart and the manifests run the image with a read-only root filesystem. Everything the
gateway writes under `$HOME` (task records, its data directory, the upgrade stamp, npm/uv
caches) goes to a `state` volume at `/var/lib/mcp-gateway`, an `emptyDir` that survives a container
restart and starts empty in a replaced pod. `config.backends` is a map keyed by backend name.

**Continuations with more than one replica.** This applies only with
`server.modern_protocol` on, so today only to a single replica unless you set it off.
MIK-7312 settled the mechanism as per-process key material rather than a shared store:
a continuation opens only on the replica that minted it, no other replica can spend it
a second time, and a restart invalidates every continuation outstanding against the
process it replaced. Do not work around it with a sticky-session load balancer:
continuations are presented by whichever client holds one, they travel in the request
body, and session affinity does not constrain which replica that reaches.

## Kubernetes Enterprise Alpha

The enterprise-alpha Kubernetes package lives in
[`deploy/kubernetes/enterprise-alpha`](../deploy/kubernetes/enterprise-alpha/README.md).
It currently covers CRD shape, Helm-style values, least-privilege base
resources, network policy defaults, HA probes, read-only preflight checks,
local manifest tests, a deterministic reconcile plan, a server-side dry-run
wrapper, a disposable kind smoke fixture, and sensitive-data-free evidence
exports for Kubernetes status, Events, OTel, and SIEM adapters. It also includes
a deterministic controller-manager loop for bounded CI cycles or continuous
operator reconciliation over a reviewed resource stream, plus a gated cluster
apply command plan and opt-in executor for preflight, server-side dry-run,
apply, verification, evidence export, and rollback handles. The package README
documents each command: the reconcile plan, the controller manager, the cluster
apply plan and its executor, the server-side dry-run wrapper and the kind smoke.

Free/core deployment remains Docker, Docker Compose, and single-node service
templates. Kubernetes HA, cluster policy reconciliation, managed rollout,
multi-tenant namespaces, controller-manager operation, gated cluster apply
planning and execution, kind-based cluster validation, and fleet evidence export
adapters are enterprise scope.

## Configuration Loading Order

Config merges from three sources (later overrides earlier):

1. YAML config file (`--config` or `MCP_GATEWAY_CONFIG`)
2. Environment variables (`MCP_GATEWAY_` prefix, `__` for nesting)
3. CLI flags (`--port`, `--log-level`)

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_GATEWAY_CONFIG` | -- | Config file path |
| `MCP_GATEWAY_PORT` | `39400` | Listen port |
| `MCP_GATEWAY_LOG_LEVEL` | `info` | trace/debug/info/warn/error |
| `MCP_GATEWAY_LOG_FORMAT` | `text` | `text` or `json` |
| `SSL_CERT_FILE` | the system's bundle | Absolute path of the PEM file (at most 4 MiB) of certificates a command preview trusts while it downloads a package. It replaces the system's bundle, so behind a proxy that re-signs TLS, name a file that holds the proxy's root as well as the public ones |

Nested values: `MCP_GATEWAY_<SECTION>__<KEY>` sets `<section>.<key>`; for example
`MCP_GATEWAY_SERVER__CLEARTEXT_HTTP=host_local_publish` sets `server.cleartext_http`.

Config values support `${VAR}` and `${VAR:-default}` expansion. In an enabled backend's
`headers` and `env`, and in `capabilities.directories`, a `${VAR}` with no default that is unset
or empty fails the load, and `${VAR:-default}` applies the default to an empty variable too;
write `${VAR:-}` where empty is intended. An `env:` secret that is unset or empty
fails too. Use `env_files:` in config to load `.env` files (supports `~` expansion). A listed
file that does not exist is skipped, and any unresolved-reference error names it.

A **malformed** line in an env file is not skipped: it fails startup, naming the file,
the line number and the category of fault. The offending line is never echoed, because
the offending line is the secret. A `~` in an `env_files` path resolves once, at startup,
against the home directory in force at that moment; each file is applied before the next
is expanded, so a file that sets `HOME` moves where a later `~` points.

A gateway serving HTTP from a config file, whether named with `--config` or
`MCP_GATEWAY_CONFIG` or found by discovery (`gateway.yaml` or `config.yaml` in the working
directory, then `~/.config/mcp-gateway/gateway.yaml`, then `/etc/mcp-gateway/gateway.yaml`), re-reads every env file every 2 seconds
and reloads when its content differs from what is loaded. A stdio gateway watches neither
its config nor its env files; restart it, or call the `gateway_reload_config` meta-tool,
which any gateway that loaded a config file offers. A discovered config keeps the
governance store under `~/.mcp-gateway/control-plane` and does not enable admin config
edits; name the config with `--config` for those. Env files are compared by content rather than
watched, so this also works on NFS and FUSE mounts and through a retargeted link
(`current/.env` after `current` moves to a new release, or an env file that is itself a
symlink). A listed file that was missing is picked up when it appears, including when its
directory appears later. A file that fails to load (malformed, refused mode) leaves the
running values in place and is retried every 2 seconds; its warning is logged at most once
a minute per file unless the error changes. Each tick reads the listed files in order,
each in full, until one differs. A lookup error (a link loop, a directory the gateway
cannot search) is not treated as a missing file: it fails the load and keeps the running
values. After any failed reload, including one started by a config edit, the gateway
retries the reload every 2 seconds until one succeeds, so a valid config edit that failed
alongside a broken env file is applied once the env file is fixed or put back.

Env files supply values to configuration references, and also the attestation signing
key: `GATEWAY_ATTESTATION_SIGNING_KEY`, `GATEWAY_ATTESTATION_KEY_ID` and
`GATEWAY_ATTESTATION_AUDIENCE` are read through the same
overlay under those fixed names, rather than named in a config file through a
`{env.VAR}` reference. Injecting them from the deployment — a systemd unit, a
Kubernetes secret — still works and is still the recommendation for an operational
secret; an env file is now an alternative rather than a value that silently has no
effect.

## TLS / mTLS

The gateway includes a built-in certificate manager:

```bash
# Generate root CA
mcp-gateway tls init-ca --cn "MCP Gateway Root CA" --output /etc/mcp-gateway/tls

# Issue server certificate
mcp-gateway tls issue-server \
  --ca-cert /etc/mcp-gateway/tls/ca.crt --ca-key /etc/mcp-gateway/tls/ca.key \
  --cn gateway.company.com --san-dns "gateway.company.com,localhost,127.0.0.1,::1" \
  --output /etc/mcp-gateway/tls

# Issue client certificate (for mTLS)
mcp-gateway tls issue-client \
  --ca-cert /etc/mcp-gateway/tls/ca.crt --ca-key /etc/mcp-gateway/tls/ca.key \
  --cn "claude-code-agent" --output /etc/mcp-gateway/tls/clients
```

An IP literal passed to `--san-dns` becomes an IP SAN, which is what a client dialling that
address checks. Include `127.0.0.1,::1` when the gateway binds loopback or a wildcard address:
local clients reach it by address, and a wildcard bind without `server.public_url` accepts
only numeric `Host` values, so `localhost` alone is not enough there.

These commands write keys `0600` and certificates `0644`. The gateway refuses a key other
users can read, and a certificate, CA or CRL other users can change. Certificates or a CRL you
bring from elsewhere need the same: `chmod go-w` them (UPGRADING-4.0 item 54).

Enable mTLS in config:

```yaml
mtls:
  enabled: true
  ca_cert: /etc/mcp-gateway/tls/ca.crt
  server_cert: /etc/mcp-gateway/tls/server.crt
  server_key: /etc/mcp-gateway/tls/server.key
  require_client_cert: true
```

A client certificate's identity, for grants and for the firewall's per-caller limits, is its first
SAN URI, else its CN. Issue each workload a SAN URI (for example a SPIFFE ID) where you can: without
one, two certificates with the same CN count as one caller, so identity relies on your CA issuing
unique CNs. A certificate with neither is not an identity for the per-caller limits
(UPGRADING-4.0 item 94).

An open notification stream closes once its client certificate passes `notAfter`, but
revocation is checked only at the TLS handshake: the CRL is read at startup. To end the open
stream of a revoked certificate, restart with the new CRL, or issue short-lived certificates.

### Strict validation and existing certificate generations

Newly generated 4.0 CA certificates include certificate-signing and CRL-signing
key usage; issued server and client certificates include an Authority Key
Identifier matching their issuer. These extensions support strict X.509 clients,
including Python 3.13's default TLS context. Keep certificate and hostname
verification enabled.

An issued certificate also names the one side it is for: `serverAuth` from
`tls issue-server`, `clientAuth` from `tls issue-client`. Use each for that side
only. A certificate issued earlier names no side and keeps working; reissue it
to add one.

Check a new generation before deploying it:

```bash
openssl verify -x509_strict -purpose sslserver \
  -verify_hostname gateway.company.com \
  -CAfile ./tls-next/ca.crt ./tls-next/server.crt
openssl verify -x509_strict -purpose sslclient \
  -CAfile ./tls-next/ca.crt ./tls-next/clients/claude-code-agent.crt
```

Existing gateway-generated CAs may lack key usage, and existing leaves may lack
issuer identifiers. A new leaf alone cannot repair a malformed CA. The gateway
does not replace an existing certificate generation automatically.

For an existing deployment, perform the following rollout during an operator
chosen maintenance window:

1. Retain the old CA, leaf certificates, private keys, configuration and trust
   bundles. Generate the replacement CA/server/client material with the commands
   above in a **new directory**, such as `./tls-next`, rather than in the live
   certificate directory. Protect and store the new CA key offline after issuance.
2. Distribute a trust bundle containing both old and new CA certificates to the
   gateway and clients before switching leaf certificates. Put the old CA first:
   both CAs can have the same name, and with the new one first some clients
   refuse the old server certificate.

   ```bash
   cat /etc/mcp-gateway/tls/ca.crt ./tls-next/ca.crt > bundle.crt
   ```

   The gateway's `mtls.ca_cert` accepts a PEM bundle. Restart it after changing
   its TLS paths or trust bundle, and verify existing clients still authenticate.
3. Switch server and client certificate/key paths to the new generation. Restart
   the gateway and reconnect clients. Verify an actual authenticated MCP
   initialize/tool-list exchange with the new client certificate, as well as
   continued operation of supported existing clients. An old malformed chain
   remains incompatible with strict clients even when both CAs are trusted;
   enable those clients only after the new server chain is active.
4. Rehearse rollback in an isolated deployment: restore the retained old
   certificate/key/configuration paths while keeping overlapping trust, restart,
   and verify the original client **with its old certificate and key**. This
   restores prior compatibility; it does not make the old chain strict-valid.
5. Remove old trust only after every consumer has migrated and the operator has
   ended the rollback window. Retention and key disposal follow your PKI policy.

## Response signing

`security.message_signing` adds an HMAC-SHA256 `_signature` block to results, so a
client holding the shared secret can check that the result came from a holder of
that secret and was not modified after signing. Any holder of the secret can
produce a valid MAC, so keep it to the gateway and the clients that verify.

What is signed:

- Under `security.posture: standard`: successful `gateway_invoke` results on
  `POST /mcp` and on stdio. The client puts its nonce in `arguments.nonce`.
- Under `hardened`, which always turns signing on: every successful `tools/call`
  result whose nonce was admitted, on `POST /mcp`, `POST /mcp/{name}` and stdio. The
  client puts its nonce in `params._meta["io.mcp-gateway/nonce"]`; a `gateway_invoke`
  may use `arguments.nonce` instead, but a call with both is refused `-32602`.
- In both postures a call without a nonce is signed with `"nonce": null`, or refused
  `-32001` when `require_nonce` is true.
- The block is added at delivery, after the response firewall, so it covers the result the
  client receives. Every delivery is signed again, including cache hits and
  idempotent replays, with that request's own `nonce` and timestamp.
- The MAC is HMAC-SHA256, keyed with `shared_secret`, over the RFC 8785 (JCS)
  serialization of this single object:

  ```json
  {"domain": "mcp-gateway-response-v2", "body": <result without _signature>,
   "request_id": {"kind": "string"|"number", "value": "<id as a string>"},
   "alg": "hmac-sha256", "version": 2, "nonce": "<nonce>" | null,
   "ts": <unix seconds>, "key_id": "<key_id>"}
  ```

  The request id must be a string or a signed 64-bit integer. Any other id, `null`
  included, and a `tools/call` with no id are refused `-32600`. Notifications get no
  response, so nothing is signed for them. The `_signature` block carries `alg`,
  `sig` (lowercase hex), `nonce`, `ts`, `key_id` and `version`.
- A result holding an integer beyond ±2^53-1 is refused rather than signed.

A client that verifies must also compare `nonce` and the request id with its own
request. A valid MAC alone does not show that the result answers that request.

What is not signed, in both postures: every JSON-RPC error, every method other than
`tools/call`, and an answer given before the nonce is admitted. Under `standard`,
also every `tools/call` other than `gateway_invoke`: named backend tools called
through the meta surface, Code Mode and playbooks. There, `tools/call` on
`POST /mcp/{name}` is refused with `-32001` ("message signing is enabled; use
gateway_invoke") while signing is on.

Key rotation is sender-side only. The gateway signs with `shared_secret` alone.
`previous_secret` is only checked (at least 32 bytes, not all zero) when the config
loads. It never signs a response and is never used to check a signature; the
gateway does not verify inbound signatures at all. To rotate:

1. Give clients the new key and have them accept a signature from either key,
   matching on `key_id`.
2. Set the new `shared_secret` and a new `key_id`, then restart the gateway.
3. Once no client needs the old key, remove it from the clients.

Every `security.message_signing` field (`enabled`, `shared_secret`,
`previous_secret`, `key_id`, `require_nonce`, and the replay window) needs a restart. A
config reload that changes any of them is refused with
`config reload refused: security.message_signing.<field> requires restart` and
leaves the running config untouched.

## Reverse Proxy

Bind the gateway to `127.0.0.1` (default) and proxy from the public-facing server. SSE streaming requires disabled response buffering.

### Nginx

```nginx
upstream mcp_gateway {
    server 127.0.0.1:39400;
    keepalive 32;
}
server {
    listen 443 ssl http2;
    server_name gateway.example.com;
    ssl_certificate     /etc/ssl/certs/gateway.crt;
    ssl_certificate_key /etc/ssl/private/gateway.key;

    location /mcp {
        proxy_pass http://mcp_gateway;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;          # Required for SSE
        proxy_cache off;
        proxy_set_header Connection "";
        proxy_read_timeout 300s;
    }
    location /health  { proxy_pass http://mcp_gateway; }
    location /livez   { proxy_pass http://mcp_gateway; }
    location /readyz  { proxy_pass http://mcp_gateway; }
    location /ui      { proxy_pass http://mcp_gateway; }
    # /metrics checks its own bearer (server.metrics_token); pass the
    # Authorization header through. The allow-list is defence in depth.
    location /metrics {
        allow 10.0.0.0/8; deny all;
        proxy_pass http://mcp_gateway;
    }
}
```

### Caddy

```
gateway.example.com {
    reverse_proxy 127.0.0.1:39400 {
        flush_interval -1
    }
}
```

Caddy auto-provisions TLS via Let's Encrypt. `flush_interval -1` disables buffering for SSE.

## Systemd Service

```ini
# /etc/systemd/system/mcp-gateway.service
[Unit]
Description=MCP Gateway
Documentation=https://github.com/MikkoParkkola/mcp-gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mcp-gateway
Group=mcp-gateway
WorkingDirectory=/etc/mcp-gateway
# Loopback only, whatever gateway.yaml's server.host says; the env overlay
# overrides the config file.
Environment=MCP_GATEWAY_SERVER__HOST=127.0.0.1
ExecStart=/usr/local/bin/mcp-gateway --config /etc/mcp-gateway/gateway.yaml --port 39400
Restart=on-failure
RestartSec=5s
# The gateway's stop takes at most its stop timeout (30 s by default) from the
# signal; keep this at least that + 1 s (docs/DEPLOYMENT.md, Stop grace).
TimeoutStopSec=31s
# SIGTERM to the gateway only: it closes its stdio backends' stdin and stops them
# in order. The default (control-group) signals every backend at once. At the
# timeout systemd still SIGKILLs every process left in the unit.
KillMode=mixed
Environment=MCP_GATEWAY_LOG_LEVEL=info
Environment=MCP_GATEWAY_LOG_FORMAT=json
EnvironmentFile=-/etc/mcp-gateway/env
# The only folder the service keeps data in: /var/lib/mcp-gateway, also its user's
# home (state in .mcp-gateway there). Its temporary folders are private, not kept.
StateDirectory=mcp-gateway
StateDirectoryMode=0700
# The governance store defaults to a folder beside the config, which is read-only
# here. This overrides control_plane.store_dir in gateway.yaml.
Environment=MCP_GATEWAY_CONTROL_PLANE__STORE_DIR=/var/lib/mcp-gateway/control-plane
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/mcp-gateway
LimitNOFILE=65536
MemoryMax=1G

[Install]
WantedBy=multi-user.target
```

The same unit is in
[`deploy/single-node/mcp-gateway.service`](../deploy/single-node/mcp-gateway.service).
Three of its settings override `gateway.yaml`, so check them before you install the unit:

- **Address:** the gateway answers on this machine only. To listen on a network address, change
  `MCP_GATEWAY_SERVER__HOST`. The same variable in `/etc/mcp-gateway/env` wins over the unit's
  line, so check that file too.
- **Port:** 39400. For another one, change `--port` in `ExecStart`.
- **Governance store:** `/var/lib/mcp-gateway/control-plane`. If you already have a store, keep
  this line and [copy the store there](#data-from-an-earlier-setup). Without the copy, the
  gateway starts with a new, empty store.

If the gateway has run on this machine before, stop it, leave out the last line
(`enable --now`), do [Data from an earlier setup](#data-from-an-earlier-setup), then start it.

```bash
sudo useradd -r -d /var/lib/mcp-gateway -s /usr/sbin/nologin mcp-gateway
sudo cp target/release/mcp-gateway /usr/local/bin/
sudo install -d -m 700 -o mcp-gateway -g mcp-gateway /etc/mcp-gateway /var/lib/mcp-gateway
# As the service user, so that it can read the config and the admin token file.
sudo -H -u mcp-gateway /usr/local/bin/mcp-gateway init --profile local \
  --output /etc/mcp-gateway/gateway.yaml
sudo cp deploy/single-node/mcp-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mcp-gateway
```

Run commands by hand as the service account, not as root.

Commands that change the config, such as `init` and `add`, leave a lock file beside it,
`.gateway.yaml.lock`. You can leave it there. The unit gives the service no write access to
`/etc/mcp-gateway`, and the gateway starts, restarts and reloads with that file in place.

To use a `gateway.yaml` you already have, skip `init` and copy the file with its token file and
`capabilities/`. `init` writes the token's full path into the config, so the copy must name the
new place: see
[Single-Node Deployment Templates](../deploy/single-node/README.md).

The gateway keeps its OAuth tokens, tasks and cost records under the service user's
home folder. Everything else that lasts is read-only to the service, so that home must be
the `StateDirectory`, `/var/lib/mcp-gateway`.

The default `capabilities/` folder is relative to the working directory, so the unit sets
`WorkingDirectory=/etc/mcp-gateway` and the folder goes there.

### Data from an earlier setup

Did you run the gateway with a changed unit, or by hand? Then copy its data before the first
start with this unit, and before you move the user's home.

Stop the old gateway the way you started it: `sudo systemctl stop mcp-gateway`, or end your own
process. It has ended when `pgrep -x mcp-gateway` prints nothing.

The old governance store is in the first of these places that applies:

1. the folder set by `control_plane.store_dir`;
2. beside the config, named after it: `gateway.yaml` gives `gateway-control-plane`;
3. without a config file, `~/.mcp-gateway/control-plane` of the user who ran the gateway.

The commands below use the second place, so put in yours if it differs. The rest is in
`.mcp-gateway` in the home of the user who ran the gateway. A store folder set in
`/etc/mcp-gateway/env` wins over the unit, so remove it there. Leave out the copy of a folder
you don't have:

```bash
sudo install -d -m 700 -o mcp-gateway -g mcp-gateway /var/lib/mcp-gateway
# The governance store, from beside the config.
if sudo test -e /var/lib/mcp-gateway/control-plane; then
  echo "Not copied: /var/lib/mcp-gateway/control-plane already exists"
else
  sudo cp -a /etc/mcp-gateway/gateway-control-plane /var/lib/mcp-gateway/control-plane
fi
# Sign-ins, tasks and cost records, from the service user's old home.
if sudo test -e /var/lib/mcp-gateway/.mcp-gateway; then
  echo "Not copied: /var/lib/mcp-gateway/.mcp-gateway already exists"
else
  sudo cp -a ~mcp-gateway/.mcp-gateway /var/lib/mcp-gateway/.mcp-gateway
fi
sudo chown -R mcp-gateway:mcp-gateway /var/lib/mcp-gateway
```

If a folder already exists on the first run, the new service has already saved data there. Keep
both folders and do not merge them.

If the `mcp-gateway` user existed before, move its home while the service is stopped:

```bash
sudo usermod -d /var/lib/mcp-gateway mcp-gateway
sudo systemctl daemon-reload
```

Then start the service and compare the oldest audit entry in the old store and the new one. The
two lines must be the same:

```bash
sudo systemctl enable --now mcp-gateway
sudo head -q -n 1 /etc/mcp-gateway/gateway-control-plane/audit.jsonl \
  /var/lib/mcp-gateway/control-plane/audit.jsonl
```

## macOS launchd

The launch daemon template is
[`deploy/single-node/com.mikkoparkkola.mcp-gateway.plist`](../deploy/single-node/com.mikkoparkkola.mcp-gateway.plist).
It uses `/usr/local/etc/mcp-gateway/gateway.yaml` and starts from that
directory, so the generated `capabilities/` directory works without editing
the config.

## Client Configuration Safety

`mcp-gateway setup export` is the supported way to write Claude Code, Claude Desktop, Cursor, VS Code Copilot, Windsurf, Cline, and Zed client configs.

```bash
# Preview the exact entry first
mcp-gateway setup export --target all --dry-run --config /etc/mcp-gateway/gateway.yaml

# Apply with backup and post-write verification
mcp-gateway setup export --target all --config /etc/mcp-gateway/gateway.yaml

# Restore one client config from the printed backup path
mcp-gateway setup export --rollback /path/to/client.json.mcp-gateway.bak.123456789
```

The exporter preserves unrelated client settings, creates a sibling backup before updating an existing file, verifies the gateway entry after writing, and prints the rollback command. For managed team deployments, generate and review the client entry once, then distribute it through your MDM, dotfile manager, or configuration-management system instead of asking each user to hand-edit JSON.

## Health Checks

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/livez` | GET | Same as `/health` | 200 while the process serves; never reads backend health. Liveness probes and the image healthcheck |
| `/readyz` | GET | Same as `/health` | 200 once config is loaded, the listener is up and the startup capability scan has finished; never reads backend health. 503 `capabilities loading` during the scan (UPGRADING-4.0 item 65), and 503 while the audit log cannot append (auth on; it retries one bounded probe append per request, item 43). Readiness, startup probes and the compose healthcheck |
| `/health` | GET | No (public by default) | 503 `degraded` while a backend is down or the startup capability scan is running. Redacted backend health by default; authenticated admin callers also see backend status, circuit breaker state, and runtime profile lifecycle state |
| `/ui/api/status` | GET | Redacted unless admin | JSON API for dashboards; counts only without an admin credential |

Circuit breaker states: `Closed` (healthy), `Open` (failing), `HalfOpen` (testing recovery).

```bash
# Load balancer probe (/health would pull the gateway for one backend down)
curl -sf http://127.0.0.1:39400/readyz > /dev/null
# Alert on broken backends
curl -s http://localhost:39400/health | jq '.backends | to_entries[] | select(.value.circuit_state != "closed")'
```

## Monitoring and Observability

### Structured Logging

JSON logs for aggregation (ELK, Loki, Datadog):

```bash
MCP_GATEWAY_LOG_FORMAT=json MCP_GATEWAY_LOG_LEVEL=info mcp-gateway --config gateway.yaml
```

Includes: timestamp, level, span context, backend name, request ID, latency, circuit breaker transitions.

### Prometheus Metrics

Included in a default build. `/metrics` answers only the scrape token in
`server.metrics_token`, a literal or `env:VAR`:

```yaml
server:
  metrics_token: env:MCP_GATEWAY_METRICS_TOKEN
```

Anything else gets 401 with `WWW-Authenticate: Bearer`, **the admin bearer
included**, and the scrape token opens nothing but `/metrics`. Unset, or an
`env:` variable that is missing or empty, means no token: the gateway still
starts, logs a WARN naming the field and the variable, and `/metrics` answers
401 to everyone. The token sits under `server`, so it survives a deployment
with no `auth` section.

Prometheus sends it natively:

```yaml
scrape_configs:
  - job_name: mcp-gateway
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/mcp-gateway-metrics-token
    static_configs:
      - targets: ["mcp-gateway:39400"]
```

Use a **dedicated** job like this one. Do not put the token into a generic
annotation-driven `kubernetes-pods` job: that job would send it to every
annotated pod in the cluster. The Helm chart advertises `/metrics` (the
`prometheus.io/*` annotations) only when `metrics.existingSecret` names the
Secret holding the token, and `metrics.serviceMonitor.enabled` renders a
prometheus-operator ServiceMonitor that sends it through `bearerTokenSecret`.

- `mcp_backend_requests_total` -- requests per backend
- `mcp_backend_request_duration_seconds` -- backend latency histogram
- `mcp_backend_circuit_state` -- circuit breaker state per backend
- `mcp_backend_rate_limited_total` -- per backend, requests and notifications refused by
  the gateway's own `failsafe.rate_limit` before dispatch. Breaker refusals are not
  counted, and neither are a backend's own 429s, which are
  `mcp_backend_requests_total{status="rate_limited"}`. At most one series per configured
  backend; a backend's series appears on its first refusal, so an absent series means zero.
- `mcp_circuit_breaker_opened_total` -- breaker trips
- `mcp_input_schema_events_total` -- undeclared-argument-key check (R2) events by
  `kind`, a fixed label, never a tool or key name:
  - check outcomes: `input_schema_refused_unavailable`, `input_schema_refused_truncated`,
    `input_schema_refused_absent` (refused under `closed`), and `input_schema_unknown`,
    `input_schema_truncated_forward`, `input_schema_absent_forward` (forwarded under
    `standard`); `input_schema_fetch_skipped_a3` when a shared catalogue is not listed for a
    credentialed caller;
  - catalogue fills (one per `tools/list` drain, whatever started it): `input_schema_fetched`,
    `input_schema_fetch_failed`, `input_schema_fill_cancelled` (the caller disconnected),
    `input_schema_fill_cooldown` (refused inside the 10 s window after a failure);
  - `input_schema_fill_refused` with `reason="circuit"` or `reason="rate"`: the slot's breaker
    or its `failsafe.rate_limit` refused a cold call's list. These are fill-origin refusals;
    a limiter refusal here is also counted in `mcp_backend_rate_limited_total`.
- `mcp_tool_invocations_total`, `mcp_tool_invocation_duration_seconds` -- per-tool calls and latency
- `mcp_cache_hits_total` -- response cache hits
- `mcp_jsonrpc_requests_total` -- JSON-RPC requests by method
- `mcp_backend_idle_stop_close_failures` -- per backend, counts backends stopped
  for idleness that did not shut down cleanly (see below)
- `mcp_backend_pool_slots` -- per backend, live pool slots: the shared slot plus one per
  caller of a backend with `identity_propagation`. At most 65 (see below)
- `mcp_backend_identity_slots_refused_total` -- per backend and `limit` (`backend` or
  `principal`), callers refused a new slot (see below)
- `mcp_message_signing_nonce_entries` -- live signing nonces held for replay
  protection, as one aggregate number with no labels (see below)
- `mcp_message_signing_nonce_rejections_total` -- refused nonce admissions,
  labelled only by `reason` (see below)

#### Alerting on a backend that would not stop

`stop_when_idle_for` stops a backend the gateway started once it goes unused. If
that shutdown fails or runs past its budget, the gateway gives up on the close so
the sweep keeps running, and increments `mcp_backend_idle_stop_close_failures`.
The child process may still be alive. Nothing else reports this, so an
unmonitored gateway leaks one process per occurrence and the first symptom is
memory pressure on the host, days later.

```yaml
# prometheus rules
- alert: McpBackendIdleStopCloseFailures
  expr: |
    increase(mcp_backend_idle_stop_close_failures[15m]) > 0
    or (mcp_backend_idle_stop_close_failures
        unless max_over_time(mcp_backend_idle_stop_close_failures[5m] offset 15m)) > 0
  labels: { severity: warning }
  annotations:
    summary: "Backend {{ $labels.backend }} did not stop cleanly when idle"
```

Every occurrence is worth knowing about, because each one may be a process that
outlives the gateway's tracking and never comes back on its own. So the
threshold is zero rather than a rate, and there is no `for` clause: the
expression stays true for the whole 15-minute window after a single increment,
so `for` would delay the notification without ever suppressing an isolated
failure. That includes the first failure. The counter is created there, already
at 1, and `increase` alone reads 0 for a series with no earlier sample, so the
`unless ... offset` branch fires for a series new in the window. That branch
takes `max_over_time` over 5 minutes at the offset rather than one sample, so a
single missed scrape a window back does not make an old series look new and fire
again. That needs a successful scrape somewhere in those 5 minutes: at a scrape
interval of 2.5 minutes or less, one missed scrape still leaves one. Warning rather than page — the damage is one leaked process, not an outage.

When it fires: check for an orphaned child process of the gateway
(`pgrep -P $(pgrep -f mcp-gateway)`) and kill what the gateway no longer tracks.
Then look at that backend's shutdown path — a server ignoring SIGTERM is the
usual cause. Setting a longer `stop_when_idle_for` does not help; removing the
setting for that backend stops the leak at the cost of keeping it resident.

#### Alerting on caller slots

A backend with `identity_propagation` gives each caller its own connection, a pool
slot. It admits at most 64 caller slots, and one caller at most 8; past either
limit a new caller is refused, never served on the shared connection. Both limits
are fixed in 4.0. `mcp_backend_pool_slots` counts the shared slot as well, so it
peaks at 65. Idle slots are reclaimed after 5 minutes, and the gauge drops with them.

```yaml
# prometheus rules
- alert: McpBackendCallerSlotsNearCap
  expr: mcp_backend_pool_slots >= 53
  for: 10m
  labels: { severity: warning }
  annotations:
    summary: "Backend {{ $labels.backend }} holds {{ $value }} of its 65 pool slots"
- alert: McpBackendCallerSlotsRefused
  # The series appears at its first refusal, already at 1, so `increase` alone
  # would read 0 for it; the `unless ... offset` branch catches a series new in
  # the window, and `> 0` keeps a series that exists at 0 quiet.
  expr: |
    increase(mcp_backend_identity_slots_refused_total[15m]) > 0
    or (mcp_backend_identity_slots_refused_total
        unless max_over_time(mcp_backend_identity_slots_refused_total[5m] offset 15m)) > 0
  labels: { severity: warning }
  annotations:
    summary: "Backend {{ $labels.backend }} refused callers at its {{ $labels.limit }} slot limit"
```

53 is a recommended starting point, not a fixed rule; tune it to your traffic. It is
the shared slot plus 52 caller slots, about 80% of the caller ceiling, held for
10 minutes: longer than the 5-minute reclaim, so a burst that drains on its own does
not fire. A refusal fires at once, because each one is a caller that got no
service. With `limit="principal"` and auth off, every caller shares one budget
of 8; turning auth on gives each user their own (`docs/UPGRADING-4.0.md`). With
`limit="backend"`, the backend has more distinct callers than 4.0 admits.

#### Signing nonce telemetry and capacity alerting

Message signing rejects a replayed nonce by remembering every nonce it has
admitted inside the replay window, in the memory of one gateway process. A restart
or a second replica does not know them, so there a nonce used before is admitted
again. That store is bounded, so it reports two things and deliberately nothing else.

`mcp_message_signing_nonce_entries` is the number of nonces currently held: one
aggregate gauge with **no labels**, because occupancy is a property of the store
rather than of any caller. It is written while the store's own lock is held, on
every path that can change it -- admission, the reclamation an admission
performs, and expiry cleanup. What that buys is publication order: because each
count is published under the same lock that produced it, an older operation can
never overwrite a newer one's value, so the last published number is the newest
one. It does not make a scrape atomic with the store -- a scrape reads whatever
was published most recently, and the store may have moved on since.

`mcp_message_signing_nonce_rejections_total` counts refused admissions and
carries exactly one label, `reason`, drawn from a closed set:

| `reason` | meaning |
|---|---|
| `replay` | the nonce was already admitted inside the replay window |
| `invalid` | a nonce was supplied but is unusable: `null`, not a string, empty, or longer than 256 UTF-8 bytes; under `hardened`, also two nonces on one `gateway_invoke` |
| `principal_capacity` | one quota bucket reached its own limit |
| `global_capacity` | the store as a whole reached its limit |

A *missing* nonce is not an `invalid` one and is never counted here. Depending on
configuration it is either permitted or refused by the existing
nonce-required error, neither of which is a malformed value.

A quota bucket is an opaque identity the gateway derives from an already
validated credential; several callers can legitimately share one, as the
dashboard and anonymous buckets do, so `principal_capacity` means "this bucket is
full", not necessarily "one client is full".

No nonce, credential, digest, identity, session, request ID or key ever appears
as a label or a value on either series. A scrape endpoint is read by more systems
than a log is, and a label is the easiest place to leak an identifier the rest of
the gateway keeps opaque.

Two rules ship in
[`deploy/prometheus/mcp-gateway-alerts.yml`](../deploy/prometheus/mcp-gateway-alerts.yml),
with their expectations in
[`deploy/prometheus/mcp-gateway-alerts-test.yml`](../deploy/prometheus/mcp-gateway-alerts-test.yml):

```yaml
# prometheus rules
- alert: McpSigningNonceCapacity
  expr: mcp_message_signing_nonce_entries > 80000
  for: 5m
  labels: { severity: warning, category: security }
  annotations:
    summary: "Signing nonce store is above its capacity watermark"

- alert: McpSigningNonceCapacityRefusal
  expr: >-
    sum(increase(mcp_message_signing_nonce_rejections_total{reason=~"principal_capacity|global_capacity"}[5m]))
    > 0
    or sum(mcp_message_signing_nonce_rejections_total{reason=~"principal_capacity|global_capacity"}
    unless max_over_time(mcp_message_signing_nonce_rejections_total{reason=~"principal_capacity|global_capacity"}[5m] offset 5m))
    > 0
  labels: { severity: warning, category: security }
  annotations:
    summary: "Signing nonce admissions are being refused for capacity"
```

The two differ in kind on purpose. Occupancy near the bound is a trend, so it
needs `for: 5m` -- a store briefly high is normal, a store parked there is not. A
capacity refusal is the store declining to take on more while keeping every
entry it already holds, so replay protection is preserved rather than given up;
what it signals is that legitimate traffic is now being turned away, which is
worth knowing at once. That rule therefore has no `for` clause and fires as soon
as the increase is visible, including the first refusal of a reason: that series
is created at 1, so the `unless ... offset` branch catches what `increase` alone
reads as 0. The `sum` collapses
both capacity reasons into a single series, so one condition pages once instead of
once per reason and the alert carries no `reason` label of its own; increments are
non-negative, so the sum is positive exactly when at least one capacity reason
increased. `replay` and `invalid` refusals are the store working as designed and
never page, however many of them there are.

When either fires: look at occupancy against expiry first -- a store that climbs
and never falls points at cleanup, not at load. Then look at the client side, at
retry storms and at nonce churn. The bounds are compiled-in defaults -- 100,000
entries globally and 10,000 per quota bucket -- not settings exposed in signing
configuration, so the useful comparison is how far real traffic sits from those
numbers. Moving them is a reviewed code change with a memory cost, not a knob to
turn during an incident.

Do not evict live entries to clear the alert, and do not turn nonce checking off
to silence it: both trade a warning for an open replay window, which is the
condition the store exists to prevent.

Alert routing -- which receiver these reach, and who is woken -- is deployment
configuration and is not covered by the shipped rules or their tests.

### Live Statistics / Web Dashboard

```bash
mcp-gateway stats --gateway http://127.0.0.1:39400
```

Built-in dashboards: `/ui` (tool list, health, read-only control plane, config) and `/dashboard` (health matrix, cache rates, top tools), which is admin-only — see [Opening the dashboard](#opening-the-dashboard). Auto-refresh every 5s.

## Authentication for Production

Deploying for more than one person? Start with the
[team deployment guide](TEAM_DEPLOYMENT.md); it links back to the sections below.

**The gateway refuses to start when its tools can be called without a
credential and it can be reached from off this machine.** The refusal happens
before a listener is opened, because any caller who reaches such a gateway can
invoke every configured backend with the gateway's own credentials.

Both halves have to be true for it to fire:

**Reachable** — either of:

- a bind other than loopback; the default `127.0.0.1` is not one
- a `server.public_url` naming a non-loopback host, because a tunnel or proxy
  reaches the gateway by that name

**AND tools open** — either of:

- `auth.enabled = false`, where every path is open regardless of any list
- an `auth.public_paths` entry covering `/mcp`. Entries match by prefix, so
  `""`, `/`, `/m` and `/mcp` all count; `/health` and `/metrics` do not

Both columns, not one. The pairing that surprises people is a wide bind with
the `init` config's public `/mcp` — authentication is on, and the tools are
still open.

`auth.enabled = true` on its own is therefore not enough: authentication with
`/mcp` left public is a gateway that reads as protected and serves every backend
to whoever reaches it. The message names whichever half fired and the fix for
that one.

For networked deployments:

```yaml
server:
  host: "0.0.0.0"
auth:
  enabled: true
  bearer_token: "env:MCP_GATEWAY_TOKEN"
  public_paths: ["/health"]
security:
  transparency_log:          # required with auth on (UPGRADING-4.0 item 43)
    enabled: true
    path: "/var/lib/mcp-gateway/audit/transparency.jsonl"
```

One gateway process writes an audit log path. A second one on the same path is refused at
startup, after waiting up to 10 seconds for a
restarting predecessor to exit. Replicas must not share a log path: give each replica its own
volume, or put the pod name in the path. Keep the log on a local filesystem or one with working
file locks (UPGRADING-4.0 item 49).

`env:VAR_NAME` references for auth, agent auth, and key-server admin secrets must be present at startup; missing secret variables fail configuration validation.

### API keys

Each `auth.api_keys[]` entry names a client and holds the **sha256 digest** of its key, never
the key itself:

| Field | Meaning |
|---|---|
| `name` | Required, unique, unpadded. The key's identity-grant subject (`api_key:<name>`) |
| `key_sha256` | `sha256:` followed by 64 lowercase hex characters, or `env:VAR` whose value has that form |
| `expires_at` | Optional RFC 3339 instant. After it the key is refused with 401; startup only warns |
| `backends` | Backends the key reaches. `["*"]` is all; empty or absent is none |
| `allowed_tools` / `denied_tools` | Optional glob allowlist and blocklist |
| `rate_limit` | Requests per minute; 0 is unlimited |
| `admin` | Admin UI and management tools |
| `principal` | Written when the key is rotated: the key's identity, 12 lowercase hex characters. Absent: derived from `key_sha256` |
| `previous_key_sha256` | Written when the key is rotated: the digest before the last rotation, accepted until `previous_expires_at` |
| `previous_expires_at` | Written when the key is rotated: RFC 3339 end of the grace. `previous_key_sha256` without it is refused at load |

```bash
printf %s "$KEY" | mcp-gateway hash-key                       # prints sha256:<hex>
printf %s "$KEY" | mcp-gateway hash-key --verify sha256:<hex>  # exit 0 match, 1 mismatch, 2 malformed
```

Use a long random key, for example `openssl rand -base64 32`. The digest is an unsalted
sha256, so a short or guessable key can be recovered from a leaked config by offline
guessing; a 32-byte random key cannot.

#### Rotating a key without a gap

A key you have never rotated needs none of the three rotation fields. To replace its secret while
the agent that holds it is updated:

1. Hash the new key and put its digest in `key_sha256`.
2. Move the old digest to `previous_key_sha256`, and set `previous_expires_at` to the moment the
   old secret must stop working, for example 15 minutes ahead.
3. Set `principal` to the first 12 hex characters of the old digest (after `sha256:`). The key
   keeps its sessions, grants and tasks under that identity; without it they would belong to the
   new digest's identity instead. On a key rotated before, keep the `principal` it already has.

Both secrets work until `previous_expires_at`, then only the new one. For a leaked key, skip
step 2: the old secret stops working as soon as the change applies. Rotation fields apply on
restart. Load refuses a `principal` another credential already resolves to, and any two equal
digests among all keys and the bearer token.

`hash-key` reads the key from stdin (at most 64 KiB), strips one trailing newline, and reads no config. It
refuses a new key under 20 bytes (exit 2); `--verify` still checks a shorter key chosen before 4.0. A
plaintext API key in `auth.api_keys`, or an `env:` variable that holds a key rather than a digest, fails the
load with an error that names the entry or variable but never the value. See
[UPGRADING-4.0.md](UPGRADING-4.0.md) item 41.

A gateway whose tools already require a native credential is not refused, even
with `auth.enabled = false`: mTLS with `require_client_cert`, mTLS with a
non-empty policy — which denies any call arriving without a verified identity —
and `agent_auth` each mean the tool surface admits nobody without one. The
refusal asks whether the tools can be invoked without a credential, not whether
one particular setting is on.

`scripts/dev/mtls-serve-smoke.sh` starts a real gateway over mTLS and asserts it
stays up; run it after changing anything on the serve path.

If authentication terminates in front of the gateway — a sidecar, a service
mesh, or a reverse proxy that authenticates before forwarding — the gateway
itself may serve unauthenticated on a network address:

```yaml
server:
  host: "0.0.0.0"
  allow_unauthenticated_network_bind: true
```

This is logged at WARN on every start while it remains set. Set it only when
that fronting layer exists; without one it restores the exposure the refusal
prevents.

Config files are written with mode `0600` on Unix, including the temporary file
used during the write, since a config can hold a bearer token or API keys. An
existing config with wider permissions is reported at startup and is tightened
by the next write that replaces it.

### Browser access to the gateway port

A loopback bind stops remote callers. It does not stop a web page: a site the
operator visits can rebind a hostname to `127.0.0.1`, and a cross-origin POST
reaches a JSON endpoint without a preflight. The gateway therefore refuses a
request whose `Origin`, `Host` or HTTP/2 `:authority` does not name it, and refuses any request a
browser marks `Sec-Fetch-Site: cross-site` or `same-site`.

A request with no `Origin` is allowed, because a non-browser MCP client never
sends one. That is what keeps command-line clients, Prometheus scrapes of
`/metrics` (which carry their scrape token), and health probes working unchanged.

The allow list is the loopback spellings of the bind address **at the bind
port**, the configured bind address itself, and the `server.public_url` origin,
which is re-read on every request so a config reload takes effect at once. A
page served from `http://localhost:3000` is refused: being local does not make
it trusted.

There is deliberately no setting for allowing extra browser origins, and the
reason is not the one it looks like. It is tempting to say such a setting would
be inert because the gateway serves no CORS preflight responses — that is
wrong. A form POST is a simple request and skips the preflight entirely, which
is the very shape the origin check exists to refuse. An extra-origin setting
would therefore be a real grant: every page on that origin could drive the
gateway with whatever credentials it holds, and one cross-site scripting flaw
on that origin would inherit them.

Serve the page from the gateway's own origin, or use a non-browser client.

When the bind is not loopback and no `public_url` is set, a `Host` naming a
domain is refused and a numeric address is accepted. Such a gateway answers at
an address it cannot predict, so the name cannot be checked, but rebinding
always needs a hostname while a network client dials an address. Set
`public_url` if clients legitimately reach the gateway by name.

### What triggers a config reload

A gateway serving HTTP from a config file, named or found by discovery, watches
the config file and reloads when it changes (a stdio gateway does not watch
files; see the env-file note above). A config named through symlinks is followed along
its whole link chain, and the chain is re-read on every change in a directory it
runs through:

- a deploy that points the link at a release in another directory is picked up,
  and later writes to the new target reload too;
- a Kubernetes ConfigMap mounted as a directory (`gateway.yaml ->
  ..data/gateway.yaml`, `..data -> ..<timestamp>`) reloads when kubelet swaps
  `..data` to the new generation;
- a release directory link that is the config's own parent directory
  (Capistrano's `--config /srv/app/current/gateway.yaml`, `current ->
  releases/vN`) is followed: retargeting `current`, by rename or by `rm` and
  `ln -s`, reloads the new release, and the reload reads the new release's file;
- a directory the chain no longer runs through stops being watched.

Limits:

- only a directory link that is a file's immediate parent is watched. With the
  config one level further down (`current/conf/gateway.yaml`), retargeting
  `current` is not heard: name the config through a path whose parent is the
  release link, or through a file symlink;
- a directory link higher in the path (`/srv/app` itself a link, macOS `/var`)
  is resolved but not watched;
- renaming a real (not linked) parent directory is not heard;
- a chain longer than 40 links is treated as a loop: the watcher keeps its last
  good watches and logs the error.

If the chain cannot be resolved (a target missing mid-update, at startup or
later), the gateway keeps its last watches, or at startup watches the config's
own directory, and tries again every 2 seconds and on every change until the
chain resolves. It also re-reads the config once as soon as the
watches are in place, so a retarget between loading the config and starting the
watcher is not missed.

### What a config reload applies

Most settings are read once at startup. A reload reports which changed fields
are **not yet applied** and keeps reporting them on every reload until the
process is restarted, rather than saying so once and forgetting.

Enabling `auth.enabled` is the case that matters: it takes effect on restart, so
a reload reports `NOT YET APPLIED, restart required for: auth`. Fields are
treated as restart-required unless proven otherwise, so an occasional needless
restart is possible; being told a security change took effect when it did not
is not. To take a key away, see [Revoking an API key](#revoking-an-api-key).

Applied without a restart: backends, `server.public_url`, and
`control_plane.role_mapping`.

One reload is refused outright rather than applied: one that would leave the
tools reachable without a credential — see the tunnel section below, which is
where this is met in practice.

### Revoking an API key

Remove the key from `auth.api_keys` in the config file, then **restart the
gateway**. A reload alone does not revoke it: `auth` is restart-required, so the
reload reports `restart_required` for `auth` and the running gateway keeps
accepting the key until the restart. After the restart the key is refused on
every route, and any open live stream that used it ends.

To check, send a request with the removed key after the restart and expect a
`401`. See [What a config reload applies](#what-a-config-reload-applies) for the
fields a reload does apply.

### Capabilities that register an address with a third party

A capability that hands a caller-chosen destination to a third party which then
calls it — a webhook registration is the shape — creates persistent state
outside the gateway, addressed by the caller and authorised by the operator's
credential. It needs no readable response to be useful, so the browser and
network gates do not constrain it. Those capabilities require an admin
credential.

The rule is derived from each capability's own definition: it is not read-only,
and it takes a caller-supplied destination — a URL, but also a topic, queue or
channel, since a delivery address need not be a URL. A capability can declare
`metadata.registers_external_callback` explicitly where its shape is not
obvious from the name. With `false`, a tool that only looks like one, such as a
notification that carries a link, needs no admin credential. Posting a URL as data —
archiving a page, attaching a link — is not covered, because nothing calls back
and requiring a credential there would take an ordinary tool away for no gain.
A capability added later inherits the rule rather than needing to be remembered
on a list.

### An existing config written before this release

Config files are created `0600` now, but one written by an earlier version may
still be readable by other local accounts — and it can hold a bearer token or
API keys. On Unix the gateway refuses to load a config or env file that other
users can read or change, and names the fix:

```
Refusing to load config file <path>: mode 0644 lets other users read it, and it
can hold credentials. Fix: chmod 600 <path> ...
```

See UPGRADING-4.0 item 35 for the full rule, including the group-read case.

### Inbound webhooks

Webhook deliveries pass the same Host check as everything else, and a delivery
arriving through a tunnel carries the tunnel's hostname. On a loopback bind that
name is neither loopback nor declared, so it is refused.

Declare the address the provider actually posts to:

```yaml
server:
  public_url: "https://your-tunnel.example.com"
```

The Host check already admits `public_url`, and it is re-read on each request,
so a reload applies it without a restart. Without it the provider sees a `403`
and the gateway logs `Request blocked: Host does not name this gateway`, naming
the hostname it refused.

**Declare authentication in the same breath, and restart.** A `public_url`
naming a tunnel says the gateway is reached from off this machine. Over tools
that need no credential, that is the gateway serving every configured backend
to whoever reaches the tunnel — so the reload is refused. No backend is started
or stopped and no configuration is published:

```
config reload refused: refusing to serve HTTP, reachable at the declared
public_url host your-tunnel.example.com: ...
```

The refusal names two things it did not do — no backend was started or stopped,
and no configuration was published — and claims nothing beyond them. Reading a
config file no longer leaks its `env_files` into the process environment. A
refused reload leaves the environment exactly as the last accepted configuration
left it, so a capability that resolves its credential from an environment
variable still resolves the value it had before the refused edit. Earlier
releases applied env files before validating the file, which made a refused
reload a partial no-op; that is fixed.

Enabling `auth.enabled` in the same edit does not get it through, and that is
deliberate rather than an oversight: authentication is applied at startup, so
until a restart the request path is still running without it while the tunnel
hostname would already be admitted.

**Enabling it is not sufficient either.** A config `init` wrote already has
authentication on and lists `/mcp` under `auth.public_paths`, so its tools need
no credential — and that, plus a declared hostname, is exactly what is refused.
Publishing such a gateway means closing the tool paths and giving clients the
credential, or fronting it with something that authenticates and setting
`server.allow_unauthenticated_network_bind`. The refusal says which of the two
a restart would do with the file in front of it, so follow that rather than
guessing. Set both, then restart — the same start
that applies the authentication is the one that admits the hostname.

**Then say who encrypts it.** With authentication on, the credential reaches
this listener in plain HTTP, and a declared tunnel hostname puts that on the
network. The gateway refuses it unless `mtls` is on or `server.cleartext_http`
names the protection. A tunnel terminates TLS in front of the gateway, so:

```yaml
server:
  public_url: "https://your-tunnel.example.com"
  cleartext_http: tls_terminated_upstream
```

It is logged at WARN on every start. See UPGRADING-4.0 item 38.

### Managing the gateway from your MCP client

`mcp-gateway setup export` writes the gateway entry into each AI client's own
config. Ordinary tools need no credential, so the entry works as written.

Management tools do need one, and the exporter deliberately writes no
credential. Three of the supported clients keep their config inside a working
tree — Cursor, VS Code and Cline — and an exporter that writes a secret into
some destinations and not others gets that decision wrong the first time
somebody exports to all of them at once. It also has to print what it wrote.

So management runs through the dashboard, or through stdio, where the client
spawns the gateway itself and is the operator by construction.

To manage from a proxy-mode client anyway, add the header yourself to a config
that is not in a working tree:

```json
{ "mcpServers": { "gateway": {
    "url": "http://127.0.0.1:39400/mcp",
    "headers": { "Authorization": "Bearer <the admin token value>" }
} } }
```

`gateway.yaml` holds only a reference to the token, never the token. Retrieve the
value as described in [Read the admin token for a client](QUICKSTART.md#read-the-admin-token-for-a-client).

### Opening the dashboard

`mcp-gateway init` generates an admin credential for the install, stores it in the
secret store and writes only a reference into `gateway.yaml`, which is created
readable only by you on Unix (Windows takes the directory's inherited permissions). Tools work without
it; managing the gateway and reading the dashboard need it.

A browser cannot attach an `Authorization` header to a navigation, so `serve`
prints a link — **on a loopback bind only**, and redeemable only from this
machine. That is checked against the connection's own peer address, not against
a header the caller writes: a request forwarded from elsewhere carries whatever
`Host` the proxy chose, and the peer is the socket the kernel accepted.

A reverse proxy running on this same machine connects from loopback too, so a
request carrying a forwarding header (`X-Forwarded-For`, `Forwarded`,
`X-Forwarded-Host`) is refused as well. **Residual, stated rather than implied
away**: a proxy that strips those headers would still be indistinguishable from
a local browser. Treat the printed value as sensitive. A gateway bound to a network address prints none, because a link that
grants an admin session should not travel in a log that leaves the host.

There is therefore no link to use on such a gateway, and a port-forward does not
produce one: the value is never emitted, so nothing arrives to redeem. Manage a
network-bound gateway through `/ui`, which can present the bearer token, or
through the meta-tools with that same credential. `/dashboard` is for the
loopback case.

```
DASHBOARD (opens once, then remembered in this browser):
  http://127.0.0.1:39400/dashboard?bootstrap=...
```

Opening it exchanges a single-use value for a session cookie and redirects to the
web UI's Overview, so nothing stays in the address bar. `/dashboard` is behind
**Live statistics** at the foot of that page. The value in the link is **not** the admin
credential — a query string reaches this gateway's own request log, which
outlives the browser tab. It works once and dies with the process, so a link
left in a shell history is spent.

The cookie carries an opaque handle, never the admin credential: a bearer token
in a cookie is long-lived and recoverable from the wire without TLS, while a
handle means nothing outside the running process and dies with it. It is
`HttpOnly` and `SameSite=Strict`, so script cannot read it and it is never sent
cross-site, and it is marked `Secure` when the listener speaks TLS or
`server.public_url` is HTTPS.

Behind a TLS-terminating proxy (an HTTPS `server.public_url` on a plain-HTTP
listener, the `tls_terminated_upstream` shape), signing in takes two steps,
because the `Secure` cookie belongs to the public origin, not to the loopback
URL. Opening the link at the loopback URL spends it and shows a one-time code.
Type `<public_url>/dashboard/handoff` into the browser and enter the code within
60 seconds: the form posts it on the public origin, which sets the cookie there
and redirects to the Overview. The code works once, never appears in a URL, and
is refused, without being spent, when it is posted anywhere but the public
origin. Keep request bodies for that path out of the proxy's logs.

#### Session limits, logout and signing in again

A session ends after 30 minutes without activity or 8 hours after sign-in,
whichever comes first; the cookie's `Max-Age` matches the 8 hours. The
dashboard's own 5-second refresh is checked but is not activity, so an unattended
tab signs out at the idle limit. These limits are fixed defaults in 4.0; a
hidden setting a 3.x config still carries keeps applying, and
`mcp-gateway doctor` lists it.

**Log out** on `/dashboard` ends the session
on the server as well as in the browser and redirects to `/ui`. It answers `303`
whether or not the session was still live, and it works while the audit log is
unavailable. A logout that ends a session writes one `admin_action` audit record.

To sign in again without a restart:

```bash
read -rs MCP_GATEWAY_TOKEN && export MCP_GATEWAY_TOKEN   # paste the bearer or an admin API key
mcp-gateway dashboard-link
```

It calls `POST /ui/api/dashboard-link`, which replaces any unused link and
returns a new one. The credential is read from the environment, never from an
argument, so it does not appear in the command line other users can list; read
it as above rather than typing it into the command, which would put it in shell
history. Without `--gateway`, the gateway address comes from the config, and a config
that fails to load is an error rather than a guess.

On an mTLS listener, pass a client certificate the listener trusts (from
`mcp-gateway tls issue-client`); `--client-cert` and `--client-key` go together
and also read `MCP_GATEWAY_CLIENT_CERT` and `MCP_GATEWAY_CLIENT_KEY`:

```bash
mcp-gateway dashboard-link --client-cert client.crt --client-key client.key
```

Without `--gateway` or `--ca-cert`, the server certificate must chain to
`mtls.ca_cert`, the only root trusted. With `--gateway`, no config is read: name the server's CA with
`--ca-cert` (or `MCP_GATEWAY_CA_CERT`), which likewise replaces the built-in
roots, or leave it out for a server certificate from a public CA. A config that
requires a client certificate refuses to run without one.

Only the static bearer or an admin API key may mint a link: a dashboard session or an SSO login gets `403`. The new link
keeps every rule above: single use, from this machine only. A gateway bound to a
network address (not loopback, not a wildcard) answers `409` and re-arms nothing,
because a link for that address could never open.

Sessions live in each replica's memory. Serve the dashboard from one replica, or
put it behind sticky sessions.

### Admin requires a credential

With `auth.enabled = false` every caller **over HTTP** is anonymous and holds
**no admin**. A stdio caller is treated as admin: the client spawned the
process, so it already holds whatever the operator holds.

Admin is not the whole story for the destructive tools. `gateway_kill_server`
carries `destructiveHint: true`, and the gateway asks the operator to confirm
such a call before running it. That ask travels over the elicitation channel,
which only the HTTP transport has — stdio speaks to one process over two pipes
and can reach nobody. **A destructive tool called over stdio is therefore
refused**, with `-32001` and a message naming the action; it is not silently
executed and not silently dropped. Earlier revisions ran it. Reach the
management tools over the HTTP listener with a client that answers
`elicitation/create`, or change the backend's configuration directly. Today
`gateway_kill_server` is the only meta-tool carrying the hint, so it is the only
one this gate refuses; the list below is the separate admin control, which a
stdio caller already satisfies.
Ordinary tools work, so a local MCP client needs no configuration. These do not:

- `gateway_kill_server`, `gateway_revive_server`, `gateway_reload_config`,
  `gateway_reload_capabilities` — the four that change the gateway for every
  session — and `gateway_get_stats`, `gateway_webhook_status`, which read every
  caller's traffic. Choosing a routing profile or a discovery state writes only the
  caller's own session, so those stay available without a credential
- `/dashboard` and the management endpoints under `/ui/api/`, which return
  `403`. `/ui/api/status` still answers, with counts rather than backend names

Set `auth.enabled = true` with a bearer token to get them back; that token is
admin. An unauthenticated gateway cannot tell its operator apart from a web page
or from any other process running as the same user, so admin is a grant that
follows a credential.

For multi-client setups with per-client tool scoping, see the [README auth section](../README.md#authentication).

### Capability hot-reload

Capability files are watched and reloaded without a restart. Because file
events can stop arriving silently, the watcher also re-checks the watched
trees every 60 s and reloads when the files drifted with no event. The
interval is the gateway's own; there is no setting for it (MIK-8782).

The watcher warns rather than dying quietly. `shutdown channel Lagged` means
a shutdown send was overwritten and the wait continues; `shutdown channel
closed` means the shutdown sender is gone and the watcher keeps running;
`file event source is gone` means file events stopped and the stale check is
now the only reload path; `no file event arrived` means the stale check found
drift and reloaded; `reload still running` names a reload stuck past 60 s in
its stage, which is reported and never cancelled; `reload incomplete` means
the reload failed or left a directory unloaded and will be retried.

To force a reload, call `gateway_reload_capabilities` with an API key marked
`admin: true`:

```bash
curl -s http://127.0.0.1:39400/mcp \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway_reload_capabilities","arguments":{}}}'
```

`$ADMIN_KEY` is an API key configured with `admin: true`. A non-admin key gets
HTTP 403: the tool is in the admin-only set, so
the router refuses the call before any reload runs.

### Narrowing the meta-tool surface

Admin standing decides which management tools a *caller* sees. `meta_mcp.exposed_meta_tools`
decides which ones the *gateway* offers at all, to anybody:

```yaml
meta_mcp:
  exposed_meta_tools:
    - gateway_list_servers
    - gateway_search_tools
    - gateway_invoke
```

Those are the names of the classic surface. A gateway running Code Mode offers a
different pair, `gateway_search` and `gateway_execute`, and the allow-list filters
that pair by the same rule — so a list naming only classic tools leaves a Code
Mode gateway with no tools at all. Write the list for the surface the gateway
actually serves.

Empty (the default) exposes the full surface, which the gateway itself bands at
9 to 17 tools: the webhook, statistics, cost-report, playbook, profile and
config-reload tools are listed only when the thing they report on is actually
attached, and a webhook endpoint needs an HTTP listener to receive on. Nine is
every gate off; a default HTTP deployment is served 11 and stdio 10, counted for
an admin caller. Listing is disclosure only — a gated tool still dispatches by
name and answers with what to configure. A non-empty list is an allow-list, and it is the same
predicate that answers `tools/list` and admits `tools/call` — a tool withheld
from the catalogue cannot be invoked by name, so this is a control and not a
cosmetic filter. A call to a hidden tool is refused with the same answer a
misspelled tool name gets, so the refusal does not confirm that the tool exists
and was deliberately withheld. Backend tools reached through `gateway_invoke` are outside its
scope; it governs the gateway's own tools only.

Two things worth knowing before you shrink it:

- **Omitting `gateway_invoke` cuts off the route to backend tools that are not
  pinned.** Anything listed in `surfaced_tools` still appears and still answers,
  and Code Mode's `gateway_execute` is its own route; everything reachable only
  by name through `gateway_invoke` becomes uncallable. The gateway warns at
  startup rather than refusing, because a surface built purely from
  `surfaced_tools` is a legitimate deployment.
- **The saving is smaller than the tool count suggests.** The full 17 schemas
  measure about 14K characters, roughly 3.5K tokens; the four routing tools are
  a third of that, so cutting all the way to the minimal example above recovers
  around 2.3K tokens per request that carries the catalogue. Against a 100-tool
  backend estimated at some 15K tokens, the meta-surface was never the expensive
  part. Narrow it to limit what a client can do, not to chase context.

## Backup and Recovery

| Item | Location |
|------|----------|
| Config file | `/etc/mcp-gateway/gateway.yaml` |
| Capabilities | `capabilities/` directory |
| Secrets | `/etc/mcp-gateway/env` |
| TLS certs | `/etc/mcp-gateway/tls/` |

The gateway uses no database. Its state is per process (see "Replica Count and per-process state"): key-server tokens, sessions and continuations are lost on restart, and task records survive only as long as their volume. Cost-governance spend for the current UTC day is reloaded from `costs.json`; spend recorded since the last save (at most 5 minutes) is lost on a crash. A `costs.json` that cannot be read or parsed is logged at WARN and the budgets start at zero. Redeploy the binary with the same config to restore the service. Startup takes ~8ms; backends reconnect automatically; tool caches repopulate on first request.

What to back up, how to restore it and how to rotate keys: [Backup, restore and key rotation](runbooks/backup-restore-and-keys.md).

## Scaling

A single instance handles thousands of RPS with sub-2ms routing overhead. This is sufficient for virtually all use cases.

For horizontal scaling (organizational isolation, not throughput): run separate instances, each with its own config and clients. Instances share nothing, so one logical gateway behind a load balancer is limited by "Replica Count and per-process state". Stdio backends run per-instance; HTTP/SSE backends can be shared across instances.

### Advanced Tuning

```yaml
error_budget:
  threshold: 0.8               # Failure rate that disables a backend
  window_size: 100             # Calls in the sliding window
  window_duration: 5m          # Age at which a call leaves the window
  min_samples: 10              # Calls needed before the budget is judged
  capability:                  # Same knobs, per capability
    threshold: 0.8
    window_size: 50
    window_duration: 5m
    min_samples: 5
    cooldown: 5m               # How long a disabled capability stays off
```

Every `error_budget` key is optional and any key left out keeps the value shown
above. Values are validated at startup and a bad one is refused by name rather
than clamped — `min_samples` above `window_size`, for instance, describes a
budget that can never be evaluated. The section is read when the gateway
starts, so an edit takes effect on restart, not on reload. Rate-limited
responses are excluded from both budgets: a throttled backend is not a failing
one.

Each stdio backend uses 3 file descriptors. Set `LimitNOFILE=65536` in systemd for large deployments.
