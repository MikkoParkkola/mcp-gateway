# =============================================================================
# MCP Gateway - Multi-stage Docker Build
# =============================================================================
# Build:  docker build --target runtime -t mcp-gateway:latest .
# Run:    docker run -p 127.0.0.1:39400:39400 \
#           -e MCP_GATEWAY_SERVER__ALLOW_UNAUTHENTICATED_NETWORK_BIND=true \
#           -e MCP_GATEWAY_SERVER__CLEARTEXT_HTTP=host_local_publish \
#           -e MCP_GATEWAY_SERVER__HOST=0.0.0.0 \
#           -v ./gateway.yaml:/config.yaml:ro mcp-gateway:latest \
#           --config /config.yaml
#         The container must bind 0.0.0.0 or the published port reaches nothing;
#         publishing to 127.0.0.1 keeps that off-host. See docs/DEPLOYMENT.md.
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Build
# ---------------------------------------------------------------------------
# The compiler CI tests with, exactly (scripts/ci/check_toolchain_pin.py fails on any other tag).
FROM mirror.gcr.io/library/rust:1.99.1-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy manifests first for dependency layer caching.
# A dummy src/main.rs lets `cargo build` download and compile dependencies
# without invalidating the cache when only source code changes.
# Cargo.toml's `build` key names the test-part build script, so it comes with
# the manifests (it reads only an environment variable, nothing else).
COPY Cargo.toml Cargo.lock ./
COPY scripts/dev/test-parts-build.rs ./scripts/dev/test-parts-build.rs
COPY scripts/dev/official-build.rs ./scripts/dev/official-build.rs
COPY crates ./crates
RUN mkdir src && echo 'fn main() {}' > src/main.rs
RUN cargo build --release 2>/dev/null || true
RUN rm -rf src

# Copy real source and build
COPY src ./src
COPY benches ./benches
COPY benchmarks ./benchmarks
COPY capabilities ./capabilities
# "1" only for a tag push (ci.yml docker-build): that image is an official
# release build, whose daily heartbeat reports the version as published; any
# other build reports it with +source.
ARG MCP_GATEWAY_OFFICIAL_RELEASE
RUN touch src/main.rs && MCP_GATEWAY_OFFICIAL_RELEASE="${MCP_GATEWAY_OFFICIAL_RELEASE}" cargo build --release

# ---------------------------------------------------------------------------
# Stage 2: Runtime
# ---------------------------------------------------------------------------
FROM mirror.gcr.io/library/debian:trixie-slim AS runtime

LABEL io.modelcontextprotocol.server.name="io.github.MikkoParkkola/mcp-gateway"

# Debian ships security updates into the apt archives continuously, but the
# `debian:trixie-slim` image they are published against is rebuilt far less
# often. While that base image's digest sits still, this layer's cache key sits
# still with it, so a rebuild restores the upgrade from cache instead of running
# it: the image keeps whatever package versions were current the day the layer
# was first built, and the trivy gate in docker.yml reports CVEs that
# `apt-get upgrade` would already have fixed. Pass a per-build value here to
# move the cache key and force the upgrade to re-run against today's archives.
ARG APT_CACHE_BUST=local

RUN echo "apt cache bust: ${APT_CACHE_BUST}" \
    && apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
    ca-certificates \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. `-m` is load-bearing: without it a system account gets no home
# directory, and the gateway resolves the task store, the skill registry and the
# chain checkpoint store under $HOME. The task store treats an uncreatable parent
# as a fatal configuration error, so an image without this exits 1 on startup
# before it reads any config, whatever the operator mounts.
RUN groupadd -r -g 1001 gateway && \
    useradd -r -u 1001 -g gateway -m -d /home/gateway -s /usr/sbin/nologin gateway

# Copy binary from builder
COPY --from=builder /app/target/release/mcp-gateway /usr/local/bin/mcp-gateway

# License files must travel with the image (mixed, per-file licensing; the
# runnable gateway is PolyForm Noncommercial 1.0.0 — commercial use needs a
# license). Verified in CI by scripts/ci/verify-artifact-licenses.sh.
COPY LICENSE LICENSE-MIT LICENSE-NONCOMMERCIAL LICENSES.md NOTICE.md COMMERCIAL.md /usr/share/doc/mcp-gateway/

# Create directories for config and capabilities (mount points)
RUN mkdir -p /etc/mcp-gateway /capabilities && \
    chown -R gateway:gateway /etc/mcp-gateway /capabilities

USER gateway

# Default port (matches gateway default)
EXPOSE 39400

# Liveness only: /health fails whenever any backend is down, which is not a
# reason to call the container unhealthy. The address, not `localhost`: on a
# 0.0.0.0 bind with no public_url the Host gate admits only numeric hosts.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:39400/livez || exit 1

ENTRYPOINT ["mcp-gateway"]
# The default config is /etc/mcp-gateway/gateway.yaml, a mount point owned by
# the gateway user (uid 1001). A lockfile kept beside it lands there; it
# survives a container restart but is lost when the container is replaced
# unless the directory is mounted, and saving an approval needs uid 1001 to be
# able to write to the mounted directory.
CMD ["--config", "/etc/mcp-gateway/gateway.yaml"]

# ---------------------------------------------------------------------------
# Stage 3: Runtime + stdio backend runtimes (`:latest-full`)
# ---------------------------------------------------------------------------
FROM runtime AS runtime-full

ARG APT_CACHE_BUST=local

USER root

RUN echo "apt cache bust: ${APT_CACHE_BUST}" \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    gnupg \
    openssh-client \
    tini \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key -o /tmp/nodesource.key \
    && gpg --show-keys --with-colons /tmp/nodesource.key | awk -F: \
       '$1 == "pub" { pubs++; want = 1; next } want && $1 == "fpr" { primary = $10 } { want = 0 } END { exit !(pubs == 1 && primary == "6F71F525282841EEDAF851B42F59B5F99B1BE0B4") }' \
    && gpg --dearmor -o /usr/share/keyrings/nodesource.gpg /tmp/nodesource.key \
    && rm -f /tmp/nodesource.key \
    && printf '%s\n' 'Types: deb' 'URIs: https://deb.nodesource.com/node_24.x' 'Suites: nodistro' \
       'Components: main' 'Signed-By: /usr/share/keyrings/nodesource.gpg 6F71F525282841EEDAF851B42F59B5F99B1BE0B4' \
       > /etc/apt/sources.list.d/nodesource.sources \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && node --version | grep -q '^v24\.' \
    && rm -rf /usr/lib/node_modules/npm /usr/lib/node_modules/corepack \
       /usr/bin/npm /usr/bin/npx /usr/bin/corepack \
    && ! command -v npm && ! command -v corepack

# No npm here: it bundles a node-tar with HIGH advisories that only tar 8 fixes,
# and npm cannot run tar 8. `npx` is docker/npx.js, which installs into a
# throwaway pnpm project per start so dependency install scripts run as under npx.
# pnpm 12 is a native program; the `pnpm` wrapper package carries its dist/
# (node-gyp and a tar 8 it builds addons with), and @pnpm/exe.linux-<arch>
# carries the program. Both tarballs are checked against the sha512 pinned here
# (the registry's `dist.integrity`, compared as written) and the program is put
# where the wrapper looks first, so nothing is downloaded at first run.
# The image scan cannot look inside the native program: whoever bumps the
# version checks pnpm's own advisories (github.com/pnpm/pnpm/security) first,
# and the tar code it vendors. At 12.30.1 that is tar-rs 0.4.46 (Cargo.toml
# [patch.crates-io] -> vendor/tar, see vendor/tar/PNPM_PATCH.md), which reads
# entries into the content-addressed store and never unpacks to archive paths.
# No advisory affects 0.4.46: every one in rustsec.org/packages/tar.html and
# github.com/advisories?query=ecosystem:rust+tar covers 0.4.45 or older
# (checked 2026-12-23). node-tar's advisories are another library's.
# On every pnpm bump: recheck the vendored tar version and its advisories (above).
ARG TARGETARCH
RUN case "${TARGETARCH}" in amd64) exe=x64 ;; arm64) exe=arm64 ;; \
      *) echo "no pinned pnpm for TARGETARCH '${TARGETARCH}'" >&2; exit 1 ;; esac \
    && v=12.30.1 \
    && pins="pnpm:sha512-0JdxXTt7A5M0KP4GdNvOvY/rpz0IoF2eAoATiEa0rv7PVti/gJ/KDNfnNi8o4Wy1/dX82e/9W0QmnamJXUrHqQ== \
exe.linux-x64:sha512-WMPwIwsKex7d1yHcJt+cbaDV3cgqG26kVf3+0D4lk0UbjdPwi2OpTh2lj7XaeC9yLvcY4ymwwDaK6P+TLrP5aQ== \
exe.linux-arm64:sha512-3SiAKy6D4+Fs7jy3xNIdL1bt1Ag9DD8K5FGBhEV5ouMZXJ8XBcBEdqZrdypwoU3r58m/nd9qy9pRkaMwnapeRg==" \
    && mkdir /tmp/pnpm-dl && cd /tmp/pnpm-dl \
    && for pin in ${pins}; do \
         name="${pin%%:*}"; want="${pin#*:}"; \
         case "${name}" in pnpm) url="https://registry.npmjs.org/pnpm/-/pnpm-${v}.tgz" ;; \
           "exe.linux-${exe}") url="https://registry.npmjs.org/@pnpm/${name}/-/${name}-${v}.tgz" ;; \
           *) continue ;; esac; \
         curl -fsSL "${url}" -o "${name}.tgz" || exit 1; \
         got="$(node -p "'sha512-' + require('crypto').createHash('sha512').update(require('fs').readFileSync('${name}.tgz')).digest('base64')")" || exit 1; \
         test "${got}" = "${want}" || { echo "pnpm integrity mismatch: ${name}@${v} is ${got}, pinned ${want}" >&2; exit 1; }; \
       done \
    && lib=/usr/local/lib/pnpm && mkdir -p "${lib}/node_modules/@pnpm/exe.linux-${exe}" \
    && tar -xzf pnpm.tgz -C "${lib}" --strip-components=1 \
    && tar -xzf "exe.linux-${exe}.tgz" -C "${lib}/node_modules/@pnpm/exe.linux-${exe}" --strip-components=1 \
    && (cd "${lib}" && node install.js) \
    && cmp "${lib}/pnpm" "${lib}/node_modules/@pnpm/exe.linux-${exe}/pnpm" \
    && ln -s "${lib}/pnpm" /usr/local/bin/pnpm \
    && cd / && rm -rf /tmp/pnpm-dl \
    && test "$(pnpm --version)" = "${v}"

COPY --chmod=0755 docker/npx.js /usr/local/bin/npx

# The shim replaces itself with the program through process.execve (Node 22.15+,
# still marked experimental), which keeps the backend's pid. A Node without it
# fails the build, not a backend.
RUN node -e 'process.exit(typeof process.execve === "function" ? 0 : 1)'

# Proof that pnpm runs with no network: the native program is already in place.
RUN --network=none test "$(HOME=/tmp/offline pnpm --version)" = 12.30.1 && rm -rf /tmp/offline

COPY --from=ghcr.io/astral-sh/uv:0.12.18@sha256:3adc3706091ce7c2fe595e669628caedd6d951551b92b258b7e7dbe06d9440bc /uv /uvx /usr/local/bin/

RUN mkdir -p /home/gateway/.cache/uv /home/gateway/.cache/pnpm /home/gateway/.local/share/pnpm && \
    chown -R gateway:gateway /home/gateway/.cache /home/gateway/.local
USER gateway

COPY --chmod=0755 docker/entrypoint-full.sh /usr/local/bin/entrypoint-full.sh

# Declaring an ENTRYPOINT here resets the CMD inherited from `runtime`, so the
# variant restates it: the image's own invocation passes no arguments, and
# without this the entrypoint execs a gateway with no config that starts and
# then never exits instead of refusing the way the base stage does.
#
# tini is PID 1 and `-g` sends a stop to the entrypoint's whole process group.
# A sourced `.envsh` step's foreground command is in that group, so a stop
# reaches it instead of waiting for it to return; tini also reaps orphans and
# exits with the entrypoint's (later the gateway's) status.
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/entrypoint-full.sh"]
CMD ["--config", "/etc/mcp-gateway/gateway.yaml"]

# The variant's own start period: an EXTRA_APT_PACKAGES install runs before
# the gateway starts, so it gets up to a minute before an unanswered probe
# counts. The default image keeps the 5s inherited from `runtime`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:39400/livez || exit 1
