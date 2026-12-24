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
    && npm --version >/dev/null

# NodeSource ships whichever npm it bundled that day; the pin makes the tree
# scanned below a version this repo chose. Do not "simplify" it away.
# Every tarball is checked against the sha512 pinned here (the registry's
# `dist.integrity`) before use, so the registry cannot swap the bytes. Compare
# the strings as written: a decoded compare can miss an edit in the last char.
# Past npm itself, npm protects its own vendored tree; the rest are unpacked
# over it, not installed. tar is the exception: npm 12 calls tar 7's stream
# API, and only tar 8 has the fixes for the node-tar CVEs of 2026-12-02. So
# npm's node_modules/tar is docker/tar-adapter, which offers the two calls an
# install makes (tar.x, tar.c) over the pinned tar 8.2.0 in its own
# node_modules; any other tar call throws with its name. That leaves out
# `npm pack`/`publish` listings (tar.t) and node-gyp's header download
# (tar.extract): this image has no compiler, so a native build cannot run here
# anyway. After the patch, the build installs a local tarball made with the
# system tar (through the adapter), and `npm --version` and `npx --version` run.
COPY docker/tar-adapter /tmp/tar-adapter
RUN cd /tmp && mkdir npm-patch && cd npm-patch \
    && pins="npm@12.0.2:sha512-uIXokLlBj6FpNUTQX1PmT5pz7BlIN9QlixX+zdaSNHsd0qUXsbDLr50xzY6Sw7cJVr0uzHKDOle0swmPW/p5Qw== \
brace-expansion@5.0.12:sha512-YovQ3rzhaLMIrDjNDMkNS01tea93qhEhG5xy8f6+R0l+dw3Ki+5sCoIoI942iuLZTHWogWktgwVDhU09iNEimQ== \
http-cache-semantics@4.3.0:sha512-M5t5LlJpS1UHMjvwRQVdFHvPISGeLAxNcrWuJkeGh0KxsqCHZ1O3NXZU/8x7cD0BDcGW8kapxMKTvwlqrNkHkA== \
ip-address@10.3.1:sha512-1e9d3kb97NHJTIJDZW9rKqW2h6+dFa50Dy0fpPSMQp2ADje5gvKsXmdiK6dwY5t76TaTt5+P5N1Y/LoToIxP6g== \
tar@8.2.0:sha512-vxGfN5kBxjZVoLlDE+kbbPdhK1rwJNuY4mnltxJwXEaaxm4lxL6NfAmPdZtfPfSFnzfx61PRypIhthZrjI+U8g== \
undici@6.29.1:sha512-EvRlUt/QqAEvXdQeRMYUfwOQsfzpDztykrG2owGEE/rBOBoYv9uF39ZzsNDh4lTFHhTr2XOZjKkYgueD12ZmGA==" \
    && for pin in ${pins}; do \
         spec="${pin%%:*}"; want="${pin#*:}"; \
         npm pack --silent "${spec}" >/dev/null || exit 1; \
         got="$(node -p "'sha512-' + require('crypto').createHash('sha512').update(require('fs').readFileSync('${spec%@*}-${spec##*@}.tgz')).digest('base64')")" || exit 1; \
         test "${got}" = "${want}" || { echo "npm integrity mismatch: ${spec} is ${got}, pinned ${want}" >&2; exit 1; }; \
       done \
    && npm install -g ./npm-12.0.2.tgz \
    && ver="$(npm --version)" && test "${ver}" = "12.0.2" \
    && for pin in ${pins}; do \
         spec="${pin%%:*}"; name="${spec%@*}"; ver="${spec##*@}"; \
         test "${name}" = npm && continue; \
         dest="/usr/lib/node_modules/npm/node_modules/${name}"; \
         rm -rf "${dest}"; \
         if [ "${name}" = tar ]; then \
           mkdir -p "${dest}/node_modules/tar" && cp /tmp/tar-adapter/index.js /tmp/tar-adapter/package.json "${dest}/" \
           && dest="${dest}/node_modules/tar"; \
         fi; \
         mkdir -p "${dest}"; \
         tar -xzf "${name}-${ver}.tgz" -C "${dest}" --strip-components=1 || exit 1; \
         got="$(node -p "require('${dest}/package.json').version")"; \
         test "${got}" = "${ver}" || { echo "npm patch failed: ${name} is ${got}, wanted ${ver}" >&2; exit 1; }; \
       done \
    && cd / && rm -rf /tmp/npm-patch /tmp/tar-adapter \
    && mkdir -p /tmp/npm-smoke/package && cd /tmp/npm-smoke \
    && printf '%s' '{"name":"smoke","version":"1.0.0"}' > package/package.json \
    && tar -czf smoke-1.0.0.tgz package \
    && mkdir unpack && cd unpack \
    && printf '%s' '{"name":"unpack","version":"1.0.0"}' > package.json \
    && npm install --loglevel=error --no-audit --no-fund ../smoke-1.0.0.tgz \
    && test -f node_modules/smoke/package.json \
    && ver="$(npm --version)" && test "${ver}" = "12.0.2" \
    && npx --version >/dev/null \
    && cd / && rm -rf /tmp/npm-smoke /root/.npm

COPY --from=ghcr.io/astral-sh/uv:0.12.18@sha256:3adc3706091ce7c2fe595e669628caedd6d951551b92b258b7e7dbe06d9440bc /uv /uvx /usr/local/bin/

RUN mkdir -p /home/gateway/.cache/uv /home/gateway/.npm && \
    chown -R gateway:gateway /home/gateway/.cache /home/gateway/.npm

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
