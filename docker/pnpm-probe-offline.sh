#!/bin/bash
# Throwaway evidence probe, round 2 (offline part, RUN --network=none): never merged.
set -u
say() { printf '\n===== %s\n' "$*"; }
say "network check (expect failure): $(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ 2>&1)"
asnode() { runuser -u node -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/fresh-home "$@"; }
mkdir -p /tmp/fresh-home && chown node:node /tmp/fresh-home
p="$(readlink -f "$(command -v pnpm)")"; case "$p" in /opt/pnpm-native/*) echo "PNPM ON PATH IS THE PINNED NATIVE BINARY: $p" ;; *) echo "WARNING: PNPM ON PATH IS NOT THE PINNED BINARY (fallback): $p" ;; esac
say "pinned binary offline, fresh HOME: $(asnode pnpm --version 2>&1 | tail -3)"
say "dlx of an already-cached package offline"; asnode npm_config_cache=/c1 timeout 60 npx -y cowsay@1.6.0 offline </dev/null 2>&1 | tail -4
say "launcher alone offline, fresh HOME (shows whether it needs a download)"; asnode timeout 60 /opt/pnpm-pristine/pnpm --version </dev/null 2>&1 | tail -5
say "files written under fresh HOME"; find /tmp/fresh-home | head
say "PROBE DONE: failing on purpose so the image build stops here"
exit 1
