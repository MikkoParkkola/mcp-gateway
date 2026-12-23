#!/bin/bash
# Throwaway evidence probe, round 3 (offline part, RUN --network=none): never merged.
set -u
say() { printf '\n===== %s\n' "$*"; }
say "network check (expect failure): $(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ 2>&1)"
mkdir -p /tmp/fresh-home && chown node:node /tmp/fresh-home
say "product layout offline, fresh HOME: pnpm=$(readlink -f "$(command -v pnpm)") $(file -b "$(readlink -f "$(command -v pnpm)")" | cut -c1-60)"
runuser -u node -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/fresh-home pnpm --version 2>&1 | tail -3
say "files written under fresh HOME"; find /tmp/fresh-home | head
say "PROBE DONE: failing on purpose so the image build stops here"
exit 1
