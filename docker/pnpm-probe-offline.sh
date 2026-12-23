#!/bin/bash
# Throwaway evidence probe, round 4 (offline part, RUN --network=none): never merged.
set -u
echo "network check (expect failure): $(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ 2>&1)"
mkdir -p /tmp/fresh-home && chown node:node /tmp/fresh-home
for v in 12 11; do
  echo "v${v} offline --version: $(runuser -u node -- env -i PATH="/opt/v${v}/bin:/usr/bin:/bin" HOME=/tmp/fresh-home timeout 60 pnpm --version 2>&1 | tail -2 | tr '\n' ' ')"
done
echo "files under fresh HOME: $(find /tmp/fresh-home | tr '\n' ' ')"
echo "PROBE DONE: failing on purpose so the image build stops here"
exit 1
