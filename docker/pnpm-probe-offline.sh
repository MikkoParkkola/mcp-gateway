#!/bin/bash
# Throwaway evidence probe, round 6 (offline part, RUN --network=none): never merged.
set -u
P=/opt/v12/bin:/usr/local/bin:/usr/bin:/bin
echo "network check (expect failure): $(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ 2>&1)"
mkdir -p /tmp/fresh-home && chown node:node /tmp/fresh-home
echo "v12 offline --version: $(runuser -u node -- env -i PATH=$P HOME=/tmp/fresh-home timeout 60 pnpm --version 2>&1 | tail -2 | tr '\n' ' ')"
for e in "" pnpm_config_offline=true pnpm_config_prefer_offline=true; do
  out="$(cd /tmp && runuser -u node -- env -i PATH=$P HOME=/tmp/fresh-home npm_config_cache=/c/E ${e} timeout 60 npx-e cowsay@1.6.0 offline </dev/null 2>&1)"; x=$?
  echo "[route E warm store offline ${e:-plain}] exit=${x}: $(printf '%s' "$out" | grep -vE '\^__\^|\(oo\)|\(__\)|\|\|' | tail -3 | tr '\n' ' ' | cut -c1-300)"
  out="$(cd /tmp && runuser -u node -- env -i PATH=$P HOME=/tmp/fresh-home npm_config_cache=/c/D ${e} timeout 60 npx -y cowsay@1.6.0 offline </dev/null 2>&1)"; x=$?
  echo "[dlx warm cache offline ${e:-plain}] exit=${x}: $(printf '%s' "$out" | grep -vE '\^__\^|\(oo\)|\(__\)|\|\|' | tail -3 | tr '\n' ' ' | cut -c1-300)"
done
echo "PROBE DONE: failing on purpose so the image build stops here"
exit 1
