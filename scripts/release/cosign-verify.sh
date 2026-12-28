#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Run one cosign check with a limit: 2 minutes a call, three attempts.
#
#   scripts/release/cosign-verify.sh verify|verify-blob ARGS...
#
# A stalled lookup fails in minutes instead of holding the job. Nothing is
# downloaded again between attempts, so a retry cannot turn a refused file or
# digest into a passing one. cosign's own error stays on stderr.
set -euo pipefail

verb="${1:?usage: $(basename "$0") verify|verify-blob ARGS...}"
shift
for attempt in 1 2 3; do
  if cosign "$verb" --timeout 2m "$@" > /dev/null; then
    exit 0
  fi
  echo "cosign-verify: $verb failed (attempt $attempt of 3)" >&2
  if [ "$attempt" -lt 3 ]; then
    sleep 20
  fi
done
exit 1
