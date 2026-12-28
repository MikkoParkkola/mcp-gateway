#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Run one cosign check with a limit: 2 minutes a call, three attempts.
#
#   scripts/release/cosign-verify.sh verify|verify-blob ARGS...
#
# A stalled lookup fails in minutes instead of holding the job. verify-blob
# reads the same local file and bundle on every attempt. verify asks the
# registry again for the signatures of the same digest, so a signature that
# becomes visible late can pass; the image it covers cannot change.
# cosign's own error stays on stderr.
set -euo pipefail

verb="${1:-}"
# Checks only: a retried signature would add public log entries.
case "$verb" in verify | verify-blob) shift ;; *) echo "usage: $(basename "$0") verify|verify-blob ARGS..." >&2; exit 2 ;; esac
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
