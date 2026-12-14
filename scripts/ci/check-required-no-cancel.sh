#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# The repository ruleset requires the check "Public repo hygiene (base checker)" on main and the
# release line. Its workflow must never cancel one of its own runs: two events at one pull request
# head (marking it ready and editing its body) start two runs, a concurrency group cancels one, and
# the ruleset reads that cancelled run under the required name and refuses the merge. Without a
# concurrency group no run is cancelled through that group.
#
# Fails when the parsed workflow declares a concurrency group at the top level or directly under any
# job: even without cancel-in-progress, GitHub cancels a pending run when a newer one joins its group.
# The file is parsed as YAML, so quoted keys and inline mappings count and script text never does.
# A file that cannot be read or parsed fails the check.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORKFLOW="$ROOT/.github/workflows/hygiene-base.yml"

# Prints one line per concurrency declaration in the workflow file $1; exits non-zero when it cannot parse.
offending() {
  python3 - "$1" <<'PY'
import sys
import yaml

with open(sys.argv[1], encoding="utf-8") as f:
    doc = yaml.load(f, Loader=yaml.BaseLoader)  # strings only: job ids `yes` and `on` stay distinct keys
if not isinstance(doc, dict):
    sys.exit(f"{sys.argv[1]}: not a workflow mapping")
if "concurrency" in doc:
    print("top level: concurrency")
jobs = doc.get("jobs")
if not isinstance(jobs, dict):
    sys.exit(f"{sys.argv[1]}: no jobs mapping")
for name, job in jobs.items():
    if isinstance(job, dict) and "concurrency" in job:
        print(f"job {name}: concurrency")
PY
}

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  printf 'on: pull_request_target\nconcurrency:\n  group: g\n  cancel-in-progress: true\njobs: {}\n' >"$tmp/top.yml"
  printf 'on: pull_request_target\nconcurrency:\n  group: g\njobs: {}\n' >"$tmp/no-cancel-key.yml"
  printf 'on: pull_request_target\njobs:\n  j:\n    concurrency: g\n    runs-on: ubuntu-latest\n' >"$tmp/job.yml"
  printf 'on: pull_request_target\njobs:\n  j: {concurrency: g, runs-on: ubuntu-latest}\n' >"$tmp/inline-job.yml"
  printf 'on: pull_request_target\n"concurrency": g\njobs: {}\n' >"$tmp/quoted-key.yml"
  printf 'on: pull_request_target\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          concurrency: is only text here\n          cancel-in-progress: nor is this\n' >"$tmp/clean.yml"
  printf 'on: [\n' >"$tmp/broken.yml"
  # A YAML 1.1 loader reads the job ids yes and on as the same boolean key and keeps only the last.
  printf 'on: pull_request_target\njobs:\n  yes:\n    concurrency: g\n    runs-on: ubuntu-latest\n  on:\n    runs-on: ubuntu-latest\n' >"$tmp/bool-ids.yml"
  # Each standalone assignment fails the self-test (set -e) when the parser rejects a valid fixture.
  for f in top no-cancel-key job inline-job quoted-key bool-ids; do
    out="$(offending "$tmp/$f.yml")"
    if [ -z "$out" ]; then echo "self-test: $f.yml was not caught" >&2; exit 1; fi
  done
  out="$(offending "$tmp/clean.yml")"
  if [ -n "$out" ]; then echo "self-test: clean.yml was flagged" >&2; exit 1; fi
  if offending "$tmp/broken.yml" >/dev/null 2>&1; then echo "self-test: an unparsable file passed" >&2; exit 1; fi
  if offending "$tmp/missing.yml" >/dev/null 2>&1; then echo "self-test: a missing file passed" >&2; exit 1; fi
  echo "self-test: top-level, job-level, inline, quoted-key and no-cancel-in-progress groups are caught; script text passes; unreadable files fail"
  exit 0
fi

bad="$(offending "$WORKFLOW")"
if [ -n "$bad" ]; then
  echo "$WORKFLOW must not declare a concurrency group: a cancelled run of a required check blocks merges." >&2
  printf '%s\n' "$bad" >&2
  exit 1
fi
echo "$WORKFLOW declares no concurrency group: none of its runs is cancelled through one"
