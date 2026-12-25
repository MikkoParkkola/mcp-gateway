#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The verdict behind `Merge gate`, the one check name a branch has to require (ci.yml).

    NEEDS='${{ toJSON(needs) }}' merge_gate.py lane    exit 0 only if the packed lane succeeded
    NEEDS=.. EVENT=.. BASE=.. REF=.. SWITCH=.. merge_gate.py gate

`gate` first works out which run decides, from the same facts ci.yml's job conditions use, then judges that run:

  packed lane   a pull request into main or the release line. The lane must have succeeded.
  full run      everything else: every push, and pull requests while the off switch is set. The jobs in the floor
                must have succeeded. A job outside it may be skipped (docs-only rule, labels), never red.

In both, a job that failed or was cancelled is red. A skipped lane, or a skipped floor job, is red too: a job that did
not run is no evidence. So nothing passes because nothing started.
"""
from __future__ import annotations

import json
import os
import sys

LANE = "packed-lane"
RELEASE_LINE = "docs/ranking-1-release-line"
BASES = ("main", RELEASE_LINE)
# Run on every full run, docs-only or not (gating_ctx.py KEPT and INLINE hold them there).
FLOOR = ("check", "check-registry", "check-probes", "test-shards", "test-shards-lib", "windows-shards",
         "windows-lib-shards", "windows-clippy", "package-tests", "release-script-tests", "secret-leak-lint")
# Skipped on a pull request without a label or a train, never on a push.
PUSH_FLOOR = (*FLOOR, "clippy-pedantic", "test", "windows-check", "macos-shards", "macos-check", "kani")
# What a release-line push still runs with the off switch (gating_ctx.py POST_MERGE_SKIPPED is the rest).
OFF_LINE_FLOOR = ("check", "check-registry", "check-probes", "clippy-pedantic", "macos-shards", "macos-check",
                  "package-tests", "release-script-tests", "secret-leak-lint")


def is_off(switch: str) -> bool:
    """As GitHub compares: without regard to case. Unset, or anything but `off`, is on."""
    return switch.lower() == "off"


def lane_decides(event: str, base: str, switch: str) -> bool:
    return event == "pull_request" and base in BASES and not is_off(switch)


def floor(event: str, ref: str, switch: str) -> tuple[str, ...]:
    if event == "pull_request":
        return FLOOR
    if event == "push" and ref == f"refs/heads/{RELEASE_LINE}" and is_off(switch):
        return OFF_LINE_FLOOR
    return PUSH_FLOOR


def must_succeed(needs: dict, jobs: tuple[str, ...]) -> list[str]:
    return [f"{j}: {result(needs, j) or 'not among the jobs this one waits for'}, and it must succeed"
            for j in jobs if result(needs, j) != "success"]


def result(needs: dict, job: str) -> str:
    return str((needs.get(job) or {}).get("result") or "")


def gate(needs: dict, event: str, base: str, ref: str, switch: str) -> tuple[str, list[str]]:
    """Which run decides, and what is wrong with it."""
    lane = lane_decides(event, base, switch)
    want = (LANE,) if lane else floor(event, ref, switch)
    red = [f"{j}: {result(needs, j) or 'no result'}" for j in sorted(needs)
           if j not in want and result(needs, j) not in ("success", "skipped")]
    return "packed lane" if lane else "full run", must_succeed(needs, want) + red


def main(argv: list[str]) -> int:
    if argv[1:] not in (["lane"], ["gate"]):
        print(__doc__, file=sys.stderr)
        return 2
    needs = json.loads(os.environ.get("NEEDS") or "{}")
    if argv[1] == "lane":
        which, problems = "packed lane", must_succeed(needs, (LANE,))
    else:
        # A missing EVENT is a broken step, not a push: fail instead of guessing.
        if not os.environ.get("EVENT"):
            print("::error::EVENT is unset")
            return 1
        which, problems = gate(needs, os.environ["EVENT"], os.environ.get("BASE", ""), os.environ.get("REF", ""),
                               os.environ.get("SWITCH", ""))
    print(f"the {which} decides")
    for p in problems:
        print(f"::error::{which}: {p}")
    text = f"The **{which}** decides here, and it is {'red' if problems else 'green'}.\n"
    if which == "packed lane":
        text += "Windows, macOS, the feature combinations and the charts run after the merge.\n"
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
