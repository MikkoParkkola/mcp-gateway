#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Every job that runs the integration tests on Linux uses the completion-shells action before its test step.

tests/completion_shells.rs needs fish and pwsh, and in required mode (every CI job: CI is set) a missing shell fails
its rows. The job runs them when a step calls one of the entry points in RUNNERS. In a matrix job, the action may be
limited to the leg that runs the rows (`if: matrix.<key> == 'int-a'`), and nothing else. A plain `cargo test` over
every target is not looked for: no workflow runs one today.

Usage: check_completion_shell_jobs.py [--self-test]
"""
from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = "./.github/actions/completion-shells"
RUNNERS = re.compile(r"scripts/ci/(shard_tests\.py\s+run\s+linux|lib-parts\.sh\s+(run|cov)|packaged-tests\.sh\s+run)\b")
LEG_ONLY = re.compile(r"^matrix\.\w+ == 'int-a'$")


def check(workflows: Path) -> list[str]:
    problems = []
    for path in sorted(workflows.glob("*.yml")):
        jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
        for name, job in jobs.items():
            steps = job.get("steps") or []
            tests = [i for i, s in enumerate(steps) if RUNNERS.search(str(s.get("run", "")))]
            if not tests:
                continue
            where = f"{path.name} job {name}"
            installs = [i for i, s in enumerate(steps) if s.get("uses") == ACTION]
            if not installs or installs[0] > tests[0]:
                problems.append(f"{where}: runs the integration tests without {ACTION} before them")
                continue
            cond = steps[installs[0]].get("if")
            if cond is not None and not LEG_ONLY.match(str(cond).strip()):
                problems.append(f"{where}: {ACTION} runs under {cond!r}; only a matrix.<key> == 'int-a' limit is allowed")
    return problems


def self_test() -> None:
    real = ROOT / ".github/workflows"
    assert check(real) == [], check(real)
    release = (real / "release.yml").read_text(encoding="utf-8")
    line = f"        uses: {ACTION}\n"
    assert release.count(line) == 1, "release.yml uses the action once, in verify"
    cases = {
        "release.yml without the action": (release.replace(line, "        run: true\n"), "job verify: runs"),
        "the action after the test step": (
            release.replace("      - name: Install fish (completion rows)\n" + line, "")
            .replace("      - name: Verify publish package\n", "      - uses: " + ACTION + "\n      - name: Verify publish package\n"),
            "job verify: runs"),
        "the action under another condition": (
            release.replace(line, "        if: github.event_name == 'push'\n" + line), "only a matrix"),
    }
    for label, (text, want) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "release.yml").write_text(text, encoding="utf-8")
            got = check(Path(tmp))
            assert any(want in p for p in got), (label, got)
    print("check_completion_shell_jobs self-test: ok")


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    problems = check(ROOT / ".github/workflows")
    for p in problems:
        print(f"::error::{p}")
    if not problems:
        print("every job that runs the integration tests installs the completion-row shells first")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
