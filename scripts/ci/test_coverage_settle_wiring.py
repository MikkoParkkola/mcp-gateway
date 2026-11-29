#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""S2 (the part that holds whatever settle does when superseded): the Coverage probe's grading roots wait for the
settle job, the rest of the job graph stays as it is, and settle needs the revision's tree only on a release-line
push, so the grade of record over an older revision (which has no line_tip.sh) still runs."""
from __future__ import annotations

from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / ".github" / "workflows" / "coverage-probe.yml"
# The only condition under which settle may touch the revision's tree.
RELEASE_PUSH = "github.event_name == 'push' && github.ref == 'refs/heads/docs/ranking-1-release-line'"
ROOTS = ("linux-plan", "linux-sdk", "windows-grade")


def needs(job: dict) -> set[str]:
    value = job.get("needs", [])
    return {value} if isinstance(value, str) else set(value)


def condition(step: dict) -> str | None:
    value = step.get("if")
    if value is None:
        return None
    text = str(value).strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return " ".join(text.split())


class SettleWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = yaml.safe_load(PROBE.read_text(encoding="utf-8"))["jobs"]

    def settle(self) -> dict:
        self.assertIn("settle", sorted(self.jobs), "the workflow has no settle job")
        return self.jobs["settle"]

    def test_s2_the_three_roots_wait_for_settle(self) -> None:
        for name in ROOTS:
            self.assertIn("settle", needs(self.jobs[name]), f"{name} does not wait for settle")

    def test_s2_only_settle_starts_without_waiting(self) -> None:
        free = sorted(name for name, job in self.jobs.items() if not needs(job))
        self.assertEqual(free, ["settle"], "jobs that start at once")

    def test_s2_the_job_graph_is_exactly_this(self) -> None:
        # A wrong edge fails here too, not only a missing one.
        want = {
            "settle": set(),
            "linux-plan": {"settle"},
            "linux-sdk": {"settle"},
            "windows-grade": {"settle"},
            "linux-part": {"linux-plan"},
            "linux-grade": {"linux-plan", "linux-sdk", "linux-part"},
            "grade": {"linux-grade", "windows-grade"},
        }
        self.assertEqual({name: needs(job) for name, job in self.jobs.items()}, want)

    def test_s2_settle_times_out_at_ten_minutes(self) -> None:
        self.assertEqual(self.settle().get("timeout-minutes"), 10)

    def test_s2_settle_reads_the_tree_only_on_a_release_line_push(self) -> None:
        steps = self.settle().get("steps", [])
        guarded = [s for s in steps if condition(s) == RELEASE_PUSH]
        rest = [s for s in steps if condition(s) != RELEASE_PUSH]
        uses_checkout = [s for s in guarded if str(s.get("uses", "")).startswith("actions/checkout@")]
        runs_helper = [s for s in guarded if "scripts/ci/line_tip.sh" in str(s.get("run", ""))]
        self.assertEqual((len(uses_checkout), len(runs_helper)), (1, 1),
                         "the checkout and the line_tip.sh call must each carry exactly the release-line push condition")
        for step in rest:
            text = f"{step.get('uses', '')} {step.get('run', '')}"
            self.assertNotIn("scripts/", text, f"a step outside the release-line condition reads the tree: {step}")
            self.assertNotIn("uses", step, f"a step outside the release-line condition uses an action: {step}")
        unconditional = [s for s in steps if condition(s) is None]
        self.assertEqual(len(unconditional), 1, "settle needs one unconditional step, so it succeeds on every event")
        self.assertIn("run", unconditional[0], "the unconditional step must be an inline run")


if __name__ == "__main__":
    unittest.main()
