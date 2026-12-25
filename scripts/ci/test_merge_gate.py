#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""What a pull request runs before the merge, what a push runs after it, and the verdict (merge_gate.py, ci.yml).

The routing rows resolve ci.yml's own conditions with the simulation the other routing tests use, and then feed the
results to the steps that judge them. Run: python3 scripts/ci/test_merge_gate.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import merge_gate as mg  # noqa: E402
from after_merge import FULL  # noqa: E402
from gating_ctx import (  # noqa: E402
    LANE_LABEL, LANE_SKIP, LANE_SKIP_LINE, MERGE_GATE_JOBS, NOT_ON_PRS, RELEASE_PRS, HEAVY_GATE, as_train, ctx, runs,
    simulate,
)
from test_throwaway_routing import RELEASE_LINE, ROOT, evaluate  # noqa: E402

JOBS = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
# The checks main's branch protection requires (read from the API on 2026-12-25), less `build`, which is docker.yml's
# and unchanged. The release line requires none of ci.yml's; both should require `Merge gate`.
MAIN_REQUIRES = {"Tests": "test", "Windows check": "windows-check", "Clippy (pedantic)": "clippy-pedantic",
                 "Helm OCI package/push/pull": "helm-oci-roundtrip", "Helm chart lint + render": "helm-chart-smoke",
                 "Secret-leak lint (CWE-532)": "secret-leak-lint"}
FOLDS = ("test", "windows-check", "clippy-pedantic")
# Pull request only, or a tag's or a dispatch's: a push does not run them. feature-combos.yml covers the first's.
NOT_ON_PUSH = NOT_ON_PRS | LANE_LABEL | RELEASE_PRS | {HEAVY_GATE, "packed-lane"}


def pull(base: str, switch: str = "", docs_only: str = "false", **where: str) -> dict:
    c = as_train(ctx("pull_request", "success", docs_only, switch), **({"head": "feature/x"} | where))
    c["github"]["base_ref"] = base
    return c


def push(branch: str, switch: str = "") -> dict:
    c = ctx("push", "success", "false", switch)
    c["github"]["ref"] = f"refs/heads/{branch}"
    return c


def verdict(c: dict, red: dict[str, str] | None = None, drop: str = "") -> list[str]:
    """merge_gate.py's answer for context `c`, where every job that starts succeeds but those in `red`."""
    started = simulate(JOBS, c)
    results = {j: {"result": (red or {}).get(j, "success") if j in started else "skipped"}
               for j in JOBS["merge-gate"]["needs"] if j != drop}
    g = c["github"]
    return mg.gate(results, g["event_name"], g["base_ref"], g["ref"], c["vars"].get("PACKED_LANE", ""))[1]


class BeforeAMerge(unittest.TestCase):
    def test_the_lane_runs_and_the_full_run_does_not(self) -> None:
        for docs_only in ("false", "true"):
            for where in ({}, {"repo": "someone/fork"}, {"head": "train/20261027-1"}):
                line = simulate(JOBS, pull(RELEASE_LINE, docs_only=docs_only, **where))
                self.assertEqual(line - {"test"}, {"packed-lane", "merge-gate", "clippy-pedantic"}, where)
        self.assertEqual(simulate(JOBS, pull("main")),
                         {"packed-lane", "merge-gate", "scope", *MAIN_REQUIRES.values()})

    def test_never_both_and_never_neither(self) -> None:
        for base in mg.BASES:
            for switch in ("", "off", "on", "record", "enforce"):
                started = simulate(JOBS, pull(base, switch))
                self.assertNotEqual("packed-lane" in started, "test-shards" in started, (base, switch))
                self.assertEqual("packed-lane" in started, mg.lane_decides("pull_request", base, switch))
            self.assertFalse(mg.lane_decides("pull_request", base, "OFF"), "GitHub compares without case")

    def test_another_base_keeps_the_full_run(self) -> None:
        started = simulate(JOBS, pull("chore/v4-reconcile-main"))
        self.assertIn("test-shards", started)
        self.assertNotIn("packed-lane", started)

    def test_every_name_main_requires_reports(self) -> None:
        for shown, job in MAIN_REQUIRES.items():
            self.assertEqual(JOBS[job]["name"], shown)
            for docs_only in ("false", "true"):
                if job.startswith("helm-") and docs_only == "true":
                    continue  # the docs-only rule skips the charts, as before; `Tests` still needs the lane
                self.assertIn(job, simulate(JOBS, pull("main", docs_only=docs_only)), shown)

    def test_a_red_or_missing_lane_never_passes_under_any_name(self) -> None:
        for base in mg.BASES:
            for bad in ("failure", "cancelled", "skipped", ""):
                self.assertTrue(verdict(pull(base), {"packed-lane": bad}), (base, bad))
                # A fold still starts when the lane failed, and its own step then fails.
                for job in FOLDS:
                    if base != "main" and job == "windows-check":
                        continue
                    c = pull(base)
                    c["needs"]["packed-lane"] = {"result": bad, "outputs": {}}
                    c["_status"] = {"cancelled": False, "success": False, "failure": bad == "failure"}
                    self.assertTrue(runs(JOBS[job], c), (job, bad))
                    self.assertEqual(self.fold(job, c, bad), 1, (job, base, bad))
            self.assertTrue(verdict(pull(base), drop="packed-lane"))

    def test_a_green_lane_passes(self) -> None:
        for base in mg.BASES:
            self.assertEqual(verdict(pull(base)), [])
        for job in FOLDS:
            self.assertEqual(self.fold(job, pull("main"), "success"), 0)

    def test_a_red_job_beside_the_lane_is_red(self) -> None:
        self.assertTrue(verdict(pull("main"), {"helm-chart-smoke": "failure"}))

    def fold(self, job: str, c: dict, lane: str) -> int:
        """The exit code of the one judging step of `job` that runs in context `c`."""
        steps = [s for s in JOBS[job]["steps"] if "run" in s and evaluate(str(s.get("if", "true")), c)]
        self.assertEqual(len(steps), 1, job)
        needs = {n: {"result": lane if n == "packed-lane" else "skipped"} for n in JOBS[job]["needs"]}
        env = {**os.environ, "NEEDS": json.dumps(needs), "ROLLUP_EXPECTS": str(steps[0]["env"].get("ROLLUP_EXPECTS", ""))}
        env.pop("GITHUB_STEP_SUMMARY", None)
        return subprocess.run(["bash", "-e", "-c", steps[0]["run"]], cwd=ROOT, env=env, capture_output=True, check=False).returncode


class TheOffSwitch(unittest.TestCase):
    def test_the_full_run_decides_and_the_folds_judge_their_shards(self) -> None:
        for base in mg.BASES:
            self.assertEqual(verdict(pull(base, "off")), [])
            self.assertEqual(verdict(pull(base, "off", "true")), [], "docs-only")
            self.assertTrue(verdict(pull(base, "off"), {"windows-shards": "failure"}))
        for job in FOLDS:
            c = pull("main", "off")
            steps = [s for s in JOBS[job]["steps"] if "run" in s and evaluate(str(s.get("if", "true")), c)]
            self.assertEqual(["check_needs.py" in s["run"] for s in steps], [True], job)

    def test_a_fork_sees_no_variables_and_gets_the_lane(self) -> None:
        # GitHub hands a fork's pull request no repository variables, so every condition reads the switch as unset.
        self.assertIn("packed-lane", simulate(JOBS, pull("main", repo="someone/fork")))


class AfterAMerge(unittest.TestCase):
    def test_a_push_runs_everything(self) -> None:
        for branch in mg.BASES:
            self.assertEqual(set(JOBS) - simulate(JOBS, push(branch)), NOT_ON_PUSH, branch)
            self.assertEqual(verdict(push(branch)), [])

    def test_a_push_is_red_when_any_job_is(self) -> None:
        for job in set(JOBS) - NOT_ON_PUSH - {"merge-gate"}:
            for bad in ("failure", "cancelled"):
                self.assertTrue(verdict(push(RELEASE_LINE), {job: bad}), (job, bad))

    def test_a_tag_and_a_dispatch_can_be_green_and_hold_what_a_release_asks_for(self) -> None:
        # release.yml waits for these names on the tagged commit, from a push or a dispatch.
        names = {str(j.get("name", k)): k for k, j in JOBS.items()} | {"Merge gate": "merge-gate"}
        for event, ref in (("push", "refs/tags/v9.9.9"), ("workflow_dispatch", "refs/heads/main"),
                           ("workflow_dispatch", f"refs/heads/{RELEASE_LINE}")):
            for switch in ("", "off"):
                c = ctx(event, "success", "false", switch)
                c["github"]["ref"] = ref
                self.assertEqual(verdict(c), [], (event, ref, switch))
                self.assertEqual({names[n] for n in FULL["ci.yml"]} - simulate(JOBS, c), set(), (event, ref, switch))

    def test_the_off_switch_brings_back_the_short_push(self) -> None:
        started = simulate(JOBS, push(RELEASE_LINE, "off"))
        self.assertNotIn("test-shards", started)
        self.assertEqual(verdict(push(RELEASE_LINE, "off")), [])
        self.assertIn("test-shards", simulate(JOBS, push("main", "off")))

    def test_the_floor_is_real(self) -> None:
        self.assertEqual(set(mg.PUSH_FLOOR) - simulate(JOBS, push("main")), set())
        for base in mg.BASES:
            self.assertEqual(set(mg.FLOOR) - simulate(JOBS, pull(base, "off", "true")), set())
        everything_skipped = {j: {"result": "skipped"} for j in JOBS["merge-gate"]["needs"]}
        for event, base, switch in (("push", "", ""), ("push", "", "off"), ("pull_request", "main", "off"),
                                    ("pull_request", "main", ""), ("pull_request", "x", "")):
            self.assertTrue(mg.gate(everything_skipped, event, base, "refs/heads/main", switch)[1], (event, base, switch))


class TheGateJob(unittest.TestCase):
    job = JOBS["merge-gate"]

    def test_it_waits_for_every_job(self) -> None:
        self.assertEqual(set(self.job["needs"]), set(JOBS) - NOT_ON_PRS - {"merge-gate"})

    def test_it_always_reports_and_a_skip_never_carries_its_name(self) -> None:
        self.assertIn("always()", self.job["if"])
        self.assertEqual((self.job["name"], self.job["strategy"]["matrix"]), ("${{ matrix.check }}", {"check": ["Merge gate"]}))
        throwaway = pull(RELEASE_LINE, head="throwaway/x")
        self.assertFalse(runs(self.job, dict(throwaway, needs={})))
        cancelled = pull(RELEASE_LINE)
        cancelled["_status"] = {"cancelled": True, "success": False, "failure": False}
        self.assertTrue(runs(self.job, cancelled))

    def test_its_step_passes_what_the_script_reads(self) -> None:
        env = next(s for s in self.job["steps"] if "run" in s)["env"]
        self.assertEqual(env, {"NEEDS": "${{ toJSON(needs) }}", "EVENT": "${{ github.event_name }}",
                               "BASE": "${{ github.base_ref }}", "REF": "${{ github.ref }}", "SWITCH": "${{ vars.PACKED_LANE }}"})
        self.assertEqual(self.job["permissions"], {"contents": "read"})

    def test_every_lane_clause_is_one_of_two(self) -> None:
        # A third spelling could disagree with the others, and a pull request would get both runs or neither.
        for name, job in JOBS.items():
            cond = str(job.get("if", "")).replace(LANE_SKIP, "").replace(LANE_SKIP_LINE, "")
            if name != "packed-lane":
                left = cond.count("PACKED_LANE")
                self.assertEqual(left, cond.count(f"github.ref == 'refs/heads/{RELEASE_LINE}' && vars.PACKED_LANE == 'off'"), name)
        lane = str(JOBS["packed-lane"]["if"])
        self.assertIn(LANE_SKIP[2:-1], lane)

    def test_the_command_line(self) -> None:
        def code(mode: str, **env: str) -> int:
            clean = {k: v for k, v in os.environ.items() if k not in ("GITHUB_STEP_SUMMARY", "EVENT", "NEEDS")}
            return subprocess.run([sys.executable, mg.__file__, mode], env={**clean, **env}, capture_output=True, check=False).returncode
        green = json.dumps({"packed-lane": {"result": "success"}})
        self.assertEqual(code("gate", NEEDS=green, EVENT="pull_request", BASE="main"), 0)
        self.assertEqual(code("gate", NEEDS=green, EVENT="push", REF="refs/heads/main"), 1)
        self.assertEqual(code("gate", NEEDS=green), 1)
        self.assertEqual(code("gate", EVENT="pull_request", BASE="main"), 1)
        self.assertEqual(code("lane", NEEDS=green), 0)
        self.assertEqual(code("lane"), 1)


if __name__ == "__main__":
    assert {"packed-lane", "merge-gate"} == MERGE_GATE_JOBS
    unittest.main()
