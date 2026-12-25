#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/ci/packed_lane.py and packed-lane.yml. Run: python3 scripts/ci/test_packed_lane.py"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import packed_lane as lane  # noqa: E402
import shard_tests  # noqa: E402
from gating_ctx import as_train, ctx, runs  # noqa: E402
from test_throwaway_routing import RELEASE_LINE, REPO  # noqa: E402

PARTS = shard_tests.part_count()


class Placement(unittest.TestCase):
    """Every ci.yml job is in a pack or left out by name; each row breaks one thing and must be told so."""

    def setUp(self) -> None:
        self.jobs = lane.jobs()

    def found(self, jobs=None, packs=None, left=None, parts=PARTS) -> str:
        return "\n".join(lane.problems(jobs or self.jobs, packs or lane.PACKS, left or lane.LEFT, parts))

    def test_the_tree_is_clean(self) -> None:
        self.assertEqual(self.found(), "")

    def test_a_new_job_is_not_missed(self) -> None:
        self.assertIn("`brand-new`", self.found({**self.jobs, "brand-new": {"steps": []}}))

    def test_a_removed_job_is_named(self) -> None:
        self.assertIn("no job `fmt`", self.found({k: v for k, v in self.jobs.items() if k != "fmt"}))

    def test_a_job_in_two_packs_is_named(self) -> None:
        self.assertIn("`fmt` is in two packs", self.found(packs={**lane.PACKS, "more": ("fmt",)}))

    def test_a_new_lib_part_is_named(self) -> None:
        self.assertIn(f"declares {PARTS + 1}", self.found(parts=PARTS + 1))

    def test_a_new_shard_is_named(self) -> None:
        jobs = copy.deepcopy(self.jobs)
        jobs["test-shards"]["strategy"]["matrix"]["shard"].append("int-c")
        self.assertIn("['int-c'] in no pack", self.found(jobs))

    def test_an_unknown_action_is_named(self) -> None:
        jobs = copy.deepcopy(self.jobs)
        jobs["fmt"]["steps"].append({"uses": "someone/else@v1"})
        self.assertIn("does not provide `someone/else@v1`", self.found(jobs))

    def test_an_expression_the_lane_cannot_fill_is_named(self) -> None:
        jobs = copy.deepcopy(self.jobs)
        jobs["fmt"]["steps"].append({"run": "echo ${{ secrets.TOKEN }}"})
        self.assertIn("secrets.TOKEN", self.found(jobs))

    def test_other_setup_is_named(self) -> None:
        ours = next(iter(yaml.safe_load(lane.LANE.read_text(encoding="utf-8"))["jobs"].values()))
        job = copy.deepcopy(self.jobs["fmt"])
        self.assertEqual(lane.setup_problems("fmt", job, ours), [])
        next(s for s in job["steps"] if "rust-toolchain" in s.get("uses", ""))["with"] |= {"toolchain": "1.0.0", "targets": "x"}
        text = "\n".join(lane.setup_problems("fmt", {**job, "container": "x"}, ours))
        for part in ("toolchain 1.0.0", "`targets`", "`container:`"):
            self.assertIn(part, text)


class Workflow(unittest.TestCase):
    """packed-lane.yml, which ci.yml calls. When it is called is test_merge_gate.py's."""

    text = lane.LANE.read_text(encoding="utf-8")

    def test_the_tree_is_clean(self) -> None:
        self.assertEqual(lane.lane_problems(self.text), [])
        self.assertEqual(yaml.safe_load(self.text)["permissions"], {"contents": "read"})

    def test_a_pack_that_could_pass_without_running_is_named(self) -> None:
        job = "    runs-on: ubuntu-24.04\n"
        step = "      - name: Run the pack\n"
        for name, text in {
            "a trigger of its own": self.text.replace("  workflow_call:\n", "  workflow_call:\n  pull_request:\n"),
            "a condition on the job": self.text.replace(job, job + "    if: github.event_name == 'push'\n"),
            "an allowance on the job": self.text.replace(job, job + "    continue-on-error: true\n"),
            "a condition on the step": self.text.replace(step, step + "        if: matrix.pack != 'checks'\n"),
            "an allowance on the step": self.text.replace(step, step + "        continue-on-error: true\n"),
            "a pack left out": self.text.replace("lib-5, ", ""),
        }.items():
            with self.subTest(name):
                self.assertNotEqual(text, self.text)
                self.assertNotEqual(lane.lane_problems(text), [])

    def test_no_packed_job_has_a_condition_the_lane_would_override(self) -> None:
        # The lane reads a job's steps, not its `if:`. So a job may be packed only if every pull request runs it.
        jobs = lane.jobs()
        for base in ("main", RELEASE_LINE):
            for repo in (REPO, "someone/fork"):
                c = as_train(ctx("pull_request", "success", "false"), head="feature/x", repo=repo)
                c["github"]["base_ref"] = base
                for name in (n.partition(":")[0] for pack in lane.PACKS.values() for n in pack):
                    if name != "lib-part":
                        self.assertTrue(runs(jobs[name], c), (name, base, repo))


class Running(unittest.TestCase):
    """A small workflow of its own, run through the lane."""

    def run_steps(self, steps: list[dict], name: str = "j", **job) -> tuple[bool, str, str]:
        with tempfile.TemporaryDirectory() as folder:
            temp = Path(folder)
            ci = temp / "ci.yml"
            log = temp / "log"
            ci.write_text(yaml.safe_dump({"env": {"LOG": str(log)}, "jobs": {"j": {"steps": steps, **job}}}), encoding="utf-8")
            log.touch()
            with mock.patch.object(lane, "CI", ci), mock.patch("builtins.print"):
                green, where = lane.run_job(name, temp)
            return green, where, log.read_text(encoding="utf-8")

    def test_steps_run_in_order_and_share_env_and_outputs(self) -> None:
        green, _, log = self.run_steps([
            {"id": "a", "run": 'echo "X=1" >> "$GITHUB_ENV"; echo "out=2" >> "$GITHUB_OUTPUT"'},
            {"run": 'echo "$X ${{ steps.a.outputs.out }} ${{ matrix.shard }}" >> "$LOG"'}],
            "j:int-a", strategy={"matrix": {"shard": ["int-a"]}})
        self.assertTrue(green)
        self.assertEqual(log, "1 2 int-a\n")

    def test_a_red_step_stops_the_job_and_is_named(self) -> None:
        green, where, log = self.run_steps([{"name": "bad", "run": "false\necho no >> $LOG"}, {"run": "echo no >> $LOG"},
                                            {"if": "always()", "run": "echo yes >> $LOG"}])
        self.assertEqual((green, where, log), (False, "bad", "yes\n"))

    def test_a_pipe_fails_only_where_actions_fails_it(self) -> None:
        self.assertTrue(self.run_steps([{"run": "false | true"}])[0])
        self.assertFalse(self.run_steps([{"shell": "bash", "run": "false | true"}])[0])

    def test_continue_on_error(self) -> None:
        self.assertTrue(self.run_steps([{"continue-on-error": True, "run": "false"}])[0])

    def test_a_pack_goes_on_after_a_red_job_and_records_both(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / "r.json"
            answers = {"one": (False, "step"), "two": (True, "")}
            with (mock.patch.dict(lane.PACKS, {"p": ("one", "two")}), mock.patch.dict(os.environ, {"RUNNER_TEMP": folder}),
                  mock.patch.object(lane, "run_job", lambda n, _t: answers[n]), mock.patch.object(lane, "tidy"),
                  mock.patch("builtins.print")):
                os.environ.pop("GITHUB_STEP_SUMMARY", None)
                self.assertEqual(lane.run("p", str(record)), 1)
            got = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual([(j["job"], j["green"]) for j in got["jobs"]], [("one", False), ("two", True)])

    def test_a_lib_part_goes_through_the_guarded_runner(self) -> None:
        seen = []
        with (mock.patch.object(shard_tests, "run_built_parts", lambda o, leg, d: seen.append((o, leg)) or 0),
              mock.patch.object(lane, "sandbox_parts", set), mock.patch.dict(os.environ), mock.patch.dict(shard_tests.PARTS),
              mock.patch.dict(shard_tests.SHARDS["linux"])):
            self.assertEqual(lane.run_lib_part(2, Path("/tmp")), (True, ""))
            self.assertEqual(shard_tests.leg_parts("linux", "part-2"), (2,))
        self.assertEqual(seen, [("linux", "part-2")])


if __name__ == "__main__":
    unittest.main()
