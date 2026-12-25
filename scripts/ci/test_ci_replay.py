#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/ci/ci_replay.py. Run: python3 scripts/ci/test_ci_replay.py"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_replay as replay  # noqa: E402


def stamp(minute: float) -> str:
    return f"2026-12-20T{int(minute // 60):02}:{int(minute % 60):02}:00Z"


def job(name: str, made: float, start: float, end: float, conclusion: str = "success", pool: str = replay.POOL) -> dict:
    return {"name": name, "conclusion": conclusion, "created_at": stamp(made), "started_at": stamp(start),
            "completed_at": stamp(end), "labels": [pool], "runner_id": 7, "run_attempt": 1}


def run(jobs: list[dict], branch: str = "feat/x", conclusion: str = "success") -> dict:
    return {"id": 1, "head_branch": branch, "created_at": stamp(0), "conclusion": conclusion, "run_attempt": 1, "jobs": jobs}


class Time(unittest.TestCase):
    def test_waiting_adds_up_over_the_chain(self) -> None:
        # a: waits 10, runs 5. b needs a: waits 20, runs 7.
        t = replay.tasks(run([job("a", 0, 10, 15), job("b", 15, 35, 42)]))
        self.assertIs(t[1]["after"], t[0])
        self.assertEqual(replay.path_wait(t[1]), 30)

    def test_a_job_that_never_had_a_machine_is_left_out(self) -> None:
        self.assertEqual(replay.tasks(run([{**job("a", 0, 1, 2), "runner_id": 0}])), [])


class Red(unittest.TestCase):
    def test_a_job_that_passed_on_a_second_attempt_is_no_failure(self) -> None:
        jobs = [job("Format", 0, 1, 2, "failure"), job("Format", 5, 6, 7), job("Kani", 0, 1, 2, "failure")]
        self.assertEqual(replay.red_jobs(run(jobs)), {"Kani"})

    def test_a_job_that_only_folds_results_is_no_failure_of_its_own(self) -> None:
        self.assertEqual(replay.red_jobs(run([job("Tests", 0, 1, 2, "failure")])), set())

    def test_every_pack_has_names_a_run_page_shows(self) -> None:
        names = replay.shown_names()
        self.assertIn("Format", names["checks"])
        self.assertIn("Linux shard int-a", names["int-a"])
        self.assertTrue(all(all(n) for n in names.values()))


class Queue(unittest.TestCase):
    def test_one_machine_serves_in_order(self) -> None:
        t = replay.tasks(run([job("a", 0, 0, 10), job("b", 0, 0, 10)]))
        replay.simulate(t, 1)
        self.assertEqual([(x["q_start"] - x["q_made"]) / 60 for x in t], [0, 10])
        replay.simulate(t, 2)
        self.assertEqual([(x["q_start"] - x["q_made"]) / 60 for x in t], [0, 0])

    def test_a_job_joins_the_line_after_the_one_it_needs(self) -> None:
        t = replay.tasks(run([job("a", 0, 10, 15), job("b", 15, 35, 42)]))
        replay.simulate(t, 1)
        self.assertEqual((t[1]["q_end"] - t[0]["q_made"]) / 60, 12)

    def test_another_pool_keeps_its_own_wait(self) -> None:
        t = replay.tasks(run([job("w", 0, 9, 10, pool="windows-2025"), job("a", 0, 3, 10)]))
        replay.simulate(t, 1)
        self.assertEqual([(x["q_start"] - x["q_made"]) / 60 for x in t], [9, 0])


if __name__ == "__main__":
    unittest.main()
