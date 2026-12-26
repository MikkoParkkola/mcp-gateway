#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Offline rows for gate_batch.py: a gate run passes only when every obligation row was judged
exactly once, RED, at its declared line, on one commit. Each refusal has a row of its own."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

import gate_batch as gate  # noqa: E402
import run_mutants as rm  # noqa: E402

BATCH, RUN = "b" * 40, "4242"
GATE_REF = "refs/heads/throwaway/mutants-gate-2612250100"
TRIAL_REF = "refs/heads/throwaway/mutants-gate-trial-7"
IDS = [f"ROW_{n:02d}" for n in range(1, 69)]
WANT = {i: gate.Want(f"checks::kills_{i.lower()}", f"src/checks.rs:{n}") for n, i in enumerate(IDS, 1)}


def red_log(row: str, site: str | None = None, thread: str | None = None) -> str:
    want = WANT.get(row, gate.Want("checks::other", "src/checks.rs:1"))
    return (f"running 1 test\nthread '{thread or want.test}' (71) panicked at {site or want.site}:5:\n"
            "assertion failed\ntest result: FAILED. 0 passed; 1 failed; 0 ignored\n")


class Results:
    """The downloaded artifacts of one gate run, one directory per matrix job and attempt."""

    def __init__(self) -> None:
        self.scratch = tempfile.TemporaryDirectory()
        self.dir = Path(self.scratch.name)

    def job(self, shard: int, rows: dict[str, str], attempt: int = 1, finished: bool = True,
            batch: str = BATCH, run: str = RUN) -> Path:
        """`rows` is id -> result. An unfinished job left only the logs of the rows it ran."""
        out = self.dir / f"gate-s{shard}-a{attempt}"
        (out / "logs").mkdir(parents=True)
        listed = [{"id": i, "result": r, "detail": "x"} for i, r in rows.items()]
        for i in rows:
            (out / "logs" / f"{i}.log").write_text(red_log(i))
        if finished:
            (out / "mutants-linux.json").write_text(json.dumps(
                {"head_sha": "a" * 40, "batch_sha": batch, "run_id": run, "results": listed}))
        return out

    def complete(self, but: int | None = None) -> None:
        """Twelve finished jobs, all RED, without job `but`."""
        for k in range(12):
            if k != but:
                self.job(k, {i: "RED" for i in IDS[k::12]})


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.fresh()

    def fresh(self) -> None:
        """An empty download, so one row can try several runs."""
        self.results = Results()
        self.addCleanup(self.results.scratch.cleanup)

    def found(self) -> str:
        return "\n".join(gate.problems(WANT, self.results.dir, BATCH, RUN))


class Judged(Case):
    def test_all_68_red_once_at_their_lines_is_the_one_pass(self) -> None:
        self.results.complete()
        self.assertEqual(self.found(), "")

    def test_a_job_with_no_results_is_refused_naming_its_rows(self) -> None:
        self.results.complete(but=3)
        for row in IDS[3::12]:
            self.assertIn(f"{row}: no finished result", self.found())

    def test_nothing_downloaded_is_refused(self) -> None:
        self.assertEqual(self.found().count("no finished result"), 68)

    def test_a_row_missing_from_a_finished_job_is_refused(self) -> None:
        self.results.complete(but=0)
        self.results.job(0, {i: "RED" for i in IDS[12::12]})
        self.assertEqual(self.found(), "ROW_01: no finished result")

    def test_a_row_judged_by_two_jobs_is_refused(self) -> None:
        self.results.complete(but=0)
        self.results.job(0, {i: "RED" for i in [*IDS[0::12], "ROW_02"]})
        self.assertIn("ROW_02: judged 2 times", self.found())

    def test_a_row_no_obligation_has_is_refused(self) -> None:
        self.results.complete(but=0)
        self.results.job(0, {i: "RED" for i in [*IDS[0::12], "ROW_99"]})
        self.assertIn("ROW_99: not an obligation row", self.found())

    def test_a_result_from_another_commit_or_run_is_refused(self) -> None:
        self.results.complete(but=5)
        self.results.job(5, {i: "RED" for i in IDS[5::12]}, batch="c" * 40)
        self.assertIn("gate-s5-a1: from commit cccc", self.found())
        self.fresh()
        self.results.complete(but=5)
        self.results.job(5, {i: "RED" for i in IDS[5::12]}, run="1")
        self.assertIn("gate-s5-a1: from run 1", self.found())

    def test_every_verdict_but_red_is_refused(self) -> None:
        for verdict in ("VOID", "ERROR", "SURVIVED"):
            with self.subTest(verdict):
                self.fresh()
                self.results.complete(but=1)
                rows = {i: "RED" for i in IDS[1::12]}
                self.results.job(1, {**rows, "ROW_02": verdict})
                self.assertIn(f"ROW_02: {verdict}", self.found())

    def test_an_unreadable_result_is_refused_not_skipped(self) -> None:
        self.results.complete()
        (self.results.dir / "gate-s4-a1" / "mutants-linux.json").write_text("{")
        self.assertIn("gate-s4-a1: unreadable", self.found())

    def test_a_directory_that_is_no_gate_result_is_refused(self) -> None:
        self.results.complete()
        (self.results.dir / "something-else").mkdir()
        self.assertIn("something-else: not a gate result", self.found())


class Attempts(Case):
    """Re-running is for a job that ended without a verdict; it never hides one."""

    def test_a_job_that_died_is_judged_by_its_second_attempt(self) -> None:
        self.results.complete(but=2)
        rows = {i: "RED" for i in IDS[2::12]}
        self.results.job(2, dict(list(rows.items())[:2]), attempt=1, finished=False)
        self.results.job(2, rows, attempt=2)
        self.assertEqual(self.found(), "")

    def test_a_finished_survivor_stays_a_failure_after_a_red_second_attempt(self) -> None:
        for verdict in ("SURVIVED", "VOID"):
            with self.subTest(verdict):
                self.fresh()
                self.results.complete(but=2)
                self.results.job(2, {"ROW_03": verdict}, attempt=1)
                self.results.job(2, {i: "RED" for i in IDS[2::12]}, attempt=2)
                self.assertIn(f"ROW_03: {verdict} (x) in gate-s2-a1", self.found())

    def test_a_finished_job_run_again_counts_twice(self) -> None:
        self.results.complete()
        self.results.job(2, {i: "RED" for i in IDS[2::12]}, attempt=2)
        self.assertIn("ROW_03: judged 2 times", self.found())


class DeclaredLine(Case):
    """G7: a RED counts only at the declared file:line, on the killer's own thread."""

    def edit(self, text: str | None) -> str:
        self.results.complete()
        log = self.results.dir / "gate-s0-a1" / "logs" / "ROW_01.log"
        if text is None:
            log.unlink()
        else:
            log.write_text(text)
        return self.found()

    def test_a_panic_at_another_line_is_refused(self) -> None:
        self.assertIn("ROW_01: RED, but not at src/checks.rs:1", self.edit(red_log("ROW_01", site="src/checks.rs:10")))

    def test_a_panic_on_another_thread_is_refused(self) -> None:
        # All but the first contain the killer's name; a killer named with its module is matched whole.
        for thread in ("tokio-rt-worker", "checks::kills_row_01_twice", "more_checks::kills_row_01",
                       "outer::checks::kills_row_01", "kills_row_01"):
            with self.subTest(thread):
                self.fresh()
                self.assertIn("ROW_01: RED, but not at src/checks.rs:1", self.edit(red_log("ROW_01", thread=thread)))

    def test_a_killer_named_without_its_module_is_matched_by_its_whole_name(self) -> None:
        # Some rows give the bare test name; the resolver has proved it names one test.
        want = gate.Want("kills_row_01", "src/checks.rs:1")
        log = self.results.dir / "bare.log"
        log.write_text(red_log("ROW_01"))
        self.assertIsNone(gate.red_refusal("ROW_01", want, log))
        log.write_text(red_log("ROW_01", thread="checks::never_kills_row_01"))
        self.assertIsNotNone(gate.red_refusal("ROW_01", want, log))

    def test_a_lone_artifact_unpacked_without_a_folder_of_its_own_is_judged(self) -> None:
        # What the download action does when a run has one artifact, as a trial of one job has.
        want = {i: WANT[i] for i in IDS[:2]}
        self.results.job(0, {i: "RED" for i in want}).rename(self.results.dir / "flat")
        flat = self.results.dir / "flat"
        (flat / "mutants-linux.tsv").write_text("")
        self.assertEqual(gate.problems(want, flat, BATCH, RUN), [])
        self.assertEqual(gate.problems({**want, "ROW_03": WANT["ROW_03"]}, flat, BATCH, RUN), ["ROW_03: no finished result"])
        # Beside anything else, a job's folder included, loose files are no result of any job.
        for other in ("gate-s1-a1", "something-else"):
            with self.subTest(other):
                (flat / other).mkdir()
                self.assertIn("mutants-linux.json: not a gate result", gate.problems(want, flat, BATCH, RUN))
                (flat / other).rmdir()

    def test_a_missing_log_is_refused(self) -> None:
        self.assertIn("ROW_01: RED, but its log is missing", self.edit(None))


class Exit(Case):
    def code(self, **env: str) -> tuple[int, str]:
        given = {"GITHUB_REF": GATE_REF, "GITHUB_RUN_ID": RUN, "ROWS_RESULT": "success", "GITHUB_RUN_ATTEMPT": "1", **env}
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = gate.judge(WANT, self.results.dir, BATCH, given)
        return code, out.getvalue()

    def test_a_complete_run_exits_0(self) -> None:
        self.results.complete()
        code, out = self.code()
        self.assertEqual(code, 0, out)
        self.assertIn("GATE PASS: 68 rows", out)

    def test_any_problem_exits_1(self) -> None:
        self.results.complete(but=0)
        self.assertEqual(self.code()[0], 1)

    def test_a_matrix_that_did_not_succeed_exits_1_whatever_the_rows_say(self) -> None:
        self.results.complete()
        for result in ("failure", "cancelled", "skipped", ""):
            with self.subTest(result):
                self.assertEqual(self.code(ROWS_RESULT=result)[0], 1)

    def test_an_attempt_that_is_missing_or_no_number_exits_1(self) -> None:
        self.results.complete()
        for attempt in ("", "0", "one", "1.0", "-1", " 1"):
            with self.subTest(attempt):
                code, out = self.code(GITHUB_RUN_ATTEMPT=attempt)
                self.assertEqual(code, 1, out)
                self.assertIn("is not an attempt number", out)

    def test_a_judge_run_without_an_attempt_exits_1(self) -> None:
        self.results.complete()
        with contextlib.redirect_stdout(io.StringIO()):
            code = gate.judge(WANT, self.results.dir, BATCH,
                              {"GITHUB_REF": GATE_REF, "GITHUB_RUN_ID": RUN, "ROWS_RESULT": "success"})
        self.assertEqual(code, 1)

    def test_a_build_host_ended_well_only_with_one_zero_exit_per_planned_job(self) -> None:
        exits = self.results.dir / "exits.txt"
        good = [f"job {k} exit 0" for k in range(12)]
        for lines, ended in ((good, "success"), (good[::-1], "success"),
                             (good[:-1], "failure"),                      # a planned job never ran
                             ([*good, "job 3 exit 0"], "failure"),        # one ran twice
                             ([*good, "job 12 exit 0"], "failure"),       # one no plan has
                             ([*good[:-1], "job 11 exit 1"], "failure"),
                             ([*good[:-1], "job 11 exit"], "failure"), ([], "failure")):
            with self.subTest(lines):
                exits.write_text("".join(f"{line}\n" for line in lines))
                self.assertEqual(gate.host_ended(exits, 12), {"ROWS_RESULT": ended, "GITHUB_RUN_ATTEMPT": "1"})
        exits.unlink()
        self.assertEqual(gate.host_ended(exits, 12)["ROWS_RESULT"], "failure")

    def test_a_trial_never_exits_0(self) -> None:
        self.results.complete()
        code, out = self.code(GITHUB_REF=TRIAL_REF)
        self.assertEqual(code, 1)
        self.assertIn("a trial is never a gate result", out)

    def test_no_expected_rows_is_no_pass(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = gate.judge({}, self.results.dir, BATCH, {"GITHUB_REF": GATE_REF, "GITHUB_RUN_ID": RUN,
                                                          "ROWS_RESULT": "success", "GITHUB_RUN_ATTEMPT": "1"})
        self.assertEqual(code, 1)

    def test_a_later_attempt_is_never_a_plain_pass(self) -> None:
        # Whatever the artifacts look like: a re-run's own upload can fail, leaving only first-attempt names.
        for left in ("first attempt only", "second attempt too"):
            with self.subTest(left):
                self.fresh()
                self.results.complete(but=2)
                self.results.job(2, {i: "RED" for i in IDS[2::12]}, attempt=1 if left == "first attempt only" else 2)
                code, out = self.code(GITHUB_RUN_ATTEMPT="2")
                self.assertEqual(code, gate.READ_LOGS, out)
                self.assertNotIn(gate.READ_LOGS, (0, 1, 2))
                self.assertIn("GATE COMPLETE, BUT this is attempt 2 of the run; read the log of every earlier attempt "
                              "and record each row's verdict, thread and panic line", out)
                self.assertNotIn("GATE PASS", out)

    def test_a_trial_on_a_later_attempt_says_so(self) -> None:
        self.results.complete()
        code, out = self.code(GITHUB_REF=TRIAL_REF, GITHUB_RUN_ATTEMPT="2")
        self.assertEqual(code, 1)
        self.assertIn("this is attempt 2 of the run", out)
        self.assertIn("a trial is never a gate result", out)

    def test_a_later_attempt_never_softens_a_failure(self) -> None:
        self.results.complete(but=2)
        self.results.job(2, {i: "RED" for i in IDS[14::12]}, attempt=2)
        code, out = self.code(GITHUB_RUN_ATTEMPT="2")
        self.assertEqual(code, 1, out)
        self.assertIn("ROW_03: no finished result", out)


class Manifest(unittest.TestCase):
    """The batch's manifest is the resolver's at the frozen parent, row for row and patch for patch."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.batch, self.resolved = Path(scratch.name, "batch"), Path(scratch.name, "resolved")
        self.rows = [f"R{n}\tlinux\tr{n}.patch\t--lib checks::t{n}" for n in range(1, 9)]
        self.write(self.resolved, self.rows)
        self.write(self.batch, self.rows)

    def write(self, at: Path, rows: list[str]) -> None:
        at.mkdir(exist_ok=True)
        (at / "manifest.tsv").write_text("\n".join([f"head_sha\t{'a' * 40}", *rows]) + "\n")
        for row in rows:
            patch = at / row.split("\t")[2]
            patch.write_text(f"patch of {patch.stem}\n")

    def refused(self, trial: bool = False) -> str:
        return "\n".join(gate.differences(self.batch, self.resolved, trial))

    def test_the_same_manifest_is_accepted(self) -> None:
        self.assertEqual(self.refused(), "")

    def test_a_shortened_manifest_is_refused(self) -> None:
        self.write(self.batch, self.rows[:-1])
        self.assertIn("7 rows, the resolver has 8", self.refused())
        self.assertIn("R8", self.refused())

    def test_an_added_or_changed_row_is_refused(self) -> None:
        self.write(self.batch, [*self.rows, "R9\tlinux\tr1.patch\t--lib checks::t9"])
        self.assertIn("R9", self.refused())
        self.write(self.batch, [*self.rows[:-1], "R8\tlinux\tr8.patch\t--lib checks::weaker"])
        self.assertIn("R8", self.refused())

    def test_a_changed_patch_is_refused(self) -> None:
        (self.batch / "r3.patch").write_text("another patch\n")
        self.assertIn("R3", self.refused())

    def test_another_frozen_commit_is_refused(self) -> None:
        text = (self.batch / "manifest.tsv").read_text()
        (self.batch / "manifest.tsv").write_text(text.replace("a" * 40, "c" * 40))
        self.assertIn("head_sha", self.refused())

    def test_a_trial_may_be_short_but_not_different(self) -> None:
        self.write(self.batch, self.rows[:2])
        self.assertEqual(self.refused(trial=True), "")
        self.write(self.batch, ["R1\tlinux\tr1.patch\t--lib checks::weaker"])
        self.assertIn("R1", self.refused(trial=True))

    def test_every_obligation_of_this_tree_has_a_killer_and_a_line(self) -> None:
        with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
            rows = gate.resolve("HEAD", Path(scratch), ROOT)
            want = gate.wanted(rows, "HEAD", ROOT)
        self.assertEqual(sorted(want), sorted(r.id for r in rows))
        self.assertTrue(rows)
        for row in rows:
            self.assertRegex(want[row.id].site, r"^\S+\.rs:[1-9]\d*$")
            self.assertEqual(want[row.id].test, row.args[-1])


class Dealing(unittest.TestCase):
    def test_every_row_is_in_exactly_one_job_of_bounded_size(self) -> None:
        for n in (1, 6, 7, 68):
            jobs = gate.deal(IDS[:n])
            self.assertEqual(sorted(i for job in jobs for i in job), IDS[:n])
            self.assertTrue(all(0 < len(job) <= gate.SHARD_ROWS for job in jobs), jobs)

    def test_only_gate_names_are_a_gate(self) -> None:
        for ref, is_gate, is_trial in ((GATE_REF, True, False), (TRIAL_REF, True, True),
                                       ("refs/heads/throwaway/mutants-1473", False, False),
                                       ("refs/heads/throwaway/mutants-gate-", False, False),
                                       ("refs/heads/throwaway/mutants-gate-1/x", False, False)):
            self.assertEqual((gate.is_gate(ref), gate.is_trial(ref)), (is_gate, is_trial), ref)
            self.assertEqual(bool(rm.REF_RE.match(ref)), is_gate or ref.endswith("1473"), ref)


class Recorded(Case):
    """run_mutants.run itself, with only cargo, git and the clock-heavy parts as stand-ins."""

    def run_rows(self, out: Path, rows: list, printed: str, judge_row, keep=lambda rows: rows, said=None) -> int:
        stand_ins = {"plan": lambda: rows, "revert": lambda: None, "judge": judge_row,
                     "header": lambda rows: {"head_sha": "a" * 40, "batch_sha": BATCH, "run_id": RUN, "runner": "x"},
                     "run_cmd": lambda cmd, limit, log, env=None: rm.Outcome(0, printed, False)}
        saved = {name: getattr(rm, name) for name in stand_ins}
        try:
            for name, stand_in in stand_ins.items():
                setattr(rm, name, stand_in)
            with contextlib.redirect_stdout(said or io.StringIO()):
                return rm.run("linux", out, keep)
        finally:
            for name, original in saved.items():
                setattr(rm, name, original)

    def test_a_filter_that_matches_no_test_is_void_and_refused(self) -> None:
        """Cargo exits 0 when a killer's filter names nothing: the row must not pass for judged."""
        self.results.complete(but=0)
        out = self.results.dir / "gate-s0-a1"
        (out / "logs").mkdir(parents=True)
        rows = [rm.Row(i, "linux", f"{i}.patch", ["--lib", WANT[i].test]) for i in IDS[0::12]]

        def never(row, cargo, logs):
            raise AssertionError("a mutant was judged with no test to judge it")

        code = self.run_rows(out, rows, "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored\n", never)
        self.assertEqual(code, 0)  # the runner's own exit does not flag it; the judge has to
        self.assertIn("ROW_01: VOID (baseline-no-tests) in gate-s0-a1", self.found())

    def test_a_job_judges_only_the_rows_it_keeps(self) -> None:
        rows = [rm.Row(i, "linux", f"{i}.patch", ["--lib", i]) for i in ("A", "B", "C")]
        self.run_rows(self.results.dir, rows, "test result: ok. 1 passed; 0 failed; 0 ignored",
                      lambda row, cargo, logs: rm.Verdict("RED", "named test failed", 1), lambda all_rows: all_rows[:2])
        doc = json.loads((self.results.dir / "mutants-linux.json").read_text())
        self.assertEqual([(r["id"], r["result"]) for r in doc["results"]], [("A", "RED"), ("B", "RED")])


    def test_the_job_log_shows_each_killed_rows_panics_as_the_row_finishes(self) -> None:
        # All that is left of a lost runner: a reader of the earlier logs needs the thread and the line.
        inner = "thread 'tokio-rt-worker' (9) panicked at src/other.rs:4:1:\n"
        printed = inner + red_log("ROW_01") + inner
        rows = [rm.Row("ROW_01", "linux", "r.patch", ["--lib", WANT["ROW_01"].test])]
        said = io.StringIO()
        ok = "test result: ok. 1 passed; 0 failed; 0 ignored"
        self.run_rows(self.results.dir, rows, ok, lambda row, cargo, logs: rm.classify_test(rm.Outcome(101, printed, False)),
                      said=said)
        self.assertEqual(said.getvalue(), "ROW_01: RED (named test failed)\n"
                         "ROW_01: thread 'tokio-rt-worker' panicked at src/other.rs:4\n"
                         "ROW_01: thread 'checks::kills_row_01' panicked at src/checks.rs:1\n")


class PrivateHome(unittest.TestCase):
    def test_each_command_gets_a_gateway_home_of_its_own_that_is_removed_after_it(self) -> None:
        """With the runner's env and with a caller's: the child sees an existing home with the config and data
        dirs under it, and keeps what the caller put in its env."""
        probe = ("import json, os\n"
                 "keys = ('MCP_GATEWAY_TEST_HOME_DIR', 'XDG_CONFIG_HOME', 'MCP_GATEWAY_CONFIG_DIR', 'HOME_PROBE')\n"
                 "seen = {k: os.environ.get(k) for k in keys}\n"
                 "seen['exists'] = os.path.isdir(seen['MCP_GATEWAY_TEST_HOME_DIR'] or '')\n"
                 "print(json.dumps(seen))\n")
        homes = []
        with tempfile.TemporaryDirectory() as tmp:
            for env in (None, {**os.environ, "HOME_PROBE": "kept"}):
                with self.subTest("runner env" if env is None else "caller env"):
                    out = rm.run_cmd([sys.executable, "-c", probe], 60, Path(tmp) / "home.log", env)
                    seen = json.loads(out.output.strip().splitlines()[-1])
                    home = seen["MCP_GATEWAY_TEST_HOME_DIR"]
                    self.assertTrue(home and seen["exists"], seen)
                    self.assertEqual(seen["XDG_CONFIG_HOME"], os.path.join(home, ".config"))
                    self.assertEqual(seen["MCP_GATEWAY_CONFIG_DIR"], os.path.join(home, ".mcp-gateway"))
                    if env is not None:
                        self.assertEqual(seen["HOME_PROBE"], "kept")
                    self.assertFalse(os.path.exists(home), "the home was left behind")
                    homes.append(home)
        self.assertEqual(len(set(homes)), 2, "two commands shared one home")


class Cargo:
    """cargo and the test programs it builds. `parts` and `targets` say which tests each program holds; a
    program built while a patch is applied fails its tests, any other passes them."""

    def __init__(self, scratch: Path, parts: dict[int, list[str]], targets: dict[str, list[str]]) -> None:
        self.scratch, self.parts, self.targets = scratch, parts, targets
        self.patched, self.builds, self.ran = False, [], []
        self.lost: set[str] = set()  # tests the patched build no longer holds
        self.steps: list[str] = []  # test runs and reverts, in order

    def revert(self) -> None:
        self.patched = False
        self.steps.append("revert")

    def __call__(self, cmd: list[str], limit: int, log: Path, env: dict | None = None):
        if cmd[0] == "cargo":
            part = (env or os.environ).get(rm.PART_ENV)
            self.builds.append((cmd[2:cmd.index("--all-features")], part, self.patched))
            if "--lib" in cmd:
                name, kind, tests = rm.LIB_TARGET, "lib", self.parts.get(int(part or 0), [])
            else:
                name, kind = cmd[cmd.index("--test") + 1], "test"
                if name not in self.targets:
                    return rm.Outcome(101, f"error: no test target named `{name}`", False)
                tests = self.targets[name]
            program = self.scratch / f"{name}-{len(self.builds)}"
            held = [t for t in tests if not (self.patched and t in self.lost)]
            program.write_text(json.dumps({"tests": held, "patched": self.patched}))
            return rm.Outcome(0, json.dumps({"reason": "compiler-artifact", "executable": str(program),
                                             "target": {"name": name, "kind": [kind]}, "profile": {"test": True}}), False)
        program = json.loads(Path(cmd[0]).read_text())
        if "--list" in cmd:
            return rm.Outcome(0, "".join(f"{t}: test\n" for t in program["tests"]), False)
        hits = [t for t in program["tests"] if (cmd[-1] == t if "--exact" in cmd else cmd[-1] in t)]
        self.ran.append((cmd[-1], program["patched"]))
        self.steps.append("run")
        if program["patched"] and hits:
            return rm.Outcome(101, f"test result: FAILED. 0 passed; {len(hits)} failed; 0 ignored", False)
        return rm.Outcome(0, f"test result: ok. {len(hits)} passed; 0 failed; 0 ignored", False)


class KillerOnly(unittest.TestCase):
    """A gate row builds its own killer's test program and nothing else; a killer that is not in exactly
    one place is VOID, never RED or SURVIVED, and no other program is tried for it."""

    def results(self, args: list[list[str]], parts: dict[int, list[str]], targets: dict[str, list[str]] | None = None,
                lost: tuple[str, ...] = ()) -> list[tuple[str, str]]:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        out = Path(scratch.name) / "out"
        self.cargo = cargo = Cargo(Path(scratch.name), parts, targets or {})
        cargo.lost = set(lost)
        rows = [rm.Row(f"R{n}", "linux", "r.patch", a) for n, a in enumerate(args)]

        def applied(*_, **__):
            cargo.patched = True
            return subprocess.CompletedProcess([], 0)

        with unittest.mock.patch.multiple(
                rm, plan=lambda: rows, header=lambda rows: {"head_sha": "a" * 40, "batch_sha": BATCH, "run_id": RUN, "runner": "x"},
                revert=cargo.revert, run_cmd=cargo,
                part_table=lambda: ([("src", 1), ("src/two", 2)], 3)), \
                unittest.mock.patch.object(rm.subprocess, "run", applied), contextlib.redirect_stdout(io.StringIO()):
            rm.run("linux", out, bench=gate.killer_only)
        doc = json.loads((out / "mutants-linux.json").read_text())
        return [(r["result"], r["detail"]) for r in doc["results"]]

    def test_a_library_row_builds_its_own_part_and_no_other_program(self) -> None:
        self.assertEqual(self.results([["--lib", "two::kills"]], {1: ["one::x"], 2: ["two::kills"]}),
                         [("RED", "named test failed")])
        self.assertEqual(self.cargo.builds, [(["--lib"], "2", False), (["--lib"], "2", True)])
        self.assertEqual(self.cargo.ran, [("two::kills", False), ("two::kills", True)])

    def test_an_integration_row_builds_its_own_target_whole(self) -> None:
        with unittest.mock.patch.dict(os.environ, {rm.PART_ENV: "2"}):
            got = self.results([["--test", "acs", "kills"]], {}, {"acs": ["kills"]})
        self.assertEqual(got, [("RED", "named test failed")])
        self.assertEqual(self.cargo.builds, [(["--test", "acs"], None, False), (["--test", "acs"], None, True)])

    def test_a_wrong_first_guess_is_followed_to_the_part_that_holds_the_killer(self) -> None:
        self.assertEqual(self.results([["--lib", "two::kills"]], {3: ["two::kills"]}), [("RED", "named test failed")])
        self.assertEqual(self.cargo.builds[-1], (["--lib"], "3", True))

    def test_a_killer_in_no_part_is_void_and_the_other_rows_are_judged(self) -> None:
        got = self.results([["--lib", "two::gone"], ["--lib", "two::kills"]], {2: ["two::kills"]})
        self.assertEqual(got, [("VOID", "killer-in-0-places"), ("RED", "named test failed")])
        self.assertNotIn("two::gone", [name for name, _ in self.cargo.ran])

    def test_a_short_name_is_looked_for_in_every_part_and_two_matches_are_void(self) -> None:
        for parts in ({1: ["one::kills"], 3: ["three::kills"]}, {2: ["two::kills", "two::kills_too"]}):
            with self.subTest(parts):
                self.assertEqual(self.results([["--lib", "kills"]], parts), [("VOID", "killer-in-2-places")])
                self.assertEqual([part for _, part, _ in self.cargo.builds], ["1", "2", "3"])
                self.assertEqual(self.cargo.ran, [])

    def test_a_short_name_with_one_match_runs_that_test_by_its_full_path(self) -> None:
        self.assertEqual(self.results([["--lib", "kills"]], {2: ["two::kills"]}), [("RED", "named test failed")])
        self.assertEqual([part for _, part, _ in self.cargo.builds], ["1", "2", "3", "2"])
        self.assertEqual(self.cargo.ran, [("two::kills", False), ("two::kills", True)])

    def test_a_full_path_is_that_test_alone_and_ends_the_search(self) -> None:
        for args, parts, targets in ((["--lib", "two::kills"], {2: ["two::kills", "two::kills_too"]}, {}),
                                     (["--test", "acs", "two::kills"], {}, {"acs": ["two::kills", "two::kills_too"]})):
            with self.subTest(args):
                self.assertEqual(self.results([args], parts, targets), [("RED", "named test failed")])
                self.assertEqual(self.cargo.ran, [("two::kills", False), ("two::kills", True)])
                self.assertEqual(len(self.cargo.builds), 2)

    def test_rows_of_one_target_share_its_clean_build(self) -> None:
        self.results([["--test", "acs", "a"], ["--test", "acs", "b"]], {}, {"acs": ["a", "b"]})
        self.assertEqual([patched for *_, patched in self.cargo.builds], [False, True, True])

    def test_each_clean_run_is_followed_by_a_revert(self) -> None:
        self.results([["--lib", "two::kills"], ["--test", "acs", "a"]], {2: ["two::kills"]}, {"acs": ["a"]})
        self.assertEqual(self.cargo.steps[:4], ["run", "revert"] * 2)

    def test_a_target_that_does_not_exist_or_lacks_the_killer_is_void(self) -> None:
        got = self.results([["--test", "none", "kills"], ["--test", "acs", "gone"]], {}, {"acs": ["kills"]})
        self.assertEqual(got, [("VOID", "baseline-compile"), ("VOID", "killer-in-0-places")])
        self.assertFalse(any(patched for *_, patched in self.cargo.builds))

    def test_a_killer_the_patched_build_no_longer_holds_is_void(self) -> None:
        self.assertEqual(self.results([["--lib", "two::kills"]], {2: ["two::kills"]}, lost=("two::kills",)),
                         [("VOID", "no-tests")])

    def test_arguments_that_do_not_name_one_target_and_one_test_are_void(self) -> None:
        for args in (["two::kills"], ["--lib"], ["--lib", "two::kills", "--ignored"], ["--lib", "--ignored"],
                     ["--test", "acs"], ["--bins", "x"], ["--lib", ""], ["--test", "", "kills"], ["--test", "acs", ""]):
            with self.subTest(args):
                self.assertEqual(self.results([args], {2: ["two::kills"]}, {"acs": ["kills"]}), [("VOID", "killer-args")])
                self.assertEqual(self.cargo.builds, [])

    def test_the_first_guess_is_the_part_tag_above_the_killer(self) -> None:
        """The table goes by the directory of the file the tag is in, which the test's module path need not name."""
        files = {"lib.rs": "mod router;\n#[path = \"store/mod.rs\"]\npub(super) mod moved;\nmod plain;\n",
                 "router/mod.rs": "#[cfg(test)]\nmod tests;\n",
                 "router/tests.rs": "#[cfg(tp1)]\n#[cfg(unix)]\n// why\nmod hosted;\nmod inline {\n    #[cfg(tp3)]\n    mod deep;\n}\n",
                 "store/mod.rs": "#[cfg(tp4)]\n#[cfg(test)]\n#[path = \"t.rs\"]\nmod tests;\n"}
        table = [("src", 2), ("src/router/tests", 5)]
        with tempfile.TemporaryDirectory() as scratch, contextlib.chdir(scratch):
            for name, text in files.items():
                (Path("src") / name).parent.mkdir(parents=True, exist_ok=True)
                (Path("src") / name).write_text(text)
            for test, part in (("router::tests::hosted::refused", 1), ("router::tests::inline::deep::x", 3),
                               ("moved::tests::x", 4), ("plain::x", 2), ("router::tests::made_by_a_macro::x", 5)):
                with self.subTest(test):
                    self.assertEqual(rm.guess_part(test, table), part)

    def test_rows_that_need_the_same_build_share_a_job(self) -> None:
        rows = [rm.Row(f"R{n}", "linux", "p", ["--lib", "two::a"] if n % 2 else ["--test", "acs", "b"]) for n in range(12)]
        with unittest.mock.patch.object(rm, "part_table", lambda: ([("src/two", 2)], 3)):
            jobs = gate.deal(gate.by_build(rows))
        self.assertEqual([len({r.args[0] for r in job}) for job in jobs], [1, 1])


class RefusedBatch(unittest.TestCase):
    def test_plan_and_judge_refuse_a_bad_batch_before_they_load_the_trees_resolver(self) -> None:
        def refused():
            raise rm.Abort("the batch commit also changes src/lib.rs")

        def loaded(*_):
            raise AssertionError("the tree's resolver was loaded")

        for mode in ("plan", "judge"):
            said = io.StringIO()
            with self.subTest(mode), unittest.mock.patch.object(rm, "plan", refused), \
                    unittest.mock.patch.object(gate, "on_the_line", lambda rev: True), \
                    unittest.mock.patch.object(gate, "resolver", loaded), \
                    unittest.mock.patch.object(sys, "argv", ["gate_batch.py", mode]), \
                    unittest.mock.patch.dict(os.environ, {"GITHUB_REF": GATE_REF}), contextlib.redirect_stderr(said):
                self.assertEqual(gate.main(), 2)
                self.assertIn("also changes src/lib.rs", said.getvalue())


class FrozenParent(unittest.TestCase):
    """The rows, the tables and the resolver come from the batch's parent, so it must be on the release line."""

    def test_only_a_commit_on_the_release_line_is_accepted(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({f"GIT_{who}_{what}": "t@example.invalid" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")},
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GITHUB_ACTIONS="true")
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        origin, here = Path(scratch.name, "origin"), os.getcwd()

        def git(*args: str, cwd: Path = origin) -> None:
            subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)

        origin.mkdir()
        git("init", "-q", "-b", rm.RELEASE_LINE)
        for n in range(4):
            git("commit", "-q", "--allow-empty", "-m", f"line {n}")
        git("branch", "on-the-line", "HEAD~2")
        git("branch", "off-the-line", "HEAD~2")
        git("switch", "-q", "off-the-line")
        git("commit", "-q", "--allow-empty", "-m", "never merged")
        for branch, accepted in (("on-the-line", True), ("off-the-line", False)):
            git("switch", "-q", branch)
            git("commit", "-q", "--allow-empty", "-m", "the batch")
            # As the workflow checks it out: two commits deep, so the line's history has to be fetched.
            clone = Path(scratch.name, branch)
            git("clone", "-q", "--depth=2", "--branch", branch, origin.as_uri(), str(clone))
            with self.subTest(branch), unittest.mock.patch.dict(os.environ, env, clear=True):
                try:
                    os.chdir(clone)
                    self.assertEqual(gate.on_the_line("HEAD^"), accepted)
                finally:
                    os.chdir(here)


class OlderHead(unittest.TestCase):
    def test_a_batch_without_a_harness_file_is_told_which_one_to_add(self) -> None:
        """A source head older than a harness file lacks it: any batch on it must carry the line's copy."""
        lacks = "scripts/ci/mutants/gate_batch.py"

        def git(*args: str, check: bool = True) -> str:
            if args[0] == "rev-parse" and args[1] == f"HEAD:{lacks}":
                if check:
                    raise rm.Abort(f"git {' '.join(args)} failed: fatal: path does not exist in 'HEAD'")
                return f"HEAD:{lacks}"  # what git prints for a path it cannot find
            return {"HEAD^": "a" * 40}.get(args[-1], "same") if args[0] == "rev-parse" else ""

        with tempfile.TemporaryDirectory() as scratch, unittest.mock.patch.object(rm, "git", git), \
                unittest.mock.patch.object(rm, "MUTANTS_DIR", scratch), \
                unittest.mock.patch.dict(os.environ, {"GITHUB_REF": "refs/heads/throwaway/mutants-1"}):
            Path(scratch, "manifest.tsv").write_text(f"head_sha\t{'a' * 40}\nR1\tlinux\tr1.patch\t--lib x\n")
            with self.assertRaises(rm.Abort) as refused:
                rm.plan()
        self.assertEqual(str(refused.exception), f"{lacks} is not the reviewed copy on {rm.RELEASE_LINE}: "
                         "add that copy of it to the batch commit")


class Wiring(unittest.TestCase):
    """mutants.yml: the gate runs side by side under a cap, everything else one at a time as before."""

    def test_the_judge_is_part_of_the_reviewed_harness(self) -> None:
        self.assertIn("scripts/ci/mutants/gate_batch.py", rm.HARNESS)

    def setUp(self) -> None:
        self.jobs = yaml.safe_load((ROOT / ".github/workflows/mutants.yml").read_text())["jobs"]

    def test_the_gate_matrix_is_capped_and_one_failure_stops_no_other_job(self) -> None:
        job = self.jobs["linux-gate"]
        self.assertIsInstance(job["strategy"]["max-parallel"], int)
        self.assertIs(job["strategy"]["fail-fast"], False)
        self.assertEqual(job["strategy"]["matrix"], {"shard": "${{ fromJSON(needs.plan.outputs.shards) }}"})
        self.assertEqual(job["if"], "needs.plan.outputs.shards != ''")

    def test_ordinary_batches_keep_their_one_runner_queue(self) -> None:
        self.assertEqual(self.jobs["linux-hosted"]["concurrency"],
                         {"group": "mutants-linux-hosted", "cancel-in-progress": False, "queue": "max"})
        steps = {s["id"]: s for s in self.jobs["plan"]["steps"] if "id" in s}
        prefix = "startsWith(github.ref, 'refs/heads/throwaway/mutants-gate-')"
        # A gate push skips the ordinary plan, whose has_linux is what starts the queued job.
        self.assertEqual((steps["plan"]["if"], steps["gate"]["if"]), (f"${{{{ !{prefix} }}}}", prefix))

    def test_the_judge_cannot_be_skipped_and_sees_every_attempt(self) -> None:
        job = self.jobs["judge"]
        self.assertEqual(job["needs"], ["plan", "linux-gate"])
        self.assertEqual(job["if"], "always() && startsWith(github.ref, 'refs/heads/throwaway/mutants-gate-')")
        step = next(s for s in job["steps"] if "gate_batch.py\" judge" in s.get("run", ""))
        self.assertEqual(step["env"], {"ROWS_RESULT": "${{ needs.linux-gate.result }}"})
        self.assertFalse(any("continue-on-error" in s for s in job["steps"]))
        upload = next(s for s in self.jobs["linux-gate"]["steps"] if "upload-artifact" in s.get("uses", ""))
        self.assertEqual(upload["if"], "always()")
        self.assertEqual(upload["with"]["name"], "gate-s${{ matrix.shard }}-a${{ github.run_attempt }}")


if __name__ == "__main__":
    unittest.main()
