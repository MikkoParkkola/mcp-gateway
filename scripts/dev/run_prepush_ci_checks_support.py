# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fixtures and the Step, Scratch and GatePy cases of the pre-push CI-check runner tests
(test_run_prepush_ci_checks.py, which collects them)."""
from __future__ import annotations

import contextlib
import io
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run_prepush_ci_checks as runner  # noqa: E402

PY = sys.executable


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Fixture:
    """A repo with commits: merge-base -> base tip, and merge-base -> head.

    `scripts` maps commit name ("base", "tip", "head") to {path: source}."""

    def __init__(self, base=None, tip=None, head=None):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)
        self.repo = self.dir / "repo"
        self.out = self.dir / "out"
        self.out.mkdir()
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "t@example.invalid")
        git(self.repo, "config", "user.name", "t")
        (self.repo / ".gitignore").write_text("*.ignored\n")
        self._commit(base or {}, "base")
        self.merge_base = git(self.repo, "rev-parse", "HEAD")
        if tip:
            git(self.repo, "checkout", "-q", "-b", "line")
            self._commit(tip, "tip")
            self.base_tip = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "checkout", "-q", "main")
        else:
            self.base_tip = self.merge_base
        self._commit(head or {}, "head")
        self.head = git(self.repo, "rev-parse", "HEAD")

    def _commit(self, files, message):
        for path, text in files.items():
            f = self.repo / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", message)

    def marker(self, name):
        return self.out / name

    def run(self, lines, **kw):
        kw.setdefault("line_timeout_s", 30)
        kw.setdefault("backstop_s", 60)
        return runner.run(
            lines, repo=self.repo, head=self.head, merge_base=self.merge_base, base_tip=self.base_tip, **kw
        )

    def close(self):
        self._tmp.cleanup()


def py(code):
    """A list-file command running `code` with the fixture's interpreter."""
    return f"{PY} -c {code!r}"


def line(command, seconds=1, direction="closed", **extra):
    tail = "".join(f"\t{k}={v}" for k, v in extra.items())
    return f"{command}\t{seconds}\t{direction}{tail}"


def touch(path):
    return py(f"open({str(path)!r}, 'w').write('x')")


class HangFirst:
    """A `_git` stand-in whose first `name` call (e.g. "clone") is a real 3 s
    subprocess bounded by the timeout the runner passes, so a short setup
    timeout raises TimeoutExpired from inside git's own bound (T1/U2).
    Every other call, and the first one if it survives, goes to the real _git."""

    def __init__(self, name, real):
        self.name, self.real, self.fired, self.timeouts = name, real, False, []

    def __call__(self, cwd, *args, timeout=None):
        self.timeouts.append((args[0], timeout))
        if args[0] == self.name and not self.fired:
            self.fired = True
            subprocess.run(["sleep", "3"], timeout=timeout)
        return self.real(cwd, *args, timeout=timeout)


class Step(unittest.TestCase):
    # KG1 (SHSTEP.4): PREPUSH_KEEP_GOING=1, run on pre-push-checks.sh's own helper and end-of-phase block:
    # every cheap step runs, each failure is named, the hook exits 1 and its EXIT trap names the
    # FIRST failure; a failing command inside a step fails that step even when a later command
    # succeeds; all-green reaches the cargo phase; the default still stops at the first failure.
    def _keep_going(self, calls, keep_going):
        text = (HERE / "pre-push-checks.sh").read_text()
        prologue = text[text.index("set -euo pipefail"):text.index("\n", text.index("trap '")) + 1]
        helper = text[text.index("  cheap_failed=()"):]
        helper = helper[:helper.index("\n  }\n", helper.index("  cheap() {")) + 5]
        end = text[text.index("  if (( ${#cheap_failed[@]} )); then"):]
        end = end[:end.index("\n  fi\n") + 6]
        stubs = ("ok_step() { true; }\n"
                 "masked_step() { false; echo AFTER-THE-FAILING-COMMAND; }\n"
                 "bad_step() { return 3; }\n")
        script = prologue + helper + stubs + "".join(f'cheap "{n}" {fn}\n' for n, fn in calls) + end + "echo REACHED-CARGO\n"
        env = {**os.environ, "PREPUSH_KEEP_GOING": "1" if keep_going else "0"}
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=30)

    def test_kg1_keep_going_names_every_failed_cheap_step(self):
        calls = [("one", "ok_step"), ("two", "masked_step"), ("three", "ok_step"), ("four", "bad_step")]
        done = self._keep_going(calls, keep_going=True)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        for line in ("[pre-push] three", "[pre-push] four", "FAIL: two (keep-going: continuing)",
                     "FAIL: four (keep-going: continuing)", "FAIL: cheap steps failed (keep-going): two four"):
            self.assertIn(line, done.stdout)
        self.assertNotIn("AFTER-THE-FAILING-COMMAND", done.stdout)
        self.assertNotIn("REACHED-CARGO", done.stdout)
        self.assertEqual(done.stderr.strip().splitlines()[-1], "FAIL: pre-push stopped at step: two (exit 1)")

    def test_kg1_keep_going_all_green_reaches_the_cargo_phase(self):
        done = self._keep_going([("one", "ok_step"), ("two", "ok_step")], keep_going=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("REACHED-CARGO", done.stdout)

    def test_kg1_default_stops_at_the_first_failure(self):
        done = self._keep_going([("one", "ok_step"), ("two", "bad_step"), ("three", "ok_step")], keep_going=False)
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertNotIn("[pre-push] three", done.stdout)
        self.assertEqual(done.stderr.strip().splitlines()[-1], "FAIL: pre-push stopped at step: two (exit 3)")

    # P1: the step script fails when the runner fails, naming the step. Its
    # unconditional call from pre-push.sh is a text check (the weaker half), as is
    # the hook's one call of the checks script, whose failure ends the hook with its status.
    def test_p1_the_step_fails_when_the_runner_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            step = d / "prepush_ci_step.sh"
            step.write_text((HERE / "prepush_ci_step.sh").read_text())
            (d / "run_prepush_ci_checks.py").write_text("raise SystemExit(1)\n")
            done = subprocess.run(["bash", str(step), "deadbeef"], cwd=d, capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("CI script checks", done.stdout + done.stderr)
        text = (HERE / "pre-push.sh").read_text()
        calls = [l for l in text.splitlines() if "prepush_ci_step.sh" in l and not l.lstrip().startswith("#")]
        self.assertEqual(len(calls), 1, calls)
        self.assertNotIn("||", calls[0])
        calls = [l.strip() for l in text.splitlines() if "pre-push-checks.sh" in l and not l.lstrip().startswith("#")]
        self.assertEqual(calls, ['scripts/dev/pre-push-checks.sh || { rc=$?; trap - EXIT; exit "$rc"; }'])

    # X4b (impl r1 F21): without PyYAML the real CLI prints the install hint
    # and exits 1; it never dies on an import traceback first.
    def test_x4b_the_cli_without_yaml_prints_the_hint(self):
        f = Fixture()
        try:
            hide = f.dir / "hide"
            hide.mkdir()
            (hide / "yaml.py").write_text("raise ImportError('hidden by X4b')\n")
            env = {**os.environ, "PYTHONPATH": str(hide)}
            done = subprocess.run([PY, str(HERE / "run_prepush_ci_checks.py"), "--merge-base", f.merge_base],
                                  cwd=f.repo, capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
            self.assertIn("PyYAML is missing", done.stdout)
            self.assertNotIn("Traceback", done.stdout + done.stderr)
        finally:
            f.close()

    # P2b (impl r1 F20)
    def test_p2b_the_rust_step_line_stops_the_hook_and_follows_the_lib_tests(self):
        pre_push = (HERE / "pre-push.sh").read_text()
        # Steps are declared `step "<name>"` or, for the keep-going cheap steps, `cheap "<name>" <fn>`.
        steps = [l.strip().split('"')[1] for l in pre_push.splitlines()
                 if l.strip().startswith(('step "', 'cheap "')) and '"$' not in l]
        self.assertLess(steps.index("cargo test --lib"), steps.index("doc/CLI Rust tests (--all-features)"))
        self.assertLess(steps.index("CI script checks"), steps.index("cargo fmt --check"))
        # The cheap checks run in their own script, called before the CI-check steps.
        lines = pre_push.splitlines()
        call = next(i for i, l in enumerate(lines) if l.strip().startswith("scripts/dev/pre-push-checks.sh"))
        self.assertLess(call, next(i for i, l in enumerate(lines) if l.strip() == 'step "CI-check gate self-tests"'))
        rust = [l.strip() for l in pre_push.splitlines() if "run_prepush_ci_checks.py --rust" in l and not l.lstrip().startswith("#")]
        self.assertEqual(len(rust), 1, rust)
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "scripts/dev").mkdir(parents=True)
            (d / "scripts/dev/run_prepush_ci_checks.py").write_text("raise SystemExit(3)\n")
            done = subprocess.run(["bash", "-c", f"set -euo pipefail\nbase=x\n{rust[0]}\necho AFTER"],
                                  cwd=d, capture_output=True, text=True)
            self.assertEqual(done.returncode, 3)
            self.assertNotIn("AFTER", done.stdout)

    # G1: the replay of CI's script checks in pre-push.sh runs on the pinned gate Python from the helper, also when
    # the caller's environment holds another GATE_PY. Run on the hook's own lines, with the helper and the step stubbed.
    def test_g1_the_replay_gets_the_pinned_gate_python(self):
        lines = (HERE / "pre-push.sh").read_text().splitlines()
        at = lines.index('  GATE_PY="$(scripts/dev/gate-env-python.sh)"')
        self.assertEqual(lines[at + 1], "  export GATE_PY")
        start = lines.index("  ci_scripts_step() {")
        body = lines[at:at + 2] + lines[start:lines.index("  }", start) + 1] + ["  ci_scripts_step"]
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "scripts/dev").mkdir(parents=True)
            (d / "scripts/dev/gate-env-python.sh").write_text("#!/bin/sh\necho /pinned/gate/python\n")
            (d / "scripts/dev/gate-env-python.sh").chmod(0o755)
            (d / "scripts/dev/prepush_ci_step.sh").write_text('echo "replay saw GATE_PY=$GATE_PY"\n')
            done = subprocess.run(["bash", "-c", "set -euo pipefail\nbase=x\n" + "\n".join(body)], cwd=d,
                                  capture_output=True, text=True, env={**os.environ, "GATE_PY": "/caller/other"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("replay saw GATE_PY=/pinned/gate/python", done.stdout)

    # P4 (r2 gpt): the pre-push self-test step, run as pre-push.sh writes it,
    # prints the PyYAML hint and stops when PyYAML is missing; no traceback.
    def test_p4_the_self_test_step_without_yaml_prints_the_hint(self):
        pre_push = (HERE / "pre-push.sh").read_text().splitlines()
        # A stop-first step: its plain step line, then the call.
        at = pre_push.index('  step "CI-check gate self-tests"')
        self.assertEqual(pre_push[at + 1], "  ci_selftest_step")
        start = pre_push.index("  ci_selftest_step() {")
        body = pre_push[start:pre_push.index("  }", start) + 1]
        body.append("  ci_selftest_step")  # define it, then call it as the hook does
        self.assertTrue(any("test_prepush_ci_checks.py" in t for t in body), body)
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "hide").mkdir()
            (d / "hide/yaml.py").write_text("raise ImportError('hidden by P4')\n")
            (d / "scripts/dev").mkdir(parents=True)
            (d / "scripts/dev/test_prepush_ci_checks.py").write_text((HERE / "test_prepush_ci_checks.py").read_text())
            done = subprocess.run(["bash", "-c", "set -euo pipefail\n" + "\n".join(body) + "\necho AFTER"], cwd=d,
                                  capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(d / "hide")})
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("PyYAML is missing", done.stdout)
        self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertNotIn("AFTER", done.stdout)

    # P2
    def test_p2_the_rust_step_runs_the_derived_targets_with_all_features(self):
        f = Fixture()
        try:
            rec = f.marker("cargo")
            cargo = f.dir / "cargo"
            cargo.write_text(f"#!/bin/sh\necho \"$@\" >> {rec}\nexit 1\n")
            cargo.chmod(0o755)
            report = runner.run_rust(["a", "b"], cargo=str(cargo), repo=f.repo, merge_base=f.merge_base, base_tip=f.base_tip)
            calls = rec.read_text().splitlines()
            self.assertEqual(calls[0], "test --all-features --test a --test b")
            self.assertNotEqual(report.rc, 0)
            self.assertIn("MERGE-BASE", report.text)
        finally:
            f.close()

    # P3 (lead 2026-10-23, D-RUST): a failing Rust target is not rerun on the
    # merge-base; the step fails, says NOT COMPARABLE, and prints the exact
    # command that checks the base by hand.
    def test_p3_a_failing_rust_target_is_not_comparable_and_names_the_base_command(self):
        f = Fixture()
        try:
            rec = f.marker("cargo")
            cargo = f.dir / "cargo"
            cargo.write_text(f"#!/bin/sh\necho \"$@\" >> {rec}\nexit 1\n")
            cargo.chmod(0o755)
            report = runner.run_rust(["a", "b"], cargo=str(cargo), repo=f.repo, merge_base=f.merge_base, base_tip=f.base_tip)
            self.assertEqual(len(rec.read_text().splitlines()), 1, "no rerun on the merge-base")
            self.assertNotEqual(report.rc, 0)
            self.assertIn(f"NOT COMPARABLE ON MERGE-BASE {f.merge_base}", report.text)
            wt = f"../base-{f.merge_base[:12]}"
            self.assertIn(
                f"git worktree add --detach {wt} {f.merge_base} && "
                f"(cd {wt} && CARGO=spark-cargo spark-cargo test --all-features --test a --test b)",
                report.text,
            )
        finally:
            f.close()


class Scratch(unittest.TestCase):
    """The scratch directory keeps only `logs/`: every clone is a full checkout,
    and a failing push otherwise leaves gigabytes behind per run."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = pathlib.Path(self._tmp.name)
        self._patch = mock.patch.object(tempfile, "tempdir", str(self.tmpdir))
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()

    def scratch_dirs(self):
        return list(self.tmpdir.glob("prepush-ci-*"))

    def test_s1_a_failure_with_a_base_rerun_keeps_only_the_logs(self):
        f = Fixture(base={"chk.py": "raise SystemExit(1)"}, head={"chk.py": "raise SystemExit(1)"})
        try:
            report = f.run([line(f"{PY} chk.py"), line(py("pass"))])
        finally:
            f.close()
        self.assertIn("PRE-EXISTING ON MERGE-BASE", report.text, "the base rerun cloned base and head")
        [scratch] = self.scratch_dirs()
        self.assertEqual([p.name for p in scratch.iterdir()], ["logs"])
        self.assertTrue(report.failures[0].log.exists(), "the failing line's log is kept")
        self.assertIn(str(scratch), report.text)

    def test_s2_a_pass_leaves_no_scratch(self):
        f = Fixture()
        try:
            self.assertEqual(f.run([line(py("pass"))]).rc, 0)
        finally:
            f.close()
        self.assertEqual(self.scratch_dirs(), [])

    def test_s3_a_raising_base_rerun_still_drops_the_clones(self):
        f = Fixture(head={"chk.py": "raise SystemExit(1)"})
        try:
            with mock.patch.object(runner, "_base_rerun", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    f.run([line(f"{PY} chk.py")])
        finally:
            f.close()
        [scratch] = self.scratch_dirs()
        self.assertEqual([p.name for p in scratch.iterdir()], ["logs"])


def alive(pid):
    """Whether `pid` is a running process. A zombie is not: it has died and
    waits for its reaper, which for a killed line's grandchild is init, after
    the line itself was reaped; `kill(pid, 0)` still succeeds on it."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return process_state(pid) not in (None, "Z")


def process_state(pid):
    """The pid's one-letter state, or None once it has left the process table
    (it can be reaped between any two reads, so every read may find it gone)."""
    if pathlib.Path("/proc/self/stat").exists():
        try:
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            return None
        return stat.rsplit(")", 1)[1].split()[0]
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return state[:1] or None


def dead_within(pid, timeout_s=2.0):
    """Wait up to `timeout_s` for `pid` to stop running: SIGKILL delivery and
    reaping are asynchronous, so one immediate check races them."""
    deadline = time.monotonic() + timeout_s
    while alive(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


class Turn(unittest.TestCase):
    """One pre-push run at a time per user."""

    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": home.name})
        env.start()
        self.addCleanup(env.stop)

    def taker(self, then):
        """A process that waits for its turn, prints `in` and runs `then`."""
        code = (f"import sys, time, subprocess; sys.path.insert(0, {str(HERE)!r}); import run_prepush_ci_checks as r; "
                f"turn = r.wait_for_turn('/work/tree-b'); print('in', flush=True); {then}")
        proc = subprocess.Popen([PY, "-c", code], stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc

    def test_t1_a_second_run_names_the_holder_and_waits_for_it(self):
        held = runner.wait_for_turn("/work/tree-a")
        second = self.taker("pass")
        self.assertEqual(second.stdout.readline(), "CI script checks: waiting for another pre-push run "
                                                   f"(pid {os.getpid()}, /work/tree-a)\n")
        with self.assertRaises(subprocess.TimeoutExpired):
            second.wait(timeout=1)
        held.close()
        self.assertEqual(second.stdout.readline(), "in\n")

    def test_t2_a_check_that_outlives_a_killed_run_does_not_keep_the_turn(self):
        first = self.taker("c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'], "
                           "stdout=subprocess.DEVNULL); print(c.pid, flush=True); time.sleep(600)")
        self.assertEqual(first.stdout.readline(), "in\n")
        check = int(first.stdout.readline())
        self.addCleanup(os.kill, check, 9)
        first.kill()
        first.wait()
        self.assertTrue(alive(check))
        self.assertEqual(self.taker("pass").stdout.readline(), "in\n")

    def test_t3_without_file_locks_the_run_goes_on(self):
        with mock.patch.dict(sys.modules, {"fcntl": None}):
            self.assertIsNone(runner.wait_for_turn("/work/tree-a"))

    def test_t4_the_checks_run_while_main_holds_the_turn(self):
        others = []

        def checks(*_lines, **_bounds):
            others.append(self.taker("pass"))
            self.assertIn("waiting for another pre-push run", others[0].stdout.readline())
            return runner.Report(rc=0, text="")

        answers = {"yaml_status": lambda: "ok", "resolve_base_tip": lambda repo: "tip",
                   "resolve_gate_py": lambda lines, repo: (None, None), "run": checks}
        with mock.patch.multiple(runner, **answers):
            runner.main(["--merge-base", "base"])
        self.assertEqual(others[0].stdout.readline(), "in\n")

    def test_t5_an_interrupted_run_keeps_its_turn_until_its_checks_end(self):
        code = (f"import sys, pathlib; sys.path.insert(0, {str(HERE)!r}); import run_prepush_ci_checks as r\n"
                "r.yaml_status, r.resolve_base_tip = (lambda: 'ok'), (lambda repo: 'tip')\n"
                "r.resolve_gate_py = lambda lines, repo: (None, None)\n"
                "r._clone = r._reset = lambda *args, **bounds: None\n"
                "def check(*command):\n"
                "    print('checking', flush=True); return 0, sys.stdin.readline()\n"
                "def run(*lines, **bounds):\n"  # the real worker threads, with one check that waits for this test
                "    r._pool([r.parse('check')], repo='', commit='', ctx=dict(head='', merge_base='', base_tip=''),\n"
                "            tmp=pathlib.Path.home(), workers=1, executor=check, line_timeout_s=60, setup_s=60,\n"
                "            backstop_at=r.time.monotonic() + 60, backstop_s=60)\n"
                "r.run = run; r.main(['--merge-base', 'base'])")
        first = subprocess.Popen([PY, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        for cleanup in (first.stdin.close, first.stdout.close, first.stderr.close, first.wait, first.kill):
            self.addCleanup(cleanup)  # last added runs first: kill, wait, then the pipes
        self.assertIn("ok", first.stdout.readline())
        self.assertEqual(first.stdout.readline(), "checking\n")
        first.send_signal(signal.SIGINT)
        while not (line := first.stderr.readline()).startswith("KeyboardInterrupt"):
            self.assertTrue(line, "the run ended without an interrupt")
        second = self.taker("pass")
        self.assertIn("waiting for another pre-push run", second.stdout.readline())
        first.stdin.write("\n")  # the check ends, and the run with it
        first.stdin.flush()
        self.assertEqual(second.stdout.readline(), "in\n")

    def test_t6_the_pool_waits_without_asking_the_thread(self):
        """Ctrl-C inside either method makes Python before 3.13 forget a thread that still runs."""
        asked = mock.Mock(side_effect=AssertionError("the thread itself was asked whether it has ended"))

        def check(*_command):
            time.sleep(0.2)
            return 0, "checked"

        for name in ("_clone", "_reset"):
            patched = mock.patch.object(runner, name, lambda *_args, **_bounds: None)
            patched.start()
            self.addCleanup(patched.stop)
        with mock.patch.multiple(threading.Thread, is_alive=asked, join=asked):
            results = runner._pool(
                [runner.parse("check")], repo="", commit="", ctx={"head": "", "merge_base": "", "base_tip": ""},
                tmp=pathlib.Path(os.environ["HOME"]), workers=1, executor=check, line_timeout_s=60, setup_s=60,
                backstop_at=time.monotonic() + 60, backstop_s=60)
        self.assertEqual([(result.rc, result.output) for result in results], [(0, "checked")])


class GatePy(unittest.TestCase):
    """Rows written as "$GATE_PY" <script> need the gates' pinned interpreter. The runner resolves it as the
    pre-push hook does (scripts/dev/gate-env-python.sh); when it cannot, it stops with one setup error instead
    of letting every such row fail with "command not found" and read as a block of check failures."""

    def helper(self, tmp, body):
        p = pathlib.Path(tmp) / "helper.sh"
        p.write_text("#!/usr/bin/env bash\n" + body)
        return str(p)

    def test_g1_an_unready_gate_env_is_one_setup_error_naming_gate_py(self):
        with tempfile.TemporaryDirectory() as tmp:
            h = self.helper(tmp, 'echo "error: uv says why" >&2\necho "FAIL: the gate environment is missing" >&2\nexit 1\n')
            py_path, err = runner.resolve_gate_py(['"$GATE_PY" scripts/x.py\t1\tclosed'], pathlib.Path(tmp), {}, helper=h)
        self.assertIsNone(py_path)
        self.assertIn("GATE_PY", err)
        self.assertIn("error: uv says why; FAIL: the gate environment is missing", err)

    def test_g2_a_ready_gate_env_gives_its_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            h = self.helper(tmp, "echo /pinned/venv/bin/python\n")
            self.assertEqual(runner.resolve_gate_py(['"$GATE_PY" a.py\t1\tclosed'], pathlib.Path(tmp), {}, helper=h),
                             ("/pinned/venv/bin/python", None))

    def test_g3_a_set_gate_py_or_no_row_naming_it_asks_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            h = self.helper(tmp, "exit 1\n")  # would fail if it were called
            repo = pathlib.Path(tmp)
            self.assertEqual(runner.resolve_gate_py(['"$GATE_PY" a.py\t1\tclosed'], repo, {"GATE_PY": "/x/python"}, helper=h),
                             (None, None))
            self.assertEqual(runner.resolve_gate_py(["python3 a.py\t1\tclosed"], repo, {}, helper=h), (None, None))

    def test_g4_main_stops_before_any_row_on_the_setup_error(self):
        calls = []
        with mock.patch.object(runner, "yaml_status", return_value="PyYAML ok"), \
                mock.patch.object(runner, "resolve_base_tip", return_value="0" * 40), \
                mock.patch.object(runner, "resolve_gate_py", return_value=(None, "setup error: GATE_PY ...")), \
                mock.patch.object(runner, "run", side_effect=lambda *a, **k: calls.append(a)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = runner.main(["--merge-base", "HEAD"])
        self.assertEqual(rc, 2)
        self.assertEqual(calls, [], "no row may run after the setup error")
        errors = [line for line in out.getvalue().splitlines() if "setup error" in line]
        self.assertEqual(len(errors), 1, f"exactly one setup error line, got {errors}")
        self.assertIn("GATE_PY", errors[0])

    def test_g5_main_exports_the_resolved_interpreter_to_every_row(self):
        seen = []
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HOME": home}), \
                mock.patch.object(runner, "yaml_status", return_value="PyYAML ok"), \
                mock.patch.object(runner, "resolve_base_tip", return_value="0" * 40), \
                mock.patch.object(runner, "resolve_gate_py", return_value=("/pinned/venv/bin/python", None)), \
                mock.patch.object(runner, "run", side_effect=lambda *a, **k: seen.append(os.environ.get("GATE_PY"))
                                  or runner.Report(text="", rc=0)):
            os.environ.pop("GATE_PY", None)
            rc = runner.main(["--merge-base", "HEAD"])
        self.assertEqual(rc, 0)
        self.assertEqual(seen, ["/pinned/venv/bin/python"], "the rows must see the resolved interpreter")

    def test_g6_a_helper_that_hangs_is_the_same_setup_error(self):
        # The helper sleeps far past the bound, so this passes only if the bound itself ends the wait: without
        # the timeout the call would last the whole sleep and fail the elapsed check.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runner, "SETUP_TIMEOUT_S", 1):
            h = self.helper(tmp, "sleep 60\n")
            started = time.monotonic()
            py_path, err = runner.resolve_gate_py(['"$GATE_PY" a.py\t1\tclosed'], pathlib.Path(tmp), {}, helper=h)
            elapsed = time.monotonic() - started
        self.assertIsNone(py_path)
        self.assertIn("GATE_PY", err)
        self.assertLess(elapsed, 10, "the setup bound must end a hung helper")
