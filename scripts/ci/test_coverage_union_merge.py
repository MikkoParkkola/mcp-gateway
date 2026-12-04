#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""U1-U3 and M1: execute the grade's union step and the real bundle/merge path."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPS = Path("target/llvm-cov-target/debug/deps")
PARTS = [f"lib-{k}" for k in range(1, 6)]
EXE = DEPS / "mcp_gateway-abc123"
# The fake coverage run "builds" the lib test executable, as a real run writes it: the helper moves only a binary
# newer than the run's start marker, into deps/pK/ under its own name. It touches until `find`, with the helper's own
# `-newer` test at the helper's resolution, sees it newer than the marker: newer by construction, never by timing.
FAKE_BUILD = (f"#!/bin/sh\nmarker=$(find {DEPS} -maxdepth 1 -name '.coverage-start.*')\n"
              f"until [ -n \"$(find {EXE} -newer \"$marker\")\" ]; do touch {EXE}; done\nexit 0\n")
FAKE_RUSTC = '''#!/bin/sh
case "$*" in
  -Vv) printf 'rustc 1.99.1\nrelease: 1.99.1\ncommit-hash: fixture-compiler\n' ;;
  '--print cfg --target x86_64-unknown-linux-gnu')
    printf 'unix\ntarget_os="linux"\ntarget_arch="x86_64"\n' ;;
  *) echo "unexpected rustc arguments: $*" >&2; exit 2 ;;
esac
'''


def write(root, name, content, executable=False):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if executable:
        path.chmod(0o755)
    return path


def copy_scripts(root, names):
    for name in names:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)


def fixture_env(root):
    write(root, "bin/rustc", FAKE_RUSTC, executable=True)
    (root / "runner-temp").mkdir(exist_ok=True)
    env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
           "RUNNER_TEMP": str(root / "runner-temp"), "COVERAGE_PARTS": "4",
           "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("MCP_GATEWAY_TEST_PART", None)
    return env


def run(argv, root, env):
    return subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True)


class UnionRows(unittest.TestCase):
    def union_run_text(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/coverage-probe.yml").read_text())
        steps = workflow.get("jobs", {}).get("linux-grade", {}).get("steps", [])
        matches = [s for s in steps if s.get("name") == "Lib test parts union"]
        self.assertTrue(matches, 'linux-grade is missing step "Lib test parts union"')
        self.assertEqual(len(matches), 1, "the union step must occur exactly once")
        command = matches[0].get("run")
        self.assertIsInstance(command, str, "the union step needs run: text")
        self.assertTrue(command.strip(), "the union step's run: text must not be empty")
        return command

    def fixture(self, root):
        copy_scripts(root, ["scripts/ci/coverage_shards.py", "scripts/ci/shard_tests.py",
                            "scripts/ci/lib_union.py", "scripts/dev/test_parts.py",
                            "scripts/dev/test_parts_expect.py",
                            "scripts/dev/check-orphan-test-modules.py"])
        write(root, "scripts/dev/test-parts-build.rs", "const N: u32 = 5;\n")
        write(root, "scripts/dev/test-parts-shared.txt", "")
        write(root, "scripts/dev/test-parts-ci.tsv",
              "config\tx86_64-unknown-linux-gnu\t--all-features\n")
        write(root, "scripts/dev/test-parts.tsv",
              "".join(f"src/part{k}\t{k}\n" for k in range(1, 6)))
        write(root, "Cargo.toml", '[package]\nname = "fixture"\n'
              'build = "scripts/dev/test-parts-build.rs"\n'
              'include = ["src/**", "scripts/dev/test-parts-build.rs"]\n'
              '[features]\ndefault = []\n')
        write(root, "src/lib.rs",
              "#![cfg_attr(tp_partial, allow(unused, unfulfilled_lint_expectations))]\n" +
              "".join(f"mod part{k};\n" for k in range(1, 6)))
        for k in range(1, 6):
            write(root, f"src/part{k}/mod.rs",
                  f"#[cfg(tp{k})]\n#[cfg(test)]\nmod tests {{\n"
                  "    #[test]\n    fn listed() {}\n}\n")
            write(root, f"shards/cov-shard-lib-{k}/tests.tsv",
                  f"unittests src/lib.rs\tpart{k}::tests::listed\tok\n"
                  "tests/x.rs\tintegration_only\tok\n")
        for part in ("int-a", "int-b", "sdk"):
            write(root, f"shards/cov-shard-{part}/tests.tsv",
                  "tests/x.rs\tintegration_only\tok\n"
                  "unittests src/lib.rs\tforeign_shard_test\tok\n")
        # The union step runs test_parts.py with the gates' pinned interpreter (tree-sitter) and everything else with
        # python3, as this test runs (it needs yaml, which that environment lacks). A wrapper, not a symlink: a venv's
        # python finds its packages only when called by its own path. The interpreter is found as the gates find
        # it: $GATE_PY where pre-push binds it (its CI-check replays run in scratch clones with no venv of their
        # own), else this checkout's synced venv (CI). Without either (a dev machine), this interpreter stands in
        # and must have tree-sitter itself.
        gate_python = Path(os.environ.get("GATE_PY") or ROOT / "scripts/gate-env/.venv/bin/python")
        python = root / "scripts/gate-env/.venv/bin/python"
        python.parent.mkdir(parents=True)
        target = gate_python if gate_python.exists() else Path(sys.executable)
        python.write_text(f'#!/bin/sh\nexec {shlex.quote(str(target))} "$@"\n')
        python.chmod(0o755)
        return fixture_env(root)

    def exercise(self, mutation=None):
        command = self.union_run_text()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = self.fixture(root)
            if mutation == "duplicate":
                path = root / "shards/cov-shard-lib-4/tests.tsv"
                with path.open("a") as stream:
                    stream.write("unittests src/lib.rs\tpart2::tests::listed\tok\n")
            elif mutation == "missing":
                shutil.rmtree(root / "shards/cov-shard-lib-5")
            return run(["bash", "-e", "-o", "pipefail", "-c", command], root, env)

    def test_u1_consistent_union_passes(self):
        done = self.exercise()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_u2_duplicate_names_test_and_both_parts(self):
        done = self.exercise("duplicate")
        output = done.stdout + done.stderr
        self.assertNotEqual(done.returncode, 0, "duplicate test in parts 2 and 4 was accepted")
        self.assertRegex(output, r"part2::tests::listed[^\n]*two parts: 2 and 4")

    def test_u3_missing_part_is_reported(self):
        done = self.exercise("missing")
        self.assertNotEqual(done.returncode, 0, "missing part 5 was accepted")
        self.assertIn("part 5 was not built", done.stdout + done.stderr)


class MergeRow(unittest.TestCase):
    def merge_fixture(self, root, rename):
        copy_scripts(root, ["scripts/ci/coverage_shard_merge.sh",
                            "scripts/ci/coverage_shards.py", "scripts/ci/shard_tests.py",
                            "scripts/ci/lib_union.py"])
        env = fixture_env(root)
        contents = {}
        for k, part in enumerate(PARTS, 1):
            leg = root / part
            copy_scripts(leg, ["scripts/ci/lib-parts.sh", "scripts/ci/coverage_shard_bundle.sh",
                               "scripts/ci/coverage_shards.py", "scripts/ci/shard_tests.py",
                               "scripts/ci/lib_union.py"])
            write(leg, "scripts/dev/test-parts-build.rs", "const N: u32 = 5;\n")
            write(leg, "scripts/ci/compile-cgroup.sh", '#!/bin/sh\nexec "$@"\n', True)
            write(leg, "fake-runner/python3", FAKE_BUILD, True)
            content = f"#!/bin/sh\n# distinct coverage executable for part {k}\nexit 0\n"
            write(leg, DEPS / "mcp_gateway-abc123", content, True)
            contents[f"p{k}/mcp_gateway-abc123"] = content
            write(leg, "target/llvm-cov-target/fixture.profraw", f"profile {k}\n")
            write(leg, "run.log", f"part {k} passed\n")
            write(leg, "tests.tsv", f"unittests src/lib.rs\tpart{k}::tests::listed\tok\n")
            if rename:
                helper_env = {**env, "PATH": f"{leg / 'fake-runner'}:{env['PATH']}"}
                done = run(["bash", "scripts/ci/lib-parts.sh", "cov", "4", part], leg, helper_env)
                self.assertEqual(done.returncode, 0, f"{part} helper: {done.stdout}{done.stderr}")
            # Real Python computes and verifies manifests; only the coverage runner is fake.
            done = run(["bash", "scripts/ci/coverage_shard_bundle.sh", part], leg, env)
            self.assertEqual(done.returncode, 0, f"{part} bundle: {done.stdout}{done.stderr}")
            shutil.copytree(leg / "bundle", root / "shards" / f"cov-shard-{part}")
        done = run(["bash", "scripts/ci/coverage_shard_merge.sh", *PARTS], root, env)
        return done, contents

    def test_m1_rename_bundle_merge_and_collision_control(self):
        for rename in (True, False):
            with self.subTest(rename=rename), TemporaryDirectory() as tmp:
                root = Path(tmp)
                done, contents = self.merge_fixture(root, rename)
                output = done.stdout + done.stderr
                if rename:
                    self.assertEqual(done.returncode, 0,
                                     "lib parts moved into deps/pK must merge successfully:\n" + output)
                    actual = {str(p.relative_to(root / DEPS)): p.read_text()
                              for p in (root / DEPS).rglob("*") if p.is_file()}
                    self.assertEqual(actual, contents, "merge must preserve all five deps/pK executables")
                    self.assertEqual(len(list((root / "target/llvm-cov-target").glob("*.profraw"))), 5)
                else:
                    self.assertNotEqual(done.returncode, 0, "unmoved colliding executables were accepted")
                    self.assertIn("mcp_gateway-abc123: coverage sections differ between shards", output)


# Find the helper's start marker from inside a fake runner (the helper has made it before it calls the runner).
FIND_MARKER = f"marker=$(find {DEPS} -maxdepth 1 -name '.coverage-start.*')\n"
FOUND_0 = "expected one lib test executable, found 0"


class StartMarkerTie(unittest.TestCase):
    """The helper keeps only an executable strictly newer than its start marker, so a fake build
    whose stamp ties the marker's must be refused, and the fixture's own fake build must never tie it."""

    def helper(self, root, runner, touch=None):
        """Run the helper for part lib-4 once, with `runner` as the fake coverage run and, if given, `touch`
        first on that run's PATH."""
        copy_scripts(root, ["scripts/ci/lib-parts.sh", "scripts/ci/coverage_shards.py",
                            "scripts/ci/shard_tests.py", "scripts/ci/lib_union.py"])
        write(root, "scripts/dev/test-parts-build.rs", "const N: u32 = 5;\n")
        write(root, "scripts/ci/compile-cgroup.sh", '#!/bin/sh\nexec "$@"\n', True)
        write(root, EXE, "#!/bin/sh\nexit 0\n", True)
        write(root, "fake-runner/python3", runner, True)
        if touch is not None:
            write(root, "fake-runner/touch", touch, True)
        env = fixture_env(root)
        env["PATH"] = f"{root / 'fake-runner'}:{env['PATH']}"
        return run(["bash", "scripts/ci/lib-parts.sh", "cov", "4", "lib-4"], root, env)

    def test_t2_an_executable_no_newer_than_the_marker_is_refused(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # The tie made on purpose, and both stamps recorded here: the helper removes its marker on exit.
            stamps = ('import os, sys; print(*(os.stat(p).st_mtime_ns for p in sys.argv[1:]))')
            tie = (f"#!/bin/sh\n{FIND_MARKER}touch -r \"$marker\" {EXE}\n"
                   f"{shlex.quote(sys.executable)} -c {shlex.quote(stamps)} \"$marker\" {EXE} > stamps.txt\n"
                   "exit 0\n")
            done = self.helper(root, tie)
            marker_ns, exe_ns = (root / "stamps.txt").read_text().split()
            self.assertEqual(marker_ns, exe_ns, "premise: the fake build did not tie the marker's stamp")
            self.assertNotEqual(done.returncode, 0, "an executable as old as the marker was taken as this run's")
            self.assertIn(FOUND_0, done.stderr)

    def test_t2_twin_the_fixtures_build_is_taken_and_moved(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            done = self.helper(root, FAKE_BUILD)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertTrue((root / DEPS / "p4" / EXE.name).is_file(), "the executable was not moved to p4")

    def test_t4_a_first_stamp_that_ties_the_marker_still_ends_newer(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = shutil.which("touch")
            calls = root / "touch-calls"
            # The first touch ties the marker; every later one comes a second after it.
            touch = (f"#!/bin/sh\necho x >> {calls}\n"
                     f"if [ \"$(wc -l < {calls})\" -eq 1 ]; then\n  {FIND_MARKER}"
                     f"  exec {real} -r \"$marker\" \"$@\"\nfi\nsleep 1\nexec {real} \"$@\"\n")
            done = self.helper(root, FAKE_BUILD, touch)
            self.assertNotIn(FOUND_0, done.stderr, "a fake build whose first stamp tied the marker was refused")
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertTrue((root / DEPS / "p4" / EXE.name).is_file(), "the executable was not moved to p4")
            self.assertEqual(len(calls.read_text().splitlines()), 2, "the fake build touched other than twice")


if __name__ == "__main__":
    unittest.main()
