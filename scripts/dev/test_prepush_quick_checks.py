#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for prepush-quick-checks.sh: each checker turns it red on a planted violation, and a clean commit passes.

One scratch repository holds a copy of this tree's scripts/ and a small src/; each row commits on its own branch."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/dev/prepush-quick-checks.sh"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

# One violation per checker: (path, text, the name the script gives the checker).
SIZE = ("src/big.rs", "// a line\n" * 801, "file size")
WALLCLOCK = ("src/clock_tests.rs", "fn t() {\n    let d = Duration::from_millis(50);\n}\n", "test wall-clock limits")
BACKTICKS = ("src/doc.rs", "/// Calls foo_bar first.\npub fn f() {}\n", "doc backticks")
NAMES = [v[2] for v in (SIZE, WALLCLOCK, BACKTICKS)]


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, env=ENV, check=True, capture_output=True, text=True).stdout.strip()


class QuickChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.repo = Path(cls.tmp.name).resolve() / "repo"
        shutil.copytree(REPO / "scripts", cls.repo / "scripts", ignore=shutil.ignore_patterns(".venv", "__pycache__"))
        (cls.repo / "scripts/dev/test-wallclock-ceilings.tsv").write_text("")
        (cls.repo / "src").mkdir()
        (cls.repo / "src/lib.rs").write_text("//! A crate.\n")
        git("init", "-q", "-b", "base", cwd=cls.repo)
        git("add", "-A", cwd=cls.repo)
        subprocess.run([sys.executable, "scripts/dev/check-file-size.py", "--update"], cwd=cls.repo, env=ENV, check=True,
                       capture_output=True)
        git("add", "-A", cwd=cls.repo)
        git("commit", "-qm", "base", cwd=cls.repo)

    def setUp(self):
        git("checkout", "-qfB", "row", "base", cwd=self.repo)

    def commit(self, *files):
        for path, text, *_ in files:
            (self.repo / path).write_text(text)
        git("add", "-A", cwd=self.repo)
        git("commit", "-qm", "row", cwd=self.repo)

    def run_script(self, commit="HEAD", base="base"):
        done = subprocess.run(["bash", SCRIPT, commit, base], cwd=self.repo, env=ENV, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def assert_red(self, files, names):
        self.commit(*files)
        rc, out = self.run_script()
        self.assertEqual(rc, 1, out)
        for path, *_ in files:
            self.assertIn(path, out)
        for name in NAMES:
            (self.assertIn if name in names else self.assertNotIn)(f"FAIL: {name}", out)

    def test_q1_a_file_over_the_ceiling_is_red(self):
        self.assert_red([SIZE], [SIZE[2]])

    def test_q2_an_unmarked_sub_second_limit_is_red(self):
        self.assert_red([WALLCLOCK], [WALLCLOCK[2]])

    def test_q3_a_doc_word_without_backticks_is_red(self):
        self.assert_red([BACKTICKS], [BACKTICKS[2]])

    def test_q4_two_failing_checkers_are_both_named(self):
        self.assert_red([SIZE, BACKTICKS], [SIZE[2], BACKTICKS[2]])

    def test_q5_a_clean_commit_passes(self):
        self.commit(("src/ok.rs", "/// Calls `foo_bar` first.\npub fn f() {}\n"))
        rc, out = self.run_script()
        self.assertEqual(rc, 0, out)
        self.assertEqual([n for n in NAMES if f"[quick] {n}" in out], NAMES, out)

    def test_q6_a_commit_that_is_not_checked_out_or_a_bad_base_is_refused(self):
        self.commit(("src/ok.rs", "pub fn f() {}\n"))
        for args in (("HEAD^", "base"), ("HEAD", "no-such-ref"), ("no-such-ref", "base")):
            with self.subTest(args):
                rc, out = self.run_script(*args)
                self.assertEqual(rc, 2, out)

    def test_q7_a_change_on_the_base_after_the_branch_point_is_not_this_commits(self):
        self.commit(("src/ok.rs", "pub fn f() {}\n"))
        git("branch", "-f", "moved", "base", cwd=self.repo)
        git("checkout", "-q", "moved", cwd=self.repo)
        self.commit(BACKTICKS)
        git("checkout", "-q", "row", cwd=self.repo)
        rc, out = self.run_script(base="moved")
        self.assertEqual(rc, 0, out)

    def test_q8_a_checker_that_cannot_run_warns_and_does_not_hide_a_finding(self):
        fork = git("rev-parse", "base", cwd=self.repo)
        for label, text in (("traceback", "raise RuntimeError('broken')\n"), ("syntax", "def\n"),
                            ("another exit", "raise SystemExit(3)\n")):
            for finding in ((), (SIZE,)):
                with self.subTest(label, finding=bool(finding)):
                    self.setUp()
                    self.commit(("scripts/dev/check-doc-backticks.py", text), *finding)
                    rc, out = self.run_script()
                    self.assertEqual(rc, len(finding), out)
                    self.assertIn("WARN: doc backticks could not run; CI judges it\n"
                                  f"  rerun: python3 scripts/dev/check-doc-backticks.py --base {fork}", out)
                    self.assertNotIn("FAIL: doc backticks", out)

    def test_q9_a_size_list_the_base_lacks_warns_unless_a_file_is_over(self):
        listed = "scripts/dev/file-size-baseline.txt"
        text = (self.repo / listed).read_text()
        git("rm", "-q", listed, cwd=self.repo)
        git("commit", "-qm", "no list", cwd=self.repo)
        git("branch", "-f", "unlisted", "row", cwd=self.repo)
        for finding in ((), (SIZE,)):
            with self.subTest(finding=bool(finding)):
                self.commit((listed, text), *finding)
                rc, out = self.run_script(base="unlisted")
                self.assertIn("FAIL cannot read the baseline", out)
                self.assertEqual((rc, "WARN: file size could not run" in out), (len(finding), not finding), out)


if __name__ == "__main__":
    unittest.main()
