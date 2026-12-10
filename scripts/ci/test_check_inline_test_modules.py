# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for check-inline-test-modules.py: test code CodeQL scans because its file
name is a product name. Each row builds a small git tree in a tempdir with the
repository's own codeql.yml, so the globs are the real ones."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCRIPT = HERE / "check-inline-test-modules.py"
WORKFLOW = ".github/" + "workflows/codeql.yml"
ALLOWLIST = "scripts/ci/inline-test-modules.txt"


class InlineTestModules(unittest.TestCase):
    def tree(self, files: dict[str, str], allowlist: str = "") -> Path:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / WORKFLOW).parent.mkdir(parents=True)
        shutil.copy(REPO / WORKFLOW, root / WORKFLOW)
        (root / ALLOWLIST).parent.mkdir(parents=True)
        (root / ALLOWLIST).write_text(allowlist)
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        return root

    def run_check(self, root: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=root, capture_output=True, text=True)

    def test_a_new_inline_cfg_test_mod_is_refused(self):
        run = self.run_check(self.tree({"src/a.rs": "fn f() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n"}))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("src/a.rs", run.stdout)
        self.assertIn("move the tests to a_tests.rs", run.stdout)

    def test_an_allowlisted_inline_mod_passes(self):
        root = self.tree({"src/a.rs": "#[cfg(test)]\nmod tests {}\n"}, allowlist="src/a.rs:tests\n")
        run = self.run_check(root)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_stale_allowlist_entry_is_refused(self):
        root = self.tree({"src/a.rs": "fn f() {}\n"}, allowlist="src/a.rs:tests\n")
        run = self.run_check(root)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("drop it from the list", run.stdout)

    def test_a_cfg_test_mod_loading_tests_rs_passes(self):
        root = self.tree({"src/a/mod.rs": "#[cfg(test)]\nmod tests;\n", "src/a/tests.rs": "#[test]\nfn t() {}\n"})
        run = self.run_check(root)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_cfg_test_file_mod_with_a_product_name_is_refused(self):
        root = self.tree({"src/a/mod.rs": "#[cfg(test)]\nmod foo;\n", "src/a/foo.rs": "#[test]\nfn t() {}\n"})
        run = self.run_check(root)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("src/a/mod.rs:foo", run.stdout)
        self.assertIn("move the tests to foo_tests.rs", run.stdout)

    def test_a_cfg_test_file_mod_loading_a_tests_file_passes(self):
        root = self.tree({
            "src/a/mod.rs": '#[cfg(tp5)]\n#[cfg(test)]\n#[path = "foo_tests.rs"]\nmod foo;\n',
            "src/a/foo_tests.rs": "#[test]\nfn t() {}\n",
        })
        run = self.run_check(root)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_non_test_inline_mod_passes(self):
        root = self.tree({"src/a.rs": "#[cfg(feature = \"x\")]\nmod inner {\n    fn f() {}\n}\n#[cfg(test)]\nfn helper() {}\nmod other {}\n"})
        run = self.run_check(root)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_second_inline_test_module_in_an_allowlisted_file_is_refused(self):
        root = self.tree({"src/a.rs": "#[cfg(test)]\nmod tests {}\n#[cfg(test)]\nmod more {}\n"}, allowlist="src/a.rs:tests\n")
        run = self.run_check(root)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a.rs:more:", run.stdout)

    def test_a_path_with_a_space_is_read_whole(self):
        run = self.run_check(self.tree({"src/a b.rs": "#[cfg(test)]\nmod tests {}\n"}))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a b.rs:tests:", run.stdout)

    def test_a_missing_module_file_is_a_failure_and_the_run_goes_on(self):
        run = self.run_check(self.tree({"src/a/mod.rs": "#[cfg(test)]\nmod gone;\n", "src/b.rs": "#[cfg(test)]\nmod tests {}\n"}))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a/mod.rs:gone: no file found", run.stdout)
        self.assertIn("FAIL src/b.rs:tests:", run.stdout)

    def commit(self, root: Path) -> None:
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base"], cwd=root, check=True)

    def test_an_entry_added_to_the_list_in_a_change_is_refused(self):
        root = self.tree({"src/a.rs": "#[cfg(test)]\nmod tests {}\n", "src/b.rs": "#[cfg(test)]\nmod tests {}\n"},
                         allowlist="src/a.rs:tests\n")
        self.commit(root)
        (root / ALLOWLIST).write_text("src/a.rs:tests\nsrc/b.rs:tests\n")
        run = self.run_check(root, "--base", "HEAD")
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/b.rs:tests: added to", run.stdout)

    def test_a_removal_or_a_base_without_a_list_passes(self):
        root = self.tree({"src/a.rs": "fn f() {}\n"}, allowlist="src/a.rs:tests\n")
        self.commit(root)
        (root / ALLOWLIST).write_text("")
        self.assertEqual(self.run_check(root, "--base", "HEAD").returncode, 0)
        subprocess.run(["git", "rm", "-qf", ALLOWLIST], cwd=root, check=True)
        self.commit(root)
        (root / ALLOWLIST).parent.mkdir(parents=True, exist_ok=True)
        (root / ALLOWLIST).write_text("")
        self.assertEqual(self.run_check(root, "--base", "HEAD").returncode, 0)

    def test_an_explicit_test_module_inside_a_test_fn_or_test_file_is_found(self):
        run = self.run_check(self.tree({
            "src/a.rs": "#[cfg(test)]\nfn f() {\n    #[cfg(test)]\n    mod inner {}\n}\n",
            "src/b.rs": "#![cfg(test)]\n#[cfg(test)]\nmod tests {}\n",
        }))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a.rs:inner:", run.stdout)
        self.assertIn("FAIL src/b.rs:tests:", run.stdout)

    def test_a_twin_module_under_one_key_needs_its_own_entry(self):
        twins = "#[cfg(all(test, unix))]\nmod tests {}\n#[cfg(all(test, windows))]\nmod tests {}\n"
        run = self.run_check(self.tree({"src/a.rs": twins}, allowlist="src/a.rs:tests\n"))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a.rs:tests:", run.stdout)
        self.assertEqual(self.run_check(self.tree({"src/a.rs": twins}, allowlist="src/a.rs:tests\nsrc/a.rs:tests\n")).returncode, 0)

    def test_a_second_copy_of_a_listed_entry_added_in_a_change_is_refused(self):
        twins = "#[cfg(all(test, unix))]\nmod tests {}\n#[cfg(all(test, windows))]\nmod tests {}\n"
        root = self.tree({"src/a.rs": twins}, allowlist="src/a.rs:tests\n")
        self.commit(root)
        (root / ALLOWLIST).write_text("src/a.rs:tests\nsrc/a.rs:tests\n")
        run = self.run_check(root, "--base", "HEAD")
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a.rs:tests: added to", run.stdout)

    def test_an_unreadable_base_list_fails_closed(self):
        root = self.tree({"src/a.rs": "#[cfg(test)]\nmod tests {}\n", "src/b.rs": "#[cfg(test)]\nmod tests {}\n"},
                         allowlist="src/a.rs:tests\n")
        self.commit(root)
        blob = subprocess.run(["git", "rev-parse", f"HEAD:{ALLOWLIST}"], cwd=root, capture_output=True, text=True,
                              check=True).stdout.strip()
        (root / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        (root / ALLOWLIST).write_text("src/a.rs:tests\nsrc/b.rs:tests\n")
        run = self.run_check(root, "--base", "HEAD")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("cannot read", run.stderr)

    def test_write_with_a_missing_module_and_no_list_reports_and_writes_nothing(self):
        root = self.tree({"src/a/mod.rs": "#[cfg(test)]\nmod gone;\n"})
        (root / ALLOWLIST).unlink()
        run = self.run_check(root, "--write")
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a/mod.rs:gone: no file found", run.stdout)
        self.assertNotIn("Traceback", run.stderr)
        self.assertFalse((root / ALLOWLIST).exists())

    def test_an_inner_cfg_test_marks_its_inline_module(self):
        run = self.run_check(self.tree({"src/a.rs": "mod fixtures {\n    #![cfg(test)]\n    fn f() {}\n}\n"}))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("FAIL src/a.rs:fixtures:", run.stdout)

    def test_a_file_module_inside_an_inline_test_module_is_a_test_module(self):
        root = self.tree({
            "src/a/mod.rs": "#[cfg(test)]\nmod fixtures {\n    mod helpers;\n}\n",
            "src/a/fixtures/helpers.rs": "fn h() {}\n",
        })
        run = self.run_check(root)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("mod fixtures::helpers loads src/a/fixtures/helpers.rs", run.stdout)

    def test_write_records_findings_sorted(self):
        root = self.tree({
            "src/b.rs": "#[cfg(test)]\nmod tests {}\n",
            "src/a/mod.rs": "#[cfg(test)]\nmod foo;\n",
            "src/a/foo.rs": "",
        })
        run = self.run_check(root, "--write")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual((root / ALLOWLIST).read_text(), "src/a/mod.rs:foo\nsrc/b.rs:tests\n")
        self.assertEqual(self.run_check(root).returncode, 0)


if __name__ == "__main__":
    unittest.main()
