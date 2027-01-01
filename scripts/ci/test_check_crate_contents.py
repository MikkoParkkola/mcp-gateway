#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Self-test of check_crate_contents.py on a small crate."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "check_crate_contents", Path(__file__).resolve().parent / "check_crate_contents.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

TREE = {
    "Cargo.toml": '[package]\nname = "x"\nbuild = "tools/build.rs"\n',
    "tools/build.rs": "fn main() {}\n",
    "examples/demo.rs": "fn main() {}\n",
    "src/gateway/ui/shell/app.js": "app",
    "src/gateway/ui/shell/index.html": "page",
    "src/main.rs": "fn main() {}\n",
    "src/lib.rs": (
        "mod plain;\n"
        '#[cfg(feature = "extra")]\nmod optional;\n'
        "#[cfg(windows)]\nmod on_windows;\n"
        '#[cfg(target_os = "macos")]\nmod on_macos;\n'
        '#[cfg(all(\n    test,\n    feature = "extra"\n))]\nmod helper;\n'
        "#[cfg(test)]\nmod lib_tests;\n"
    ),
    "src/plain.rs": (
        'const A: &str = include_str!("data.txt");\n'
        '    // include_str!("corpus.txt")\n'
        "#[cfg(test)]\nmod tests {\n"
        '    const R: &str = env!("CARGO_MANIFEST_DIR");\n}\n'
    ),
    "src/data.txt": "data",
    "src/corpus.txt": "for tests",
    "src/optional.rs": "",
    "src/on_windows.rs": "",
    "src/on_macos.rs": "",
    "src/helper.rs": "",
    "src/lib_tests.rs": 'const B: &str = include_str!("corpus.txt");\n',
}
TESTS_ONLY = ("src/lib_tests.rs", "src/corpus.txt", "src/helper.rs")


class CrateContents(unittest.TestCase):
    def judge(self, left_out=TESTS_ONLY, changed=None, **limits):
        """The problems of a crate of TREE plus `changed`, without the files in `left_out`."""
        tree = TREE | (changed or {})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            crate = Path(tmp) / "x-1.0.0.crate"
            with tarfile.open(crate, "w:gz") as archive:
                for name, text in tree.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                    if name not in left_out:
                        archive.add(path, f"x-1.0.0/{name}")
            for command in (["init", "-q"], ["add", "-A"]):
                subprocess.run(["git", "-C", str(root), *command], check=True)
            with contextlib.redirect_stdout(io.StringIO()):
                return check.problems(crate, root, **({"leftovers": 0} | limits))

    def assert_only(self, found, text):
        self.assertEqual(len(found), 1, found)
        self.assertIn(text, found[0])

    def test_a_crate_without_its_tests_passes(self):
        self.assertEqual(self.judge(), [])

    def test_a_crate_above_the_limit_fails(self):
        self.assert_only(self.judge(limit=10), "above 10")

    def test_the_limit_leaves_room_below_the_registrys(self):
        self.assertLessEqual(check.LIMIT, 8_000_000)

    def test_each_kind_of_product_file_is_missed(self):
        for name in ("src/plain.rs", "src/optional.rs", "src/on_windows.rs", "src/on_macos.rs", "src/data.txt",
                     "src/gateway/ui/shell/app.js", "examples/demo.rs"):
            with self.subTest(name):
                self.assert_only(self.judge(left_out=(*TESTS_ONLY, name)), f"missing from the crate: {name} ")

    def test_product_code_that_reads_the_source_tree_fails(self):
        found = self.judge(changed={"src/optional.rs": '\nconst R: &str = env!("CARGO_MANIFEST_DIR");\n'})
        self.assert_only(found, "src/optional.rs:2: product code names CARGO_MANIFEST_DIR")

    def test_a_missing_file_fails_however_a_shipped_source_names_it(self):
        for line, name in (('const A: &str = include_str!(r"raw.txt");', "src/raw.txt"),
                           ('const A: &str = include_str!(concat!("deep/", "joined.txt"));', "src/deep/joined.txt"),
                           ('const A: &str = include_str!("default profile.json");', "src/default profile.json"),
                           ('include!("code.rs");', "src/code.rs"),
                           ('#[cfg_attr(windows, path = "elsewhere.rs")]\nmod other;', "src/elsewhere.rs")):
            with self.subTest(line):
                changed = {"src/on_windows.rs": line + "\n", name: ""}
                self.assertEqual(self.judge(changed=changed), [])
                self.assert_only(self.judge(left_out=(*TESTS_ONLY, name), changed=changed), f"missing from the crate: {name} ")

    def test_a_missing_build_script_or_web_ui_fails(self):
        self.assert_only(self.judge(left_out=(*TESTS_ONLY, "tools/build.rs")), "the build script (tools/build.rs)")
        self.assert_only(self.judge(changed={"Cargo.toml": '[package]\nname = "x"\n'}), "Cargo.toml names none")
        with unittest.mock.patch.object(check, "UI_FOLDER", "src/gateway/ui/moved"):
            self.assert_only(self.judge(), "src/gateway/ui/moved, which the build script embeds")

    def test_an_integration_test_in_the_crate_fails(self):
        self.assert_only(self.judge(changed={"tests/serves.rs": ""}), "tests/serves.rs is a test")

    def test_a_new_leftover_fails_and_a_recorded_one_does_not(self):
        shipped_helper = ("src/lib_tests.rs", "src/corpus.txt")
        self.assert_only(self.judge(left_out=shipped_helper), "src/helper.rs")
        self.assertEqual(self.judge(left_out=shipped_helper, leftovers=1), [])

    def test_a_glob_that_names_no_file_or_several_is_refused_in_words(self):
        with tempfile.TemporaryDirectory() as tmp:
            one, two = Path(tmp) / "x-1.0.0.crate", Path(tmp) / "x-1.0.1.crate"
            one.touch()
            two.touch()
            for args in ([f"{tmp}/none-*.crate"], [str(one), str(two)], []):
                with self.subTest(args), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(check.main(args), 2)
                    self.assertIn("::error::expected exactly one existing .crate file", out.getvalue())


if __name__ == "__main__":
    unittest.main()
