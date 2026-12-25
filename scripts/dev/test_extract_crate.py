#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/dev/extract_crate.py, on a small tree. Run: python3 scripts/dev/test_extract_crate.py"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extract_crate as tool  # noqa: E402

MANIFEST = """[package]
name = "mcp-gateway"
version = "4.0.0"
edition = "2024"
rust-version = "1.95"
authors = ["A"]
license = "X"
repository = "https://example.com"

[workspace]
members = [
    "crates/gateway-core",
]

[dependencies]
serde = { version = "1.0", features = ["derive"] }
other-thing = "2"

[features]
default = ["leaf"]
leaf = []

[lints.rust]
unsafe_code = "deny"

[lints.clippy]
pedantic = "warn"
"""
FILES = {
    "Cargo.toml": MANIFEST,
    "src/lib.rs": '#[doc(hidden)]\npub mod top;\n#[cfg(feature = "leaf")]\npub mod leaf;\npub(crate) mod base;\nmod busy;\n',
    "src/top.rs": 'use crate::base::Value;\npub mod part;\n\n#[cfg(tp3)]\n#[cfg(test)]\n#[path = "top_tests.rs"]\nmod tests;\n',
    "src/top_tests.rs": 'const X: &str = include_str!("../data/x.txt");\nuse crate::top::part;\n',
    "src/top/part.rs": "pub struct Part;\n",
    "src/base/mod.rs": "use serde::Serialize;\npub(crate) struct Value;\nimpl Value {\n    pub(super) fn x() {}\n}\n",
    "src/leaf/mod.rs": "/// ```\n/// mcp_gateway::leaf::leaf();\n/// ```\npub fn leaf() {}\n",
    "src/busy.rs": "use crate::top::part;\n",
    "scripts/dev/test-parts.tsv": "src\t3\nsrc/top\t2\nsrc/topmost\t1\n",
}


class Extract(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name, text in FILES.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        for args in (("init", "-q"), ("add", "-A")):
            subprocess.run(["git", "-C", str(self.root), *args], check=True)
        self.enterContext(mock.patch.dict(tool.ABOUT, {"top": "T", "base": "B", "leaf": "L", "busy": "U"}))

    def read(self, name: str) -> str:
        return (self.root / name).read_text(encoding="utf-8")

    def test_a_folder_module_stays_where_it_is(self) -> None:
        tool.extract(self.root, "base")
        self.assertIn("pub(crate) use mcp_gateway_base as base;", self.read("src/lib.rs"))
        self.assertIn("pub struct Value;", self.read("src/base/mod.rs"))
        self.assertIn("pub(super) fn x()", self.read("src/base/mod.rs"))
        made = tomllib.loads(self.read("src/base/Cargo.toml"))
        self.assertEqual(made["lib"]["path"], "mod.rs")
        self.assertEqual(list(made["dependencies"]), ["serde"])
        self.assertEqual(made["lints"]["rust"]["unsafe_code"], "deny")
        self.assertNotIn("missing_docs", made["lints"]["rust"])

    def test_a_file_module_folds_into_its_folder_with_its_tests(self) -> None:
        tool.extract(self.root, "base")
        tool.extract(self.root, "top")
        self.assertFalse((self.root / "src/top.rs").exists())
        self.assertEqual(self.read("src/top/mod.rs"), "use mcp_gateway_base::Value;\npub mod part;\n\n#[cfg(test)]\nmod tests;\n")
        self.assertEqual(self.read("src/top/tests.rs"), 'const X: &str = include_str!("../../data/x.txt");\nuse crate::part;\n')
        made = tomllib.loads(self.read("src/top/Cargo.toml"))
        self.assertEqual(made["dependencies"], {"mcp-gateway-base": {"path": "../base", "version": "4.0.0"}})
        self.assertEqual(made["lints"]["rust"]["missing_docs"], "warn")
        self.assertEqual(self.read("scripts/dev/test-parts.tsv"), "src\t3\nsrc/topmost\t1\n")

    def test_a_gated_module_becomes_an_optional_crate(self) -> None:
        tool.extract(self.root, "leaf")
        root = tomllib.loads(self.read("Cargo.toml"))
        self.assertTrue(root["dependencies"]["mcp-gateway-leaf"]["optional"])
        self.assertEqual(root["features"]["leaf"], ["dep:mcp-gateway-leaf"])
        self.assertIn("/// mcp_gateway_leaf::leaf();", self.read("src/leaf/mod.rs"))
        self.assertIn('#[cfg(feature = "leaf")]\npub use mcp_gateway_leaf as leaf;', self.read("src/lib.rs"))

    def test_a_module_that_names_the_library_is_refused_untouched(self) -> None:
        with self.assertRaisesRegex(tool.Refusal, "still names the library"):
            tool.extract(self.root, "busy")
        self.assertEqual({n: self.read(n) for n in FILES}, FILES)

    def test_a_second_run_changes_nothing(self) -> None:
        tool.extract(self.root, "base")
        before = {p: p.read_text() for p in self.root.rglob("*.*") if p.is_file() and ".git" not in p.parts}
        self.assertIn("already", tool.extract(self.root, "base"))
        self.assertEqual(before, {p: p.read_text() for p in before})

    def test_drift_is_named(self) -> None:
        tool.extract(self.root, "base")
        self.assertEqual(tool.problems(self.root), [])
        path = self.root / "Cargo.toml"
        path.write_text(self.read("Cargo.toml").replace('"4.0.0"\nedition', '"4.0.1"\nedition').replace('serde = { version = "1.0"', 'serde = { version = "1.1"'), encoding="utf-8")
        self.assertEqual(len(tool.problems(self.root)), 2)
        tool.sync(self.root)
        self.assertEqual(tool.problems(self.root), [])
        self.assertEqual(tomllib.loads(self.read("Cargo.toml"))["dependencies"]["mcp-gateway-base"]["version"], "4.0.1")
        self.assertEqual(tomllib.loads(self.read("src/base/Cargo.toml"))["dependencies"]["serde"]["version"], "1.1")


if __name__ == "__main__":
    unittest.main()
