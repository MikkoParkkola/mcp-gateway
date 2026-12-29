#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for notes_refusals.py: a start-refusing upgrade item with no row in the release notes fails."""

import contextlib
import io
import pathlib
import re
import tempfile
import unittest

import notes_refusals as nr

GUIDE = """# Guide

## 1. One

**Startup:** no notice

Text.

## 2. Two (`x.y`)

**Startup:** prints a notice; refuses to start, only when `x.y` is empty or `a|b`; fails a backend

Text.

## 3. Three


**Startup:** refuses to start, naming the entry and the fix
Prose right under the marker; refuses to start, only when prose is read as a clause.

## 4. Four

**Startup:** refuses to start
"""
NOTES = f"Intro.\n\n{nr.HEAD}| [2](../UPGRADING-4.0.md#2-two-xy) | written by hand |\n\nMore.\n"


class Rows(unittest.TestCase):
    def test_each_item_without_a_row_is_missing(self):
        self.assertEqual(sorted(nr.missing(GUIDE, NOTES)), [3, 4])

    def test_the_condition_is_the_markers_own_or_the_title(self):
        items = nr.refusals(GUIDE)
        self.assertEqual(items[2][1], "`x.y` is empty or `a\\|b`")
        self.assertEqual((items[3][1], items[4][1]), ("Three", "Four"))
        self.assertNotIn(1, items)
        for detail, when in (("only for such a name", "T"), ("only while x is on", "while x is on"), ("if y", "y")):
            guide = f"## 5. T\n\n**Startup:** refuses to start, {detail}\n\nText.\n"
            self.assertEqual(nr.refusals(guide)[5][1], when, detail)

    def test_the_marker_is_one_line_after_any_blank_lines(self):
        # Item 3 has two blank lines before its marker and prose right after it.
        self.assertEqual(nr.refusals(GUIDE)[3], ("Three", "Three"))

    def test_an_item_with_no_valid_marker_is_refused(self):
        for text in ("Text.", "**Startup:** refuses the start"):
            with self.assertRaises(ValueError):
                nr.refusals(f"## 6. T\n\n{text}\n")

    def test_write_completes_the_table_and_keeps_every_hand_written_word(self):
        filled = nr.fill(GUIDE, NOTES)
        self.assertEqual(nr.missing(GUIDE, filled), {})
        self.assertIn("| written by hand |\n| [3](../UPGRADING-4.0.md#3-three) | Three |\n| [4]", filled)
        self.assertTrue(filled.endswith("\n\nMore.\n"))
        self.assertEqual(nr.fill(GUIDE, filled), filled)

    def test_notes_without_the_table_are_refused(self):
        with self.assertRaises(ValueError):
            nr.missing(GUIDE, "Intro.\n")


class Command(unittest.TestCase):
    def test_check_is_red_until_write_has_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, old = pathlib.Path(tmp), nr.ROOT
            for rel, text in ((nr.GUIDE, GUIDE), (nr.NOTES, NOTES)):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
            nr.ROOT = root
            try:
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(nr.main(["check"]), 1)
                    self.assertEqual(nr.main(["write"]), 0)
                    self.assertEqual(nr.main(["check"]), 0)
                self.assertIn("item 3 can refuse the start", out.getvalue())
            finally:
                nr.ROOT = old


class TheRepository(unittest.TestCase):
    def test_anchors_match_the_links_already_in_the_notes(self):
        guide = (nr.ROOT / nr.GUIDE).read_text(encoding="utf-8")
        titles = {int(n): t for n, t in re.findall(r"^## (\d+)\. (.+)$", guide, re.M)}
        links = re.findall(r"^\| \[(\d+)\]\(\.\./UPGRADING-4\.0\.md#([^)]+)\)", (nr.ROOT / nr.NOTES).read_text(encoding="utf-8"), re.M)
        self.assertGreater(len(links), 20)
        for number, link in links:
            self.assertEqual(link, nr.anchor(int(number), titles[int(number)]))


if __name__ == "__main__":
    unittest.main()
