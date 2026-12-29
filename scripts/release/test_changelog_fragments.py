#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for changelog_fragments.py: assembly output and the PR check."""

import contextlib
import hashlib
import importlib.util
import io
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "changelog_fragments", pathlib.Path(__file__).with_name("changelog_fragments.py")
)
cf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cf)

CHANGELOG = """# Changelog

## [Unreleased]

<!-- note -->

### Highlights

Prose.

### Added

- existing added (#1)

### Fixed

- existing fix (#2)

## [1.0.0] - 2026-01-01

### Added

- old (#0)
"""

EXPECTED = """# Changelog

## [Unreleased]

<!-- note -->

### Highlights

Prose.

### Added

- existing added (#1)
- new feature (#9)
- second feature
  wrapped line (#10)

### Fixed

- existing fix (#2)
- a fix (#11)

### Security

- a hardening (#12)

## [1.0.0] - 2026-01-01

### Added

- old (#0)
"""


class Assemble(unittest.TestCase):
    def test_fragments_land_in_their_subsections_in_number_order(self):
        fragments = {
            "10.added.md": "- second feature\n  wrapped line (#10)\n",
            "9.added.md": "- new feature (#9)\n",
            "11.fixed.md": "- a fix (#11)\n",
            "12.security.md": "- a hardening (#12)\n",
        }
        self.assertEqual(cf.assemble(CHANGELOG, fragments), EXPECTED)

    def test_suffixed_fragments_follow_their_number_in_suffix_order(self):
        fragments = {
            "9-10.added.md": "- c (#9)\n",
            "9-2.added.md": "- b (#9)\n",
            "9.added.md": "- a (#9)\n",
            "10.added.md": "- d (#10)\n",
        }
        got = cf.assemble(CHANGELOG, fragments)
        self.assertIn("- a (#9)\n- b (#9)\n- c (#9)\n- d (#10)\n", got)

    def test_an_unbulleted_fragment_renders_as_its_own_bullet(self):
        fragments = {
            "9.added.md": "- a (#9)\n",
            "10.added.md": "A plain sentence\nthat wraps.\n\nA second paragraph.\n",
            "11.added.md": "<!-- note -->\n\nA sentence after a comment.\n",
            "12.added.md": "<!-- one\ntwo -->\nA sentence after a long comment.\n",
        }
        got = cf.assemble(CHANGELOG, fragments)
        self.assertIn(
            "- existing added (#1)\n- a (#9)\n- A plain sentence\n  that wraps.\n\n"
            "  A second paragraph.\n<!-- note -->\n\n- A sentence after a comment.\n"
            "<!-- one\ntwo -->\n- A sentence after a long comment.\n\n### Fixed",
            got,
        )

    def test_a_bulleted_fragment_is_kept_as_written(self):
        fragments = {
            "9.added.md": "<!-- note -->\n\n- b (#9)\n  more\n",
            "10.added.md": "* star (#10)\n",
            "11.added.md": "+ plus (#11)\n",
            "12.added.md": "1. one (#12)\n",
        }
        got = cf.assemble(CHANGELOG, fragments)
        self.assertIn(
            "- existing added (#1)\n<!-- note -->\n\n- b (#9)\n  more\n* star (#10)\n"
            "+ plus (#11)\n1. one (#12)\n\n### Fixed",
            got,
        )

    def test_no_fragments_changes_nothing(self):
        self.assertEqual(cf.assemble(CHANGELOG, {}), CHANGELOG)
        # Right after a release there may be no Unreleased heading yet.
        released = CHANGELOG.replace("## [Unreleased]", "## [1.1.0] - 2026-02-01")
        self.assertEqual(cf.assemble(released, {}), released)

    def test_an_empty_subsection_keeps_its_blank_line(self):
        text = "## [Unreleased]\n\n### Added\n\n### Fixed\n\n- f\n\n## [1]\n"
        got = cf.assemble(text, {"3.added.md": "- a\n"})
        self.assertEqual(got, "## [Unreleased]\n\n### Added\n\n- a\n\n### Fixed\n\n- f\n\n## [1]\n")

    def test_a_missing_subsection_is_created_in_order(self):
        got = cf.assemble(CHANGELOG, {"4.changed.md": "- c (#4)\n"})
        self.assertIn("- existing added (#1)\n\n### Changed\n\n- c (#4)\n\n### Fixed", got)

    def test_fragments_after_a_release_open_a_new_unreleased_section(self):
        released = "# Changelog\n\n## [1.1.0] - 2026-02-01\n\n- x\n"
        got = cf.assemble(released, {"5.fixed.md": "- y (#5)\n"})
        self.assertEqual(got, "# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- y (#5)\n\n## [1.1.0] - 2026-02-01\n\n- x\n")

    def test_released_sections_are_untouched(self):
        got = cf.assemble(CHANGELOG, {"9.removed.md": "- gone (#9)\n"})
        self.assertTrue(got.endswith("## [1.0.0] - 2026-01-01\n\n### Added\n\n- old (#0)\n"))
        self.assertIn("### Removed\n\n- gone (#9)\n\n### Fixed", got)

    def test_an_unreleased_heading_inside_a_code_fence_is_not_the_unreleased_section(self):
        text = "# Changelog\n\n```\n## [Unreleased]\n```\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
        got = cf.assemble(text, {"5.fixed.md": "- y (#5)\n"})
        self.assertEqual(
            got,
            "# Changelog\n\n```\n## [Unreleased]\n```\n\n## [Unreleased]\n\n### Fixed\n\n- y (#5)\n\n"
            "## [1.0.0] - 2026-01-01\n\n- old\n",
        )

    def test_a_repeated_subsection_name_ends_the_first_one_at_the_next_heading(self):
        text = "## [Unreleased]\n\n### Fixed\n\n- f1\n\n### Added\n\n- a1\n\n### Fixed\n\n- f2\n\n## [1.0.0]\n"
        got = cf.assemble(text, {"3.added.md": "- a2\n"})
        self.assertIn("### Added\n\n- a1\n- a2\n\n### Fixed\n\n- f2\n", got)

    def test_a_subsection_heading_inside_a_code_fence_is_not_a_subsection(self):
        text = "## [Unreleased]\n\n```\n### Added\n```\n\n## [1.0.0]\n"
        got = cf.assemble(text, {"3.added.md": "- a\n"})
        self.assertEqual(got, "## [Unreleased]\n\n```\n### Added\n```\n\n### Added\n\n- a\n\n## [1.0.0]\n")


class AsSection(unittest.TestCase):
    """A prerelease's section: the assembled entries under a dated heading, no fragment deleted."""

    FRAGMENTS = {"9.added.md": "- new feature (#9)\n"}
    PREFACE = "> **Pre-release.** Included again in 1.1.0, which is cumulative; this section is history."

    def section(self, changelog=CHANGELOG, tags=frozenset()):
        return cf.as_section(changelog, self.FRAGMENTS, "1.1.0-beta.1", "2026-02-02", set(tags))

    def test_the_entries_sit_under_a_dated_heading_with_the_history_preface(self):
        got = self.section()
        head = f"## [Unreleased]\n\n<!-- note -->\n\n### Highlights\n\nProse.\n\n### Added\n\n- existing added (#1)\n"
        self.assertIn(head + "\n### Fixed\n\n- existing fix (#2)\n\n## [1.1.0-beta.1] - 2026-02-02\n\n" + self.PREFACE + "\n\n<!-- note -->", got)
        self.assertIn("### Added\n\n- existing added (#1)\n- new feature (#9)\n\n### Fixed", got.split("## [1.1.0-beta.1]")[1])

    def test_unreleased_and_the_released_sections_are_as_they_were(self):
        got = self.section()
        self.assertTrue(got.startswith(CHANGELOG.split("## [1.0.0]")[0]))
        self.assertTrue(got.endswith("## [1.0.0] - 2026-01-01\n\n### Added\n\n- old (#0)\n"))
        self.assertNotIn("new feature", got.split("## [1.1.0-beta.1]")[0])

    def test_a_section_of_that_version_is_replaced_in_place(self):
        stale = CHANGELOG.replace("## [1.0.0]", "## [1.1.0-beta.1] - 2026-01-15\n\n> old preface\n\nstale entry\n\n## [1.0.0]")
        got = self.section(stale)
        self.assertEqual(got.count("## [1.1.0-beta.1]"), 1)
        self.assertIn("## [1.1.0-beta.1] - 2026-02-02", got)
        self.assertNotIn("stale entry", got)
        self.assertLess(got.index("## [1.1.0-beta.1]"), got.index("## [1.0.0]"))

    def test_a_version_with_a_tag_is_refused(self):
        with self.assertRaises(ValueError) as refused:
            self.section(tags={"v1.1.0-beta.1"})
        self.assertIn("v1.1.0-beta.1", str(refused.exception))

    def test_a_heading_inside_a_code_fence_is_not_a_section_boundary(self):
        fenced = "```\n## not a heading\n```\n"
        changelog = CHANGELOG.replace("Prose.\n", "Prose.\n\n" + fenced + "after the fence\n")
        got = self.section(changelog).split("## [1.1.0-beta.1]")[1]
        self.assertIn("## not a heading\n```\nafter the fence", got)
        # The fragment lands in the Added subsection, outside the fence, even though a `## ` line precedes it.
        self.assertIn("### Added\n\n- existing added (#1)\n- new feature (#9)\n", got)
        self.assertEqual(got.split("### Added")[0].count("new feature"), 0)
        # An existing section of that version holding a fenced heading is replaced to its real end.
        stale = changelog.replace("## [1.0.0]", "## [1.1.0-beta.1] - 2026-01-15\n\n" + fenced + "stale tail\n\n## [1.0.0]")
        got = self.section(stale)
        self.assertNotIn("stale tail", got)
        self.assertEqual(got.count("## [1.1.0-beta.1]"), 1)
        self.assertTrue(got.endswith("## [1.0.0] - 2026-01-01\n\n### Added\n\n- old (#0)\n"))

    def test_a_backtick_fence_with_a_backtick_in_its_info_string_opens_nothing(self):
        # CommonMark: such a line is not a fence, so the heading after it is a real boundary.
        odd = CHANGELOG.replace("Prose.\n", "Prose.\n\n```a`b\n")
        got = self.section(odd)
        self.assertTrue(got.endswith("## [1.0.0] - 2026-01-01\n\n### Added\n\n- old (#0)\n"))
        self.assertEqual(got.count("## [1.0.0]"), 1)

    def test_a_changelog_without_unreleased_gets_the_section_above_the_newest_release(self):
        released = "# Changelog\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
        got = self.section(released)
        self.assertEqual(got, f"# Changelog\n\n## [1.1.0-beta.1] - 2026-02-02\n\n{self.PREFACE}\n\n- new feature (#9)\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
                         .replace("- new feature (#9)", "### Added\n\n- new feature (#9)"))

    def test_an_existing_section_is_found_wherever_it_sits(self):
        odd = "# Changelog\n\n## [1.1.0-beta.1] - 2026-01-15\n\nstale\n\n## [Unreleased]\n\n### Fixed\n\n- f\n"
        got = self.section(odd)
        self.assertEqual(got.count("## [1.1.0-beta.1]"), 1)
        self.assertNotIn("stale", got)

    def test_a_version_and_a_date_must_be_a_prerelease_and_a_calendar_day(self):
        for version, date in [("v1.1.0-beta.1", "2026-02-02"), ("1.1.0", "2026-02-02"),
                              ("1.1.0-beta.1", "2026-13-99"), ("1.1.0-beta.1", "2026-2-2")]:
            with self.assertRaises(ValueError, msg=(version, date)):
                cf.as_section(CHANGELOG, self.FRAGMENTS, version, date, set())


class Check(unittest.TestCase):
    def test_src_change_without_fragment_fails(self):
        errors = cf.check([("M", "src/lib.rs")], set())
        self.assertEqual(len(errors), 1)
        self.assertIn("adds no changelog.d", errors[0])

    def test_src_change_with_fragment_passes(self):
        self.assertEqual(cf.check([("M", "src/lib.rs"), ("A", "changelog.d/42.fixed.md")], set()), [])

    def test_label_waives_the_fragment(self):
        self.assertEqual(cf.check([("M", "src/lib.rs")], {"no-changelog"}), [])

    def test_change_outside_src_needs_no_fragment(self):
        self.assertEqual(cf.check([("M", "docs/x.md")], set()), [])

    def test_misnamed_fragment_fails_even_with_label(self):
        errors = cf.check([("A", "changelog.d/fix.md")], {"no-changelog"})
        self.assertEqual(len(errors), 1)
        self.assertIn("changelog.d/fix.md", errors[0])

    def test_a_workspace_crate_counts_as_source(self):
        self.assertEqual(len(cf.check([("M", "crates/gateway-core/src/lib.rs")], set())), 1)

    def test_shipped_files_outside_src_count_as_source(self):
        for path in (
            "Dockerfile",
            "Dockerfile.full",
            ".github/workflows/docker.yml",
            ".github/workflows/docker-full.yaml",
            "capabilities/search/brave.yaml",
            "server.json",
            "npm/package.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(len(cf.check([("M", path)], set())), 1)

    def test_a_path_under_a_dockerfile_named_directory_is_not_source(self):
        self.assertEqual(cf.check([("M", "Dockerfile.d/notes.md")], set()), [])

    def test_other_workflows_need_no_fragment(self):
        self.assertEqual(cf.check([("M", ".github/workflows/ci.yml")], set()), [])

    def test_a_hand_edit_of_the_changelog_fails(self):
        errors = cf.check([("M", "CHANGELOG.md"), ("A", "changelog.d/5.fixed.md")], set())
        self.assertEqual(len(errors), 1)
        self.assertIn("edits CHANGELOG.md", errors[0])

    def test_the_release_fold_may_edit_the_changelog(self):
        self.assertEqual(cf.check([("M", "CHANGELOG.md"), ("D", "changelog.d/5.fixed.md")], set()), [])

    def test_a_partial_fold_may_not_edit_the_changelog(self):
        changes = [("M", "CHANGELOG.md"), ("D", "changelog.d/5.fixed.md")]
        errors = cf.check(changes, set(), ["6.added.md", ".gitkeep"])
        self.assertTrue(any("edits CHANGELOG.md" in e for e in errors), errors)
        self.assertTrue(any("without folding" in e for e in errors), errors)

    def test_deleting_the_placeholder_is_not_a_release_fold(self):
        self.assertEqual(len(cf.check([("M", "CHANGELOG.md"), ("D", "changelog.d/.gitkeep")], set())), 1)

    def test_a_numeric_suffix_names_a_further_fragment_of_one_number(self):
        # A second PR for the same number cannot reuse its first fragment's name.
        changes = [("M", "src/lib.rs"), ("A", "changelog.d/8875-2.added.md")]
        self.assertEqual(cf.check(changes, set()), [])

    def test_a_suffix_must_be_digits_after_one_hyphen(self):
        # 0 and a leading zero would tie with or alias another name in the fold.
        for name in (
            "8875-x.added.md",
            "8875-.added.md",
            "8875-2-3.added.md",
            "-2.added.md",
            "8875-0.added.md",
            "8875-02.added.md",
        ):
            errors = cf.check([("A", f"changelog.d/{name}")], set())
            self.assertEqual(len(errors), 1, name)
            self.assertIn(f"changelog.d/{name}", errors[0])

    def test_a_suffixed_add_does_not_excuse_deleting_the_unsuffixed_fragment(self):
        changes = [("D", "changelog.d/8875.added.md"), ("A", "changelog.d/8875-2.added.md")]
        errors = cf.check(changes, set())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("changelog.d/8875.added.md", errors[0])

    def test_an_unsuffixed_add_does_not_excuse_deleting_a_suffixed_fragment(self):
        changes = [("D", "changelog.d/8875-2.added.md"), ("A", "changelog.d/8875.changed.md")]
        errors = cf.check(changes, set())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("changelog.d/8875-2.added.md", errors[0])

    def test_retyping_a_suffixed_fragment_under_its_own_name_passes(self):
        changes = [("D", "changelog.d/8875-2.added.md"), ("A", "changelog.d/8875-2.changed.md")]
        self.assertEqual(cf.check(changes, set()), [])

    def test_editing_an_existing_fragment_does_not_count_as_adding_one(self):
        self.assertEqual(len(cf.check([("M", "src/a.rs"), ("M", "changelog.d/1.fixed.md")], set())), 1)

    def test_deleting_a_fragment_does_not_count_as_adding_one(self):
        errors = cf.check([("M", "src/a.rs"), ("D", "changelog.d/1.fixed.md")], set())
        self.assertTrue(any("adds no changelog.d" in e for e in errors))

    def test_deleting_a_fragment_outside_a_fold_fails(self):
        errors = cf.check([("D", "changelog.d/1.fixed.md")], set())
        self.assertEqual(len(errors), 1)
        self.assertIn("without folding", errors[0])

    def test_retyping_a_fragment_under_its_own_number_passes(self):
        changes = [("D", "changelog.d/1.fixed.md"), ("A", "changelog.d/1.security.md")]
        self.assertEqual(cf.check(changes, set()), [])

    def test_a_delete_beside_another_numbers_add_still_fails(self):
        changes = [("D", "changelog.d/1.fixed.md"), ("A", "changelog.d/2.security.md")]
        errors = cf.check(changes, set())
        self.assertEqual(len(errors), 1)
        self.assertIn("changelog.d/1.fixed.md", errors[0])

    def test_one_add_exempts_one_delete_of_its_number(self):
        # MIK-7946 finding 2: two entries under one number retyped into one
        # loses the other; a retype pairs one deletion with one addition.
        changes = [
            ("D", "changelog.d/2081.changed.md"),
            ("D", "changelog.d/2081.fixed.md"),
            ("A", "changelog.d/2081.security.md"),
        ]
        errors = cf.check(changes, set())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("without folding", errors[0])
        # Control: two retyped under two additions pass.
        changes.append(("A", "changelog.d/2081.added.md"))
        self.assertEqual(cf.check(changes, set()), [])

    def test_a_retype_is_not_the_new_entry_a_shipped_change_needs(self):
        # MIK-7946 finding 3: the add half of a retype replaces an old entry.
        changes = [
            ("M", "src/a.rs"),
            ("D", "changelog.d/1.fixed.md"),
            ("A", "changelog.d/1.security.md"),
        ]
        errors = cf.check(changes, set())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("adds no changelog.d", errors[0])
        # Control: a new fragment beside the retype satisfies it.
        changes.append(("A", "changelog.d/3.fixed.md"))
        self.assertEqual(cf.check(changes, set()), [])


class CheckAgainstGit(unittest.TestCase):
    """`check` end to end: the git diff, the fragment listing and labels."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.saved = cf.ROOT
        cf.ROOT = self.root
        self.git("init", "-q", "-b", "base")
        (self.root / "src").mkdir()
        (self.root / "changelog.d").mkdir()
        (self.root / "src/lib.rs").write_text("fn a() {}\n", encoding="utf-8")
        (self.root / "changelog.d/.gitkeep").write_text("", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.git("switch", "-qc", "pr")

    def tearDown(self):
        cf.ROOT = self.saved
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(
            ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=self.root, check=True, capture_output=True,
        )

    def run_check(self, labels=""):
        os.environ["PR_LABELS"] = labels
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = cf.main(["check", "--base", "base", "--head", "HEAD"])
        finally:
            del os.environ["PR_LABELS"]
        return code, err.getvalue()

    def test_a_src_commit_without_a_fragment_fails(self):
        (self.root / "src/lib.rs").write_text("fn b() {}\n", encoding="utf-8")
        self.git("commit", "-qam", "change")
        code, err = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("adds no changelog.d", err)

    def test_the_label_waives_it(self):
        (self.root / "src/lib.rs").write_text("fn b() {}\n", encoding="utf-8")
        self.git("commit", "-qam", "change")
        self.assertEqual(self.run_check("docs, no-changelog")[0], 0)

    def test_a_committed_retype_passes_through_the_git_diff(self):
        (self.root / "changelog.d/7.fixed.md").write_text("- b (#7)\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "fragment")
        self.git("branch", "-f", "base")
        self.git("mv", "changelog.d/7.fixed.md", "changelog.d/7.security.md")
        self.git("commit", "-qm", "retype")
        self.assertEqual(self.run_check()[0], 0)

    def test_a_committed_fragment_passes(self):
        (self.root / "src/lib.rs").write_text("fn b() {}\n", encoding="utf-8")
        (self.root / "changelog.d/7.fixed.md").write_text("- b (#7)\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "change")
        self.assertEqual(self.run_check()[0], 0)

    def test_a_committed_fragment_holding_an_id_fails_even_with_the_label(self):
        (self.root / "src/lib.rs").write_text("fn b() {}\n", encoding="utf-8")
        (self.root / "changelog.d/7.fixed.md").write_text("- b (#7)\n- c (" + "MIK" + "-7).\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "change")
        code, err = self.run_check("no-changelog")
        self.assertEqual(code, 1)
        self.assertIn("changelog.d/7.fixed.md:2: ", err)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        (root / "changelog.d").mkdir()
        (root / "CHANGELOG.md").write_text(CHANGELOG, encoding="utf-8")
        self.root, self.saved = root, (cf.ROOT, cf._tags)
        self.tags = set()
        cf.ROOT, cf._tags = root, lambda: self.tags

    def tearDown(self):
        cf.ROOT, cf._tags = self.saved
        self.tmp.cleanup()

    def as_section(self, *extra):
        (self.root / "changelog.d/9.added.md").write_text("- n (#9)\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            return cf.main(["assemble", "--as-section", "1.1.0-beta.1", "2026-02-02", *extra]), out.getvalue()

    def test_as_section_writes_the_section_and_keeps_every_fragment(self):
        self.assertEqual(self.as_section()[0], 0)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["CHANGELOG.md", "changelog.d"])
        text = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [1.1.0-beta.1] - 2026-02-02", text)
        self.assertIn("- n (#9)", text.split("## [1.1.0-beta.1]")[1])
        self.assertNotIn("- n (#9)", text.split("## [1.1.0-beta.1]")[0])
        self.assertTrue((self.root / "changelog.d/9.added.md").exists())

    def test_the_write_never_touches_a_file_that_is_already_there_beside_the_changelog(self):
        (self.root / "CHANGELOG.md.tmp").write_text("keep", encoding="utf-8")
        self.assertEqual(self.as_section()[0], 0)
        self.assertEqual((self.root / "CHANGELOG.md.tmp").read_text(encoding="utf-8"), "keep")

    def test_as_section_dry_run_prints_and_writes_nothing(self):
        code, out = self.as_section("--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("## [1.1.0-beta.1] - 2026-02-02", out)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), CHANGELOG)

    def test_as_section_for_a_tagged_version_fails_and_changes_nothing(self):
        self.tags = {"v1.1.0-beta.1"}
        self.assertEqual(self.as_section()[0], 1)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), CHANGELOG)

    def test_dry_run_writes_and_deletes_nothing(self):
        (self.root / "changelog.d/9.added.md").write_text("- n (#9)\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cf.main(["assemble", "--dry-run"]), 0)
        self.assertIn("- n (#9)", out.getvalue())
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), CHANGELOG)
        self.assertTrue((self.root / "changelog.d/9.added.md").exists())

    def test_assemble_writes_and_deletes_the_fragments(self):
        (self.root / "changelog.d/9.added.md").write_text("- n (#9)\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cf.main(["assemble"]), 0)
        self.assertIn("- n (#9)", (self.root / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertFalse((self.root / "changelog.d/9.added.md").exists())

    def test_a_directory_named_like_a_fragment_fails_cleanly(self):
        (self.root / "changelog.d/9.added.md").mkdir()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cf.main(["assemble"]), 1)
        self.assertIn("not a regular file", err.getvalue())

    def test_an_empty_fragment_fails_and_changes_nothing(self):
        (self.root / "changelog.d/9.added.md").write_text("\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cf.main(["assemble"]), 1)
        self.assertIn("empty fragment", err.getvalue())
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), CHANGELOG)


class Tags(unittest.TestCase):
    """`_tags` reads the tags of this clone and of origin: a stale clone must not pass for an unpublished tag."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        self.saved = cf.ROOT
        self.git(self.base, "init", "-q", "--bare", "-b", "base", "remote.git")
        self.clone = self.fresh_clone("clone")
        (self.clone / "f").write_text("x", encoding="utf-8")
        self.git(self.clone, "add", "-A")
        self.git(self.clone, "commit", "-qm", "base")
        self.git(self.clone, "push", "-q", "origin", "HEAD:base")
        cf.ROOT = self.clone

    def tearDown(self):
        cf.ROOT = self.saved
        self.tmp.cleanup()

    def git(self, cwd, *args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=cwd, check=True, capture_output=True,
        )

    def fresh_clone(self, name):
        self.git(self.base, "clone", "-q", "remote.git", name)
        return self.base / name

    def test_a_tag_only_origin_holds_is_read_with_the_local_ones(self):
        self.git(self.clone, "tag", "v1.0.0-local")
        other = self.fresh_clone("other")
        self.git(other, "tag", "v1.0.0-published")
        self.git(other, "push", "-q", "origin", "v1.0.0-published")
        self.assertEqual(cf._tags(), {"v1.0.0-local", "v1.0.0-published"})

    def test_an_unreadable_origin_refuses_rather_than_passing(self):
        self.git(self.clone, "remote", "set-url", "origin", str(self.base / "missing.git"))
        with self.assertRaises(ValueError) as refused:
            cf._tags()
        self.assertIn("ls-remote", str(refused.exception))


# A tracker id, built at run time so this file holds none (the public hygiene rule refuses them).
T = "MIK" + "-"

BASE = """# Changelog

## [Unreleased]

### Fixed

- existing fix (#2)

## [1.0.0] - 2026-01-01

### Fixed

- old (#0)
"""


def unreleased_fixed(text: str) -> list[str]:
    """The lines of the Unreleased section's `### Fixed` subsection, blank lines dropped."""
    section = text.split("## [Unreleased]", 1)[1].split("\n## ", 1)[0]
    return [x for x in section.split("### Fixed", 1)[1].split("\n") if x.strip()]


class Ids(unittest.TestCase):
    """A tracker or acceptance id in a fragment or in Unreleased is refused, at the pull
    request and at the fold; the fold copies fragment text as written and rewrites nothing."""

    WHY = "is a tracker id; write the entry without it"

    def test_every_id_shape_is_refused_at_the_fold(self):
        cases = ((f"- a ({T}1).\n", 1), (f"- b (#12, {T}2).\n", 1), (f"- f ({T}7.AREA.1, #15).\n", 1),
                 (f"- g {T}9.AREA.2 holds.\n", 1),
                 # The reviewer's five inputs the old rewriting fold damaged.
                 (f"- run:\n\n  ```\n  status=({T}90.AREA.1)\n  ```\n", 4),
                 (f"- see [the specification]({T}90.AREA.1).\n", 1),
                 (f"- the\n  ({T}90.AREA.1)default\n", 2),
                 (f"- c ({T}90.AREA.1 SHA256).\n", 1),
                 (f"- y (`code` (x, ({T}90.AREA.1))).\n", 1))
        for fragment, line in cases:
            with self.subTest(fragment=fragment):
                with self.assertRaises(ValueError) as caught:
                    cf.assemble(BASE, {"25.fixed.md": fragment})
                self.assertIn(f"changelog.d/25.fixed.md:{line}: {T}", str(caught.exception))
                self.assertIn(self.WHY, str(caught.exception))

    def test_the_pull_request_check_refuses_an_added_or_changed_fragment_with_an_id(self):
        texts = {"changelog.d/40.fixed.md": f"- x ({T}40).\n", "changelog.d/41.fixed.md": "- y (#41)\n"}
        for status in ("A", "M"):
            for labels in (set(), {"no-changelog"}):
                with self.subTest(status=status, labels=labels):
                    changes = [(status, "changelog.d/40.fixed.md"), ("A", "changelog.d/41.fixed.md"), ("M", "src/x.rs")]
                    errors = cf.check(changes, labels, [], texts)
                    self.assertEqual([e for e in errors if self.WHY in e],
                                     [f"changelog.d/40.fixed.md:1: {T}40 {self.WHY}, citing the pull request as (#N); "
                                      "for brackets at the end of the entry that hold nothing but the id, delete the brackets"])

    def test_the_fold_copies_fragment_text_as_written(self):
        text = "- k (#23) with `a (b)`, [x](https://e.invalid/(1)) and (C9, #4).\n"
        out = cf.assemble(BASE, {"23.fixed.md": text})
        self.assertEqual(unreleased_fixed(out), ["- existing fix (#2)", text.strip()])

    def test_every_row_the_rewriting_fold_refused_is_still_refused(self):
        cases = ((f"- s found by {T}33.\n", 1), (f"- t (#34)\n- u (follow-up {T}35).\n", 2),
                 (f"- v (`run {T}60`, {T}61).\n", 1), (f"- w ``see {T}62`` here.\n", 1),
                 (f"- x (`open, {T}63).\n", 1), (f"- c (`echo ready; exit 0`, {T}50).\n", 1),
                 (f"- c4 (``printf a,b``, {T}58).\n", 1), (f"- c6 (\\`lit, `printf a,b`, \\`lit, {T}64).\n", 1),
                 (f"- c7 (`open ({T}65), #2).\n", 1), (f"- c5 ``a ` f({T}59)`` here.\n", 1),
                 (f"- e \\`x (#1, {T}66) here.\n", 1), (f"- m `f(\n{T}67)`.\n", 2),
                 (f"- m2 `f(\n{T}68,\nx)`.\n", 2), (f"- m3 `a\n  f({T}69)\n  b`.\n", 2),
                 (f"- j `printf a,b` ({T}82)`exit 0`.\n", 1), (f"- j2 a\\ ({T}83)`x`.\n", 1),
                 (f"- k run:\n  ~~~\n  printf \"({T}84)\"\n  ~~~\n", 3),
                 (f"- k2 run:\n  ```\n  printf \"({T}85)\"\n  ```\n", 3),
                 (f"- k3 run:\n\n      printf \"({T}86)\"\n", 3))
        for fragment, line in cases:
            with self.subTest(fragment=fragment):
                with self.assertRaises(ValueError) as caught:
                    cf.assemble(BASE, {"25.fixed.md": fragment})
                self.assertIn(f"changelog.d/25.fixed.md:{line}: {T}", str(caught.exception))
                self.assertIn(self.WHY, str(caught.exception))

    def test_an_id_in_the_unreleased_section_is_refused_and_a_released_one_stays(self):
        with self.assertRaises(ValueError) as caught:
            cf.assemble(BASE.replace("- existing fix (#2)", f"- existing fix (#2, {T}14)"), {"22.fixed.md": "- h (#22)\n"})
        self.assertIn(f"CHANGELOG.md:7: {T}14 {self.WHY}", str(caught.exception))
        out = cf.assemble(BASE.replace("- old (#0)", f"- old (#0, {T}13)"), {"22.fixed.md": "- h (#22)\n"})
        self.assertIn(f"- old (#0, {T}13)", out.split("## [1.0.0]")[1])

    def test_an_id_in_unreleased_is_refused_with_no_fragments_too(self):
        changelog = BASE.replace("- existing fix (#2)", f"- existing fix (#2, {T}15)")
        for fold in (lambda: cf.assemble(changelog, {}),
                     lambda: cf.as_section(changelog, {}, "1.1.0-rc.1", "2026-12-24", set())):
            with self.subTest(fold=fold):
                with self.assertRaises(ValueError) as caught:
                    fold()
                self.assertIn(f"CHANGELOG.md:7: {T}15 {self.WHY}", str(caught.exception))

    def test_a_second_fold_adds_only_its_own_line(self):
        first = cf.assemble(BASE, {"23.fixed.md": "- k (#23).\n"})
        second = cf.assemble(first, {"24.fixed.md": "- m (#24)\n"})
        self.assertEqual(unreleased_fixed(second), ["- existing fix (#2)", "- k (#23).", "- m (#24)"])

    def test_folding_its_own_output_with_no_fragments_changes_nothing(self):
        first = cf.assemble(BASE, {"26.fixed.md": "- z (#26).\n"})
        self.assertEqual(cf.assemble(first, {}), first)


class IdsCli(unittest.TestCase):
    """A tracker id stops the fold, which then writes and deletes nothing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "changelog.d").mkdir()
        (self.root / "changelog.d/.gitkeep").write_text("", encoding="utf-8")
        (self.root / "CHANGELOG.md").write_text(BASE, encoding="utf-8")
        self.saved = cf.ROOT
        cf.ROOT = self.root

    def tearDown(self):
        cf.ROOT = self.saved
        self.tmp.cleanup()

    def files(self) -> dict[str, str]:
        return {p.relative_to(self.root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(self.root.rglob("*")) if p.is_file()}

    def refused(self, where: str):
        before = self.files()
        for argv in (["assemble", "--dry-run"], ["assemble"]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(cf.main(argv), 1)
                self.assertIn(where, err.getvalue())
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(self.files(), before)

    def test_an_id_in_prose_is_refused_naming_the_fragment_and_line(self):
        (self.root / "changelog.d/30.fixed.md").write_text(f"- Found by {T}10's review.\n", encoding="utf-8")
        self.refused("changelog.d/30.fixed.md:1: ")

    def test_an_id_among_words_in_a_parenthetical_is_refused(self):
        (self.root / "changelog.d/31.fixed.md").write_text(f"- n (#31)\n- h (follow-up {T}11).\n", encoding="utf-8")
        self.refused("changelog.d/31.fixed.md:2: ")

    def test_an_id_in_prose_in_the_unreleased_section_is_refused_naming_its_line(self):
        (self.root / "CHANGELOG.md").write_text(BASE.replace("- existing fix (#2)", f"- i {T}12 holds (#2)"), encoding="utf-8")
        (self.root / "changelog.d/32.fixed.md").write_text("- p (#32)\n", encoding="utf-8")
        self.refused("CHANGELOG.md:7: ")

    def test_one_refused_fragment_keeps_every_fragment_including_a_clean_one(self):
        (self.root / "changelog.d/35.fixed.md").write_text("- clean (#35)\n", encoding="utf-8")
        (self.root / "changelog.d/36.fixed.md").write_text(f"- Seen in {T}19 first.\n", encoding="utf-8")
        self.refused("changelog.d/36.fixed.md:1: ")

    def test_an_id_in_a_parenthetical_is_refused_too(self):
        (self.root / "changelog.d/33.fixed.md").write_text(f"- q ({T}16, #33)\n", encoding="utf-8")
        self.refused("changelog.d/33.fixed.md:1: ")

    def test_the_fold_deletes_exactly_the_fragments_it_folded(self):
        (self.root / "changelog.d/34.fixed.md").write_text("- r (#34)\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cf.main(["assemble"]), 0)
        self.assertEqual(sorted(p.name for p in (self.root / "changelog.d").iterdir()), [".gitkeep"])
        self.assertEqual(unreleased_fixed((self.root / "CHANGELOG.md").read_text(encoding="utf-8")), ["- existing fix (#2)", "- r (#34)"])


if __name__ == "__main__":
    unittest.main()
