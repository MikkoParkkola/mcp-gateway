#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Pin what the file-size ratchet lets through and what it refuses (#609).

The gate exempts a module declaration so that extracting code out of an
over-ceiling file is not scored as growth. Everything that is not a bare
declaration must still count, or the exemption becomes the way to grow a file
with code. Each case runs the real gate over a synthetic tree with its own
baseline.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

SCRIPT = Path(__file__).resolve().parent / "check-file-size.py"
PARENT = "src/big.rs"
BASE = 805


def load_gate(root: Path, enforce_scripts: bool | None = True):
    """Load the gate with ROOT and BASELINE pointed at a synthetic tree. Scripts are enforced unless
    `enforce_scripts` says otherwise; None keeps the value the gate ships with."""
    spec = importlib.util.spec_from_file_location("file_size_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = root
    module.BASELINE = root / "file-size-baseline.txt"
    if enforce_scripts is not None:
        module.ENFORCE_SCRIPTS = enforce_scripts
    return module


def body(lines: int) -> str:
    return "".join(f"fn f{i}() {{}}\n" for i in range(lines))


class FileSizeGate(unittest.TestCase):
    def run_gate(self, added_to_parent: str, extra: dict[str, str] | None = None):
        """Exit status and output for an 805-line baselined parent plus `added_to_parent`."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {PARENT: body(BASE) + added_to_parent, **(extra or {})}
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            (root / "file-size-baseline.txt").write_text(f"{BASE} {PARENT}\n", encoding="utf-8")
            gate = load_gate(root)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = gate.main()
            return status, out.getvalue()

    def assert_passes(self, added: str, extra: dict[str, str] | None = None):
        status, out = self.run_gate(added, extra)
        self.assertEqual(status, 0, out)

    def assert_grew(self, added: str, extra: dict[str, str] | None = None):
        status, out = self.run_gate(added, extra)
        self.assertEqual(status, 1, out)
        self.assertIn(f"FAIL {PARENT}: grew {BASE} -> ", out)

    def test_t1_attaching_an_extracted_test_module_is_not_growth(self):
        # The #607 shape: three lines in the parent attach 292 lines that did
        # not land in it.
        self.assert_passes(
            '#[cfg(test)]\n#[path = "child.rs"]\nmod child;\n',
            {"src/child.rs": body(292)},
        )

    def test_t2_ordinary_growth_still_fails_with_the_existing_message(self):
        status, out = self.run_gate("fn a() {}\nfn b() {}\nfn c() {}\n")
        self.assertEqual(status, 1, out)
        self.assertIn(f"FAIL {PARENT}: grew {BASE} -> {BASE + 3} lines", out)

    def test_t3_inert_attributes_without_a_declaration_count(self):
        self.assert_grew("#[allow(dead_code)]\n#[allow(unused)]\n#[allow(clippy::all)]\n")

    def test_t3b_a_macro_attribute_above_a_declaration_counts(self):
        # A macro attribute expands to arbitrary code; only inert ones ride free.
        self.assert_grew("#[my_macro(a, b)]\nmod child;\n", {"src/child.rs": ""})

    def test_t3c_a_cfg_attr_above_a_declaration_counts(self):
        # `cfg_attr` can apply any attribute, a macro included, so it is not inert.
        self.assert_grew("#[cfg_attr(test, my_macro)]\nmod child;\n", {"src/child.rs": ""})

    # The lib test split's part tag: only a line that is exactly `#[cfg(tpN)]` is free (lead, 2026-11-16).
    def test_t3d_an_exact_part_tag_line_is_free(self):
        self.assert_passes("#[cfg(tp3)]\n    #[cfg(tp12)]\n")

    def test_t3e_a_compound_cfg_naming_a_part_counts(self):
        self.assert_grew("#[cfg(all(test, tp1))]\n")

    def test_t3f_a_part_tag_with_code_on_its_line_counts(self):
        self.assert_grew("#[cfg(tp1)] fn x() {}\n")

    def test_t3g_a_part_tag_above_code_frees_only_the_tag(self):
        self.assert_grew("#[cfg(tp1)]\nfn x() {}\n")

    def test_t4_an_inline_module_is_code_not_a_declaration(self):
        self.assert_grew("mod x { fn a() {} }\n")

    def test_t5_a_restricted_public_declaration_is_exempt(self):
        self.assert_passes("pub(crate) mod child;\n", {"src/child.rs": ""})

    def test_t5b_a_public_declaration_is_exempt(self):
        self.assert_passes("pub mod child;\n", {"src/child.rs": ""})

    def test_t5c_a_path_restricted_declaration_is_exempt(self):
        self.assert_passes("pub(in crate::x) mod child;\n", {"src/child.rs": ""})

    def test_t6_the_attached_file_is_held_to_the_ceiling(self):
        status, out = self.run_gate("mod child;\n", {"src/child.rs": body(801)})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL src/child.rs: 801 lines, over the 800-line ceiling", out)

    def test_t9_a_multi_line_attribute_above_a_declaration_counts(self):
        # Only single-line attributes are recognised; the rest err toward failing.
        self.assert_grew('#[cfg(all(\n    test,\n    unix\n))]\nmod child;\n', {"src/child.rs": ""})

    def test_t10_a_raw_identifier_declaration_counts(self):
        # `\w+` does not match `r#x`, so the line is counted. Pinned so a regex
        # change that starts exempting it is a decision, not an accident.
        self.assert_grew("mod r#x;\n", {"src/x.rs": ""})

    def test_t11_a_workspace_crate_file_is_held_to_the_ceiling(self):
        # MIK-8163: crates/ is production source too (gateway-core).
        status, out = self.run_gate("", {"crates/core/src/lib.rs": body(801)})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL crates/core/src/lib.rs: 801 lines, over the 800-line ceiling", out)

    def test_t8_the_repository_tree_passes(self):
        gate = load_gate(Path(__file__).resolve().parents[2], None)
        gate.BASELINE = SCRIPT.with_name("file-size-baseline.txt")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = gate.main()
        self.assertEqual(status, 0, out.getvalue())


def run_main(root: Path, argv: list[str], enforce_scripts: bool | None = True) -> tuple[int, str]:
    gate = load_gate(root, enforce_scripts)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        status = gate.main(argv)
    return status, out.getvalue()


class OneRule(unittest.TestCase):
    """MIK-8210: the two cases the retired shell gate counted differently are
    counted one way, by this gate alone."""

    def tree(self, files: dict[str, str]) -> tuple[int, str]:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            (root / "file-size-baseline.txt").write_text("", encoding="utf-8")
            return run_main(root, [])

    def test_d1_mod_declarations_are_not_counted(self):
        # 801 raw lines (the shell's `wc -l` breach), 798 counted.
        status, out = self.tree({"src/mods.rs": body(798) + "mod a;\nmod b;\nmod c;\n"})
        self.assertEqual(status, 0, out)

    def test_d2_test_file_names_are_held_to_the_ceiling(self):
        # The shell skipped `*_tests.rs` and `tests.rs`; one gate holds every file.
        status, out = self.tree({"src/big_tests.rs": body(801), "src/x/tests.rs": body(801)})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL src/big_tests.rs: 801 lines, over the 800-line ceiling", out)
        self.assertIn("FAIL src/x/tests.rs: 801 lines, over the 800-line ceiling", out)


class Ratchet(unittest.TestCase):
    """MIK-8210: the baseline is the count ratchet. Rows may shrink or leave;
    a PR may not add a row or raise an allowance, even through --update."""

    def gate(self):
        return load_gate(Path("/nonexistent"))

    def test_r1_a_new_row_is_refused(self):
        errors = self.gate().check_ratchet({"src/a.rs": 805}, {"src/a.rs": 805, "src/b.rs": 801})
        self.assertTrue(any("src/b.rs" in e for e in errors), errors)

    def test_r2_an_equal_count_replacement_is_refused(self):
        errors = self.gate().check_ratchet({"src/a.rs": 805}, {"src/b.rs": 805})
        self.assertTrue(any("src/b.rs" in e for e in errors), errors)

    def test_r3_a_raised_allowance_is_refused(self):
        errors = self.gate().check_ratchet({"src/a.rs": 805}, {"src/a.rs": 806})
        self.assertTrue(any("src/a.rs" in e and "805" in e and "806" in e for e in errors), errors)

    def test_r4_shrinking_and_leaving_pass(self):  # green control
        self.assertEqual(self.gate().check_ratchet({"src/a.rs": 805, "src/b.rs": 900}, {"src/a.rs": 801}), [])

    def test_r5_an_unreadable_base_fails_naming_the_ref(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "file-size-baseline.txt").write_text("", encoding="utf-8")
            status, out = run_main(root, ["--base", "nosuchref"])
        self.assertEqual(status, 1, out)
        self.assertIn("nosuchref", out)

    def test_r6_base_is_read_through_git(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = lambda *a: subprocess.run(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *a], cwd=root, check=True, capture_output=True)
            git("init", "-q")
            git("config", "user.email", "t@t")
            git("config", "user.name", "t")
            (root / "src").mkdir()
            (root / "src/a.rs").write_text(body(805), encoding="utf-8")
            (root / "scripts/dev").mkdir(parents=True)
            baseline = root / "scripts/dev/file-size-baseline.txt"
            baseline.write_text("805 src/a.rs\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "base")
            (root / "src/b.rs").write_text(body(801), encoding="utf-8")
            baseline.write_text("805 src/a.rs\n801 src/b.rs\n", encoding="utf-8")
            gate = load_gate(root)
            gate.BASELINE = baseline
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status = gate.main(["--base", "HEAD"])
        self.assertEqual(status, 1, out.getvalue())
        self.assertIn("src/b.rs", out.getvalue())


class RatchetThroughGit(unittest.TestCase):
    def branch_after_a_tip_shrink(self, root: Path):
        """A repo where `line` dropped src/b.rs's row after `feature` was cut; HEAD is `feature`,
        which never touched it. Returns (git, baseline path)."""
        git = lambda *a: subprocess.run(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *a], cwd=root, check=True, capture_output=True)
        git("init", "-q")
        git("config", "user.email", "t@t")
        git("config", "user.name", "t")
        (root / "src").mkdir()
        (root / "scripts/dev").mkdir(parents=True)
        baseline = root / "scripts/dev/file-size-baseline.txt"
        (root / "src/a.rs").write_text(body(805), encoding="utf-8")
        (root / "src/b.rs").write_text(body(801), encoding="utf-8")
        baseline.write_text("805 src/a.rs\n801 src/b.rs\n", encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "branch point")
        git("branch", "-M", "line")
        git("branch", "feature")
        (root / "src/b.rs").write_text(body(700), encoding="utf-8")
        baseline.write_text("805 src/a.rs\n", encoding="utf-8")
        git("commit", "-qam", "the tip shrinks b.rs")
        git("checkout", "-q", "feature")
        return git, baseline

    def judged(self, root: Path, baseline: Path, argv: list[str]) -> tuple[int, str]:
        gate = load_gate(root)
        gate.BASELINE = baseline
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return gate.main(argv), out.getvalue()

    # A branch is judged on its own change in merge-base mode; base mode keeps the tip's list.
    def test_r9_a_branch_untouched_by_a_tip_shrink_passes_against_its_branch_point(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git, baseline = self.branch_after_a_tip_shrink(root)
            status, out = self.judged(root, baseline, ["--base", "line", "--compare", "merge-base"])
            self.assertEqual(status, 0, out)
            status, out = self.judged(root, baseline, ["--base", "line"])
            self.assertEqual(status, 1, out)

    def test_r10_a_real_addition_still_fails_against_the_branch_point(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git, baseline = self.branch_after_a_tip_shrink(root)
            (root / "src/c.rs").write_text(body(802), encoding="utf-8")
            baseline.write_text("805 src/a.rs\n801 src/b.rs\n802 src/c.rs\n", encoding="utf-8")
            status, out = self.judged(root, baseline, ["--base", "line", "--compare", "merge-base"])
            self.assertEqual(status, 1, out)
            self.assertIn("src/c.rs", out)

    def test_r11_no_branch_point_refuses(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git, baseline = self.branch_after_a_tip_shrink(root)
            git("checkout", "-q", "--orphan", "unrelated")
            git("commit", "-qm", "unrelated history")
            git("checkout", "-q", "-f", "feature")
            status, out = self.judged(root, baseline, ["--base", "unrelated", "--compare", "merge-base"])
            self.assertEqual(status, 1, out)
            self.assertIn("fetch-depth", out)

    # What the train checks: the branch merged onto the tip. The untouched stale row merges away
    # (the tip's shrink wins), and putting it back on the merged tree fails against the tip.
    def test_r12_on_the_merged_tree_the_stale_row_is_gone_and_restoring_it_fails(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git, baseline = self.branch_after_a_tip_shrink(root)
            git("merge", "-q", "--no-edit", "line")
            self.assertEqual(baseline.read_text(encoding="utf-8"), "805 src/a.rs\n")
            status, out = self.judged(root, baseline, ["--base", "line"])
            self.assertEqual(status, 0, out)
            (root / "src/b.rs").write_text(body(801), encoding="utf-8")
            baseline.write_text("805 src/a.rs\n801 src/b.rs\n", encoding="utf-8")
            status, out = self.judged(root, baseline, ["--base", "line"])
            self.assertEqual(status, 1, out)
            self.assertIn("src/b.rs", out)

    # A push job after a force push: the before-commit is no ancestor of HEAD. Base mode (what push
    # jobs pass) still reads the list at the before-commit, so a row it had removed cannot come
    # back with the rewrite; merge-base mode would have read the older branch point instead.
    def test_r13_a_force_pushed_head_is_judged_against_the_list_it_replaced(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git, baseline = self.branch_after_a_tip_shrink(root)
            before = git("rev-parse", "line").stdout.decode().strip()
            ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", before, "HEAD"], cwd=root)
            self.assertNotEqual(ancestor.returncode, 0, "the before-commit must not be an ancestor here")
            status, out = self.judged(root, baseline, ["--base", before])
            self.assertEqual(status, 1, out)
            self.assertIn("src/b.rs", out)

    def test_r7_a_raised_allowance_through_base_is_refused(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = lambda *a: subprocess.run(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *a], cwd=root, check=True, capture_output=True)
            git("init", "-q")
            git("config", "user.email", "t@t")
            git("config", "user.name", "t")
            (root / "src").mkdir()
            (root / "src/a.rs").write_text(body(805), encoding="utf-8")
            (root / "scripts/dev").mkdir(parents=True)
            baseline = root / "scripts/dev/file-size-baseline.txt"
            baseline.write_text("805 src/a.rs\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "base")
            (root / "src/a.rs").write_text(body(806), encoding="utf-8")
            baseline.write_text("806 src/a.rs\n", encoding="utf-8")
            gate = load_gate(root)
            gate.BASELINE = baseline
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status = gate.main(["--base", "HEAD"])
        self.assertEqual(status, 1, out.getvalue())
        self.assertIn("src/a.rs", out.getvalue())
        self.assertIn("806", out.getvalue())


    def renamed(self, annotation: str) -> tuple[int, str]:
        """`src/a.rs` (805 lines, baselined) renamed to `src/b.rs`, its new
        row preceded by `annotation`, judged through main() against the base."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = lambda *a: subprocess.run(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *a], cwd=root, check=True, capture_output=True)
            git("init", "-q")
            git("config", "user.email", "t@t")
            git("config", "user.name", "t")
            (root / "src").mkdir()
            (root / "src/a.rs").write_text(body(805), encoding="utf-8")
            (root / "scripts/dev").mkdir(parents=True)
            baseline = root / "scripts/dev/file-size-baseline.txt"
            baseline.write_text("805 src/a.rs\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "base")
            (root / "src/a.rs").unlink()
            (root / "src/b.rs").write_text(body(805), encoding="utf-8")
            baseline.write_text(f"{annotation}805 src/b.rs\n", encoding="utf-8")
            gate = load_gate(root)
            gate.BASELINE = baseline
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status = gate.main(["--base", "HEAD"])
        return status, out.getvalue()

    def test_r8_an_annotated_rename_through_main_passes(self):  # MIK-8291
        status, out = self.renamed("# moved-from src/a.rs\n")
        self.assertEqual(status, 0, out)

    def test_r9_an_unannotated_rename_through_main_fails(self):  # MIK-8291
        status, out = self.renamed("")
        self.assertEqual(status, 1, out)
        self.assertIn("src/b.rs", out)

class Modes(unittest.TestCase):
    def test_update_and_base_cannot_combine(self):
        # --update with --base would rewrite the baseline and skip the ratchet.
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
            load_gate(Path("/nonexistent")).main(["--update", "--base", "HEAD"])
        self.assertNotEqual(raised.exception.code, 0)

    def test_a_misspelled_option_is_refused(self):
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
            load_gate(Path("/nonexistent")).main(["--bse", "HEAD"])
        self.assertNotEqual(raised.exception.code, 0)


class Wiring(unittest.TestCase):
    """MIK-8210: one gate runs in CI, against an explicit base."""

    REPO = Path(__file__).resolve().parents[2]

    def test_w1_the_shell_gate_is_gone_and_ci_passes_a_base(self):
        self.assertFalse((self.REPO / "scripts/ci/check-loc-ceiling.sh").exists())
        ci = (self.REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("check-loc-ceiling", ci)
        def step(name):
            text = ci[ci.index(f"- name: {name}") :]
            return text[: text.find("\n      - ", 1) if "\n      - " in text[1:] else len(text)]
        job = ci[ci.index("Check the gate refuses what it claims to") - 600 : ci.index("- name: Check the 800-line ceiling against the branch point")]
        # Full history: a pull request's branch point must be in the clone.
        self.assertIn("fetch-depth: 0", job)
        # A push: against the previous tip, or the parent when there is none; strict (base mode).
        push = step("Check the 800-line ceiling against the previous tip")
        self.assertIn("github.event.before", push)
        self.assertIn("0000000000000000000000000000000000000000", push)
        self.assertIn("HEAD^", push)
        self.assertIn('check-file-size.py --base "$base"', push)
        self.assertNotIn("merge-base", push)
        # After a force push the replaced tip is on no branch: it is fetched by id when missing.
        self.assertIn('git fetch --no-tags origin "$base"', push)
        # A pull request: against its branch point.
        pr = step("Check the 800-line ceiling against the branch point")
        self.assertIn("github.event.pull_request.base.sha", pr)
        self.assertIn('check-file-size.py --base "$BASE_SHA" --compare merge-base', pr)



class MovedRows(unittest.TestCase):
    """MIK-8291 (split-baselines): a new row is a move when `# moved-from`
    names a donor row that shrank or left in the same change. The total
    excess may not rise and a listed row may not grow."""

    def ratchet(self, base, head, moved=None):
        return load_gate(Path("/nonexistent")).check_ratchet(base, head, moved)

    def test_m1_an_annotated_rename_passes(self):
        self.assertEqual(self.ratchet({"src/a.rs": 1000}, {"src/b.rs": 1000}, {"src/b.rs": ["src/a.rs"]}), [])

    def test_m1b_an_unannotated_rename_fails(self):
        errors = self.ratchet({"src/a.rs": 1000}, {"src/b.rs": 1000})
        self.assertTrue(any("src/b.rs" in e and "moved-from" in e for e in errors), errors)

    def test_m2_an_annotated_split_leaving_one_part_over_the_ceiling_passes(self):
        # 1000 -> 150 left in place (row leaves) + 850 moved to b.
        self.assertEqual(self.ratchet({"src/a.rs": 1000}, {"src/b.rs": 850}, {"src/b.rs": ["src/a.rs"]}), [])

    def test_m2b_a_three_way_split_may_name_one_donor_for_each_part(self):
        moved = {p: ["src/a.rs"] for p in ("src/b.rs", "src/c.rs", "src/d.rs")}
        head = {"src/b.rs": 850, "src/c.rs": 850, "src/d.rs": 850}
        self.assertEqual(self.ratchet({"src/a.rs": 2550}, head, moved), [])

    def test_m3_a_new_oversized_file_with_no_annotation_fails(self):
        errors = self.ratchet({"src/a.rs": 1000}, {"src/a.rs": 1000, "src/c.rs": 850})
        self.assertTrue(any("src/c.rs" in e for e in errors), errors)

    def test_m3b_a_donor_that_did_not_shrink_fails(self):
        errors = self.ratchet({"src/a.rs": 1000}, {"src/a.rs": 1000, "src/c.rs": 850}, {"src/c.rs": ["src/a.rs"]})
        self.assertTrue(any("src/c.rs" in e and "src/a.rs" in e for e in errors), errors)

    def test_m3c_a_donor_that_is_not_a_baseline_row_fails(self):
        errors = self.ratchet({"src/a.rs": 1000}, {"src/a.rs": 900, "src/c.rs": 850}, {"src/c.rs": ["src/small.rs"]})
        self.assertTrue(any("src/c.rs" in e and "src/small.rs" in e for e in errors), errors)

    def test_m4_a_listed_row_that_grows_fails(self):
        errors = self.ratchet({"src/a.rs": 1000}, {"src/a.rs": 1001})
        self.assertTrue(any("src/a.rs" in e and "1001" in e for e in errors), errors)

    def test_m5_a_new_row_bigger_than_what_moved_fails(self):
        # The donor gave up 50 lines but the "moved" file is 900 lines over:
        # excess 200 -> 150 + 100. Only the total rule stops it.
        errors = self.ratchet({"src/a.rs": 1000}, {"src/a.rs": 950, "src/b.rs": 900}, {"src/b.rs": ["src/a.rs"]})
        self.assertTrue(any("total" in e for e in errors), errors)

    def test_m6_a_total_excess_that_rises_fails(self):
        errors = self.ratchet({"src/a.rs": 801}, {"src/b.rs": 841}, {"src/b.rs": ["src/a.rs"]})
        self.assertTrue(any("total" in e for e in errors), errors)

    def test_m9_a_row_under_the_ceiling_cannot_cancel_a_rising_total(self):
        # A hand-edited 5-line row would be -795 lines of "excess"; each row's
        # excess counts from 0. (The 5-line row needs no annotation to sink
        # the total, so the test pins the total, not the annotation.)
        errors = self.ratchet(
            {"src/a.rs": 801},
            {"src/b.rs": 841, "src/z.rs": 5},
            {"src/b.rs": ["src/a.rs"], "src/z.rs": ["src/a.rs"]},
        )
        self.assertTrue(any("total" in e for e in errors), errors)


class MovedAnnotations(unittest.TestCase):
    """The `# moved-from` lines: which row they name, and that --update keeps them."""

    def test_annotations_attach_to_the_row_directly_below(self):
        gate = load_gate(Path("/nonexistent"))
        text = "# header\n# moved-from src/a.rs\n# moved-from src/x.rs\n850 src/b.rs\n900 src/c.rs\n"
        self.assertEqual(gate.parse_moved(text), {"src/b.rs": ["src/a.rs", "src/x.rs"]})

    def test_a_blank_line_or_other_comment_detaches_an_annotation(self):
        gate = load_gate(Path("/nonexistent"))
        self.assertEqual(gate.parse_moved("# moved-from src/a.rs\n\n850 src/b.rs\n"), {})
        self.assertEqual(gate.parse_moved("# moved-from src/a.rs\n# note\n850 src/b.rs\n"), {})

    def test_update_keeps_the_annotations_of_surviving_rows(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            gate = load_gate(root)
            gate.write_baseline({"src/b.rs": 850, "src/c.rs": 900}, {"src/b.rs": ["src/a.rs"], "src/gone.rs": ["src/a.rs"]})
            text = gate.BASELINE.read_text(encoding="utf-8")
        self.assertEqual(gate.parse_moved(text), {"src/b.rs": ["src/a.rs"]})
        self.assertEqual(gate.parse_baseline(text), {"src/b.rs": 850, "src/c.rs": 900})


    def test_update_through_main_keeps_the_annotations(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src/b.rs").write_text(body(850), encoding="utf-8")
            gate = load_gate(root)
            gate.BASELINE.write_text("# moved-from src/a.rs\n850 src/b.rs\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--update"]), 0)
            self.assertEqual(gate.load_moved(), {"src/b.rs": ["src/a.rs"]})

class ScriptsAreMeasured(unittest.TestCase):
    """Python under scripts/ is held to the ceiling and the ratchet like Rust."""

    def tree(self, files: dict[str, str], baseline: str = "") -> tuple[int, str]:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            (root / "file-size-baseline.txt").write_text(baseline, encoding="utf-8")
            return run_main(root, [])

    def test_s1_a_new_801_line_script_fails(self):
        status, out = self.tree({"scripts/ci/new_check.py": body(801)})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/ci/new_check.py: 801 lines, over the 800-line ceiling", out)

    def test_s2_one_more_line_in_a_baselined_script_fails(self):
        status, out = self.tree({"scripts/dev/big.py": body(806)}, "805 scripts/dev/big.py\n")
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/dev/big.py: grew 805 -> 806 lines", out)

    def test_s3_a_baselined_script_at_its_count_passes(self):
        status, out = self.tree({"scripts/release/big.py": body(805)}, "805 scripts/release/big.py\n")
        self.assertEqual(status, 0, out)

    def test_s4_an_800_line_script_passes(self):
        status, out = self.tree({"scripts/ci/edge.py": body(800)})
        self.assertEqual(status, 0, out)


class ScriptsNotEnforcedYet(unittest.TestCase):
    """While ENFORCE_SCRIPTS is off, scripts are measured and reported, not refused: the release line's
    own gate refuses a change that adds baseline rows for files it does not measure, so the rows
    follow in the next change, which deletes the constant."""

    def run_tree(self, files: dict[str, str], baseline: str, argv: list[str], enforce: bool | None) -> tuple[int, str]:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            (root / "file-size-baseline.txt").write_text(baseline, encoding="utf-8")
            return run_main(root, argv, enforce)

    def test_n1_an_unlisted_oversized_script_is_a_notice_while_off(self):
        status, out = self.run_tree({"scripts/ci/new_check.py": body(801)}, "", [], False)
        self.assertEqual(status, 0, out)
        self.assertIn("NOTE scripts/ci/new_check.py: 801 lines, over the 800-line ceiling and has no baseline row", out)
        self.assertNotIn("FAIL", out)

    def test_n2_the_same_script_fails_once_enforced(self):
        status, out = self.run_tree({"scripts/ci/new_check.py": body(801)}, "", [], True)
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/ci/new_check.py: 801 lines", out)

    def test_n3_a_listed_script_still_may_not_grow_while_off(self):
        status, out = self.run_tree({"scripts/dev/big.py": body(806)}, "805 scripts/dev/big.py\n", [], False)
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/dev/big.py: grew 805 -> 806 lines", out)

    def test_n4_an_unlisted_rust_file_still_fails_while_off(self):
        status, out = self.run_tree({"src/big.rs": body(801)}, "", [], False)
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL src/big.rs: 801 lines", out)

    def test_n5_the_gate_ships_with_scripts_not_enforced(self):
        with TemporaryDirectory() as tmp:
            self.assertFalse(load_gate(Path(tmp), None).ENFORCE_SCRIPTS)

    def test_n6_update_while_off_records_no_script_row(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, lines in (("src/big.rs", 850), ("scripts/ci/big.py", 850)):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(body(lines), encoding="utf-8")
            (root / "file-size-baseline.txt").write_text("", encoding="utf-8")
            status, out = run_main(root, ["--update"], False)
            text = (root / "file-size-baseline.txt").read_text(encoding="utf-8")
        self.assertEqual(status, 0, out)
        self.assertIn("850 src/big.rs", text)
        self.assertNotIn("scripts/ci/big.py", text)

    def test_n7_update_while_off_keeps_every_script_row_and_refreshes_rust(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, lines in (("src/big.rs", 850), ("scripts/ci/kept.py", 850)):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(body(lines), encoding="utf-8")
            (root / "file-size-baseline.txt").write_text(
                "# moved-from scripts/old.py\n860 scripts/ci/kept.py\n900 src/big.rs\n", encoding="utf-8")
            status, out = run_main(root, ["--update"], False)
            text = (root / "file-size-baseline.txt").read_text(encoding="utf-8")
        self.assertEqual(status, 0, out)
        self.assertIn("# moved-from scripts/old.py\n860 scripts/ci/kept.py\n", text)
        self.assertIn("850 src/big.rs", text)
        self.assertIn("baseline updated: 2 files", out)

    def test_n8_the_written_header_names_both_permitted_additions(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            gate = load_gate(root)
            gate.write_baseline({"src/big.rs": 850})
            text = gate.BASELINE.read_text(encoding="utf-8")
        self.assertIn("moved-from", text)
        self.assertIn("already that long at the base", text)

    def test_n9_a_tracked_symlink_to_a_big_file_is_not_a_script(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "scripts/big.txt").write_text(body(900), encoding="utf-8")
            (root / "scripts/link.py").symlink_to("big.txt")
            (root / "file-size-baseline.txt").write_text("", encoding="utf-8")
            status, out = run_main(root, [], True)
        self.assertEqual(status, 0, out)
        self.assertNotIn("link.py", out)


class GitBacked(unittest.TestCase):
    """The ratchet against a real base commit: the base tree is where a row's earlier size is measured."""

    def repo(self, base: dict[str, str], head: dict[str, str], links: dict[str, str] | None = None,
             enforce_scripts: bool | None = True) -> tuple[int, str]:
        """Commit `base`, then `head` on top (a file absent from `head` is removed), and run the gate
        with `--base` the first commit. `links` are symlink entries (path: target text) added to the base
        commit through git's index, so no OS symlink is needed."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args: str) -> str:
                done = subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                    cwd=root, capture_output=True, text=True, check=True)
                return done.stdout.strip()

            git("init", "-q")
            for step, files in (("base", base), ("head", head)):
                for rel in list(base) + list(head):
                    if rel not in files and (root / rel).exists():
                        (root / rel).unlink()
                for rel, text in files.items():
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_text(text, encoding="utf-8")
                git("add", "-A")
                if step == "base":
                    for rel, target in (links or {}).items():
                        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=root, input=target,
                                              capture_output=True, text=True, check=True).stdout.strip()
                        git("update-index", "--add", "--cacheinfo", f"120000,{blob},{rel}")
                git("commit", "-q", "-m", step)
                if step == "base":
                    first = git("rev-parse", "HEAD")
            return run_main(root, ["--base", first], enforce_scripts)

    BASELINE_FILE = "file-size-baseline.txt"

    def test_g1_a_script_already_oversized_at_the_base_gets_a_row(self):
        status, out = self.repo(
            {"scripts/big.py": body(850), self.BASELINE_FILE: ""},
            {"scripts/big.py": body(850), self.BASELINE_FILE: "850 scripts/big.py\n"})
        self.assertEqual(status, 0, out)

    def test_g12_the_gate_as_shipped_takes_script_rows_for_files_already_oversized_at_the_base(self):
        # What the merge train applies to the change that adds the script rows: the base's own gate, as it
        # ships (scripts not yet enforced), with `--base`. A row for a script already that long at the base
        # is accepted.
        status, out = self.repo(
            {"scripts/big.py": body(850), self.BASELINE_FILE: ""},
            {"scripts/big.py": body(850), self.BASELINE_FILE: "850 scripts/big.py\n"}, enforce_scripts=None)
        self.assertEqual(status, 0, out)
        self.assertNotIn("FAIL", out)

    def test_g13_the_gate_as_shipped_still_refuses_an_inflated_script_row(self):
        status, out = self.repo(
            {"scripts/big.py": body(850), self.BASELINE_FILE: ""},
            {"scripts/big.py": body(900), self.BASELINE_FILE: "900 scripts/big.py\n"}, enforce_scripts=None)
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/big.py: the baseline gains a row (900 lines)", out)

    def test_g14_a_script_with_lone_cr_line_endings_counts_alike_at_the_base_and_now(self):
        # The working tree reader turns a lone CR into a line break; the base reader must count the same
        # text the same way, or a row for a file that was already that long is refused.
        text = "x\r" * 850
        status, out = self.repo(
            {"scripts/cr.py": text, self.BASELINE_FILE: ""},
            {"scripts/cr.py": text, self.BASELINE_FILE: "850 scripts/cr.py\n"})
        self.assertEqual(status, 0, out)

    def test_g2_a_mark_cannot_re_arm_once_no_script_row_is_left(self):
        status, out = self.repo(
            {"scripts/new.py": body(100), self.BASELINE_FILE: ""},
            {"scripts/new.py": body(900), self.BASELINE_FILE: "# newly-measured\n900 scripts/new.py\n"})
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/new.py", out)

    def test_g3_an_inflated_count_is_refused_even_with_a_mark(self):
        status, out = self.repo(
            {"scripts/big.py": body(850), self.BASELINE_FILE: ""},
            {"scripts/big.py": body(900), self.BASELINE_FILE: "# newly-measured\n900 scripts/big.py\n"})
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/big.py", out)

    def test_g4_a_renamed_script_needs_moved_from_even_with_a_mark(self):
        status, out = self.repo(
            {"scripts/old.py": body(900), self.BASELINE_FILE: ""},
            {"scripts/new.py": body(900), self.BASELINE_FILE: "# newly-measured\n900 scripts/new.py\n"})
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/new.py", out)

    def test_g5_a_new_oversized_rust_file_is_refused(self):
        status, out = self.repo(
            {"src/x.rs": body(100), self.BASELINE_FILE: ""},
            {"src/x.rs": body(900), self.BASELINE_FILE: "900 src/x.rs\n"})
        self.assertEqual(status, 1, out)
        self.assertIn("src/x.rs", out)

    def test_g6_a_tracked_script_under_node_modules_is_measured(self):
        status, out = self.repo(
            {self.BASELINE_FILE: ""},
            {"scripts/web/node_modules/big.py": body(801), self.BASELINE_FILE: ""})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/web/node_modules/big.py: 801 lines", out)

    def test_g7_a_script_of_801_lines_without_a_final_newline_fails(self):
        status, out = self.repo(
            {self.BASELINE_FILE: ""},
            {"scripts/edge.py": body(800) + "fn last() {}", self.BASELINE_FILE: ""})
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL scripts/edge.py: 801 lines", out)

    def test_g8_an_untracked_script_is_not_measured(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "scripts/gate-env/.venv").mkdir(parents=True)
            (root / "scripts/gate-env/.venv/pkg.py").write_text(body(2000), encoding="utf-8")
            (root / "file-size-baseline.txt").write_text("", encoding="utf-8")
            status, out = run_main(root, [])
        self.assertEqual(status, 0, out)

    def test_g9_a_new_row_above_the_files_size_at_head_is_refused(self):
        # The file shrank after the base: a row at the old size would let it grow back unchecked.
        status, out = self.repo(
            {"scripts/big.py": body(1000), self.BASELINE_FILE: ""},
            {"scripts/big.py": body(850), self.BASELINE_FILE: "1000 scripts/big.py\n"})
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/big.py", out)

    def test_g10_a_symlink_at_the_base_is_not_a_past_size(self):
        # A symlink's blob is its target text; a 900-line target must not stand for a 900-line script.
        status, out = self.repo(
            {self.BASELINE_FILE: ""},
            {"scripts/link.py": body(900), self.BASELINE_FILE: "900 scripts/link.py\n"},
            links={"scripts/link.py": "\n" * 900})
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/link.py", out)

    def test_g11_a_diverged_branch_is_measured_at_the_merge_base_not_the_tip(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                            cwd=root, check=True, capture_output=True)
            git("init", "-q")
            (root / "scripts").mkdir()
            (root / "scripts/big.py").write_text(body(850), encoding="utf-8")
            (root / self.BASELINE_FILE).write_text("", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "branch point")
            git("branch", "-M", "line")
            git("branch", "feature")
            (root / "scripts/big.py").write_text(body(700), encoding="utf-8")
            git("commit", "-qam", "the tip shrinks it")
            git("checkout", "-q", "feature")
            (root / self.BASELINE_FILE).write_text("850 scripts/big.py\n", encoding="utf-8")
            self.assertEqual(run_main(root, ["--base", "line", "--compare", "merge-base"])[0], 0)
            status, out = run_main(root, ["--base", "line"])
        self.assertEqual(status, 1, out)
        self.assertIn("scripts/big.py", out)


class CrossKind(unittest.TestCase):
    """One kind's shrink must not pay for another kind's new oversized row."""

    def ratchet(self, base, head, moved):
        return load_gate(Path("/nonexistent")).check_ratchet(base, head, moved)

    def test_k1_a_shrinking_script_does_not_fund_a_new_rust_row(self):
        errors = self.ratchet({"scripts/x.py": 1000}, {"scripts/x.py": 900, "src/new.rs": 900},
                              {"src/new.rs": ["scripts/x.py"]})
        self.assertTrue(any("src/new.rs" in e for e in errors), errors)

    def test_k2_a_shrinking_rust_file_does_not_fund_a_new_script_row(self):
        errors = self.ratchet({"src/x.rs": 1000}, {"src/x.rs": 900, "scripts/new.py": 900},
                              {"scripts/new.py": ["src/x.rs"]})
        self.assertTrue(any("scripts/new.py" in e for e in errors), errors)

    def test_k3_a_move_within_one_kind_still_passes(self):
        self.assertEqual(self.ratchet({"scripts/x.py": 1000}, {"scripts/x.py": 900, "scripts/y.py": 850},
                                      {"scripts/y.py": ["scripts/x.py"]}), [])

    def test_k4_a_donor_that_shrank_too_little_does_not_fund_the_row(self):
        errors = self.ratchet({"scripts/x.py": 1000}, {"scripts/x.py": 990, "scripts/y.py": 900},
                              {"scripts/y.py": ["scripts/x.py"]})
        self.assertTrue(any("total script excess rises" in e for e in errors), errors)


class AlreadyOversized(unittest.TestCase):
    """A new row is accepted only for a file that was already at least that long at the base commit."""

    def ratchet(self, base, head, was, moved=None):
        return load_gate(Path("/nonexistent")).check_ratchet(base, head, moved, lambda path: was.get(path))

    def test_w1_a_row_for_a_file_that_was_that_long_passes_and_stays_out_of_the_total(self):
        self.assertEqual(self.ratchet({}, {"scripts/a.py": 1000}, {"scripts/a.py": 1000}), [])

    def test_w2_a_file_that_did_not_exist_is_refused(self):
        errors = self.ratchet({}, {"scripts/a.py": 1000}, {})
        self.assertTrue(any("scripts/a.py" in e and "gains a row" in e for e in errors), errors)

    def test_w3_a_file_that_was_shorter_is_refused(self):
        errors = self.ratchet({}, {"scripts/a.py": 1000}, {"scripts/a.py": 999})
        self.assertTrue(any("scripts/a.py" in e and "gains a row" in e for e in errors), errors)

    def test_w4_a_listed_row_that_grows_still_fails_whatever_it_was(self):
        errors = self.ratchet({"scripts/a.py": 1000}, {"scripts/a.py": 1001}, {"scripts/a.py": 5000})
        self.assertTrue(any("1001" in e for e in errors), errors)

    def test_w5_without_a_base_lookup_a_new_row_is_refused(self):
        errors = load_gate(Path("/nonexistent")).check_ratchet({}, {"scripts/a.py": 1000})
        self.assertTrue(any("gains a row" in e for e in errors), errors)


class Enumeration(unittest.TestCase):
    def test_e1_the_scripts_measured_are_the_tracked_ones(self):
        root = Path(__file__).resolve().parents[2]
        gate = load_gate(root)
        listed = subprocess.run(["git", "ls-files", "-z", "--", "scripts"], cwd=root, capture_output=True,
                                text=True, check=True).stdout.split("\0")
        tracked = sorted(n for n in listed if n.endswith(".py"))
        self.assertEqual(gate.tracked_scripts(), tracked)
        self.assertGreater(len(tracked), 100)

    def test_e2_a_tracked_name_with_a_carriage_return_is_listed_exactly(self):
        # Text-mode output would turn the CR into a newline and name another file.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=root, input="x\n",
                                  capture_output=True, text=True, check=True).stdout.strip()
            subprocess.run(["git", "update-index", "--add", "--cacheinfo", f"100644,{blob},scripts/a\rb.py"],
                           cwd=root, check=True)
            self.assertEqual(load_gate(root).tracked_scripts(), ["scripts/a\rb.py"])


if __name__ == "__main__":
    unittest.main()
