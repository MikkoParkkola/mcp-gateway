#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The second half of the timing-assert guard's tests, collected by
test_check_timing_asserts.py like the other row modules: the allowlist and its
base ref, the lexer, the test-section reader, and the runs that must agree in
pull-request and whole-tree mode. The rows these share live in
check_timing_asserts_fixtures.py.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path

from check_timing_asserts_fixtures import HANG, PATH, guard, scan, ScratchGit
from check_timing_asserts_deadline_rows import RULE as DEADLINE_RULE


class ModesAgree(unittest.TestCase):
    """A changed line meets the 5 s rule as the same line does once merged: one verdict in the
    pull-request run (`--base line --compare merge-base`, as CI runs it) and in the whole-tree run."""

    REL = "tests/agree_rows.rs"
    ORACLE = "    // timing-oracle: vs SHUTDOWN_TIMEOUT (why: the chain must be gone inside the stop total)"

    def setUp(self):
        self.scratch = ScratchGit()
        self.addCleanup(self.scratch.close)
        git = self.scratch.git
        git("init", "-q", "-b", "line")
        (self.scratch.root / "README").write_text("x\n")
        guard.ALLOWLIST.parent.mkdir(parents=True)
        guard.ALLOWLIST.write_text("")
        git("add", ".")
        git("commit", "-q", "-m", "the line")
        git("checkout", "-q", "-b", "feature")

    def commit(self, window, oracle, tail="", message="the change"):
        """Commit the row file: one test fn whose only window is `window`, under an oracle or a plain
        comment on the same line number; `tail` is appended to the assert line (a comment edits it)."""
        lines = [
            "use std::time::{Duration, Instant};",
            "const SLACK: Duration = Duration::from_secs(2);",
            "#[tokio::test]",
            "async fn case() {",
            "    let total = budget();",
            "    let started = Instant::now();",
            "    work().await;",
            "    let gone = started.elapsed();",
            self.ORACLE if oracle else "    // the chain is gone",
            f'    assert!(gone <= {window}, "too slow");{tail}',
            "}",
        ]
        rs = self.scratch.root / self.REL
        rs.parent.mkdir(parents=True, exist_ok=True)
        rs.write_text("\n".join(lines) + "\n")
        self.scratch.git("add", ".")
        self.scratch.git("commit", "-q", "-m", message)

    def modes(self):
        """(rc, error lines) of the pull-request run, then of the whole-tree run: every printed line
        except the two summaries and the whole-tree notice."""
        runs = []
        for argv in (["--base", "line", "--compare", "merge-base"], []):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = guard.main(argv)
            said = [x for x in out.getvalue().splitlines()
                    if not (x.startswith(("No --base:", "cfg items:")) or " timing asserts or timeouts under " in x)]
            runs.append((rc, said))
        return runs

    def run_modes(self, window, oracle):
        self.commit(window, oracle)
        return self.modes()

    def test_an_oracled_unresolvable_window_fails_in_both_modes(self):
        fail = 'FAIL tests/agree_rows.rs:10 (case): unresolvable window, window ?: assert!(gone <= total + SLACK, "")'
        self.assertEqual(self.run_modes("total + SLACK", oracle=True), [(1, [fail]), (1, [fail])])

    def test_an_unresolvable_window_without_an_oracle_fails_in_both_modes(self):
        fail = 'FAIL tests/agree_rows.rs:10 (case): unresolvable window, window ?: assert!(gone <= total + SLACK, "")'
        self.assertEqual(self.run_modes("total + SLACK", oracle=False), [(1, [fail]), (1, [fail])])

    def test_an_oracled_two_second_window_fails_in_both_modes(self):
        fail = 'FAIL tests/agree_rows.rs:10 (case): under 5 s, window 2 s: assert!(gone <= Duration::from_secs(2), "")'
        self.assertEqual(self.run_modes("Duration::from_secs(2)", oracle=True), [(1, [fail]), (1, [fail])])

    def test_a_two_second_window_without_an_oracle_fails_in_both_modes(self):
        fail = 'FAIL tests/agree_rows.rs:10 (case): under 5 s, window 2 s: assert!(gone <= Duration::from_secs(2), "")'
        self.assertEqual(self.run_modes("Duration::from_secs(2)", oracle=False), [(1, [fail]), (1, [fail])])

    def test_a_listed_window_given_an_oracle_stays_listed_in_both_modes(self):
        # The line already holds a listed 2 s window. The change puts an oracle above it and edits the
        # assert line (a trailing comment), so the line is new in the pull-request run.
        git = self.scratch.git
        git("checkout", "-q", "line")
        self.commit("Duration::from_secs(2)", oracle=False, message="a listed window")
        listed = guard.Row(self.REL, "case", 'assert!(gone <= Duration::from_secs(2), "")', "kept")
        guard.ALLOWLIST.write_text(guard.format_row(listed) + "\n")
        git("commit", "-q", "-am", "list it")
        git("checkout", "-q", "-B", "feature")
        self.commit("Duration::from_secs(2)", oracle=True, tail=" // edited")
        self.assertEqual(self.modes(), [(0, []), (0, [])])

    def test_an_oracled_five_second_window_passes_in_both_modes(self):
        # The oracle still exempts the 10 s floor: dropping it there too would fail this in PR mode.
        self.assertEqual(self.run_modes("Duration::from_secs(5)", oracle=True), [(0, []), (0, [])])

    def test_an_oracled_twelve_second_window_passes_in_both_modes(self):
        self.assertEqual(self.run_modes("Duration::from_secs(12)", oracle=True), [(0, []), (0, [])])

    def test_a_twelve_second_window_without_an_oracle_passes_in_both_modes(self):
        self.assertEqual(self.run_modes("Duration::from_secs(12)", oracle=False), [(0, []), (0, [])])

    def test_five_seconds_without_an_oracle_fails_only_the_new_code_floor(self):
        floor = 'FAIL tests/agree_rows.rs:10 (case): under the 10 s floor, window 5 s: assert!(gone <= Duration::from_secs(5), "")'
        self.assertEqual(self.run_modes("Duration::from_secs(5)", oracle=False), [(1, [floor]), (0, [])])

class Allowlist(unittest.TestCase):
    def setUp(self):
        self.found = scan("assert!(start.elapsed() < Duration::from_secs(1));")
        self.row = guard.Row(PATH, "case", self.found[0].assertion, "converted in PR2 (part-2)")

    def test_a_listed_assert_passes(self):
        self.assertEqual(guard.judge(self.found, [self.row], None), [])

    def test_an_unlisted_assert_fails(self):
        self.assertEqual(len(guard.judge(self.found, [], None)), 1)

    def test_a_stale_row_fails(self):
        errors = guard.judge([], [self.row], None)
        self.assertEqual(len(errors), 1)
        self.assertIn("STALE", errors[0])

    def test_an_ambiguous_row_fails(self):
        errors = guard.judge(self.found * 2, [self.row], None)
        self.assertTrue(any("AMBIGUOUS" in e for e in errors), errors)

    def test_the_list_may_shrink_against_its_base(self):
        self.assertEqual(guard.judge(self.found, [self.row], [self.row, self.row._replace(fn="other")]), [])

    def test_the_list_may_not_grow_against_its_base(self):
        errors = guard.judge(self.found, [self.row], [])
        self.assertTrue(any("NEW ROW" in e for e in errors), errors)

    def test_a_row_round_trips_through_the_file_format(self):
        self.assertEqual(guard.parse_allowlist(guard.format_row(self.row) + "\n"), [self.row])


class BaseRef(unittest.TestCase):
    """`--base` reads the list at a commit; only a commit without one skips."""

    def setUp(self):
        self.scratch = ScratchGit()
        self.dir = self.scratch.dir
        root = self.scratch.root
        self.saved = self.scratch.saved
        git = self.scratch.git
        self.git = git

        git("init", "-q")
        (root / "README").write_text("x\n")
        git("add", "README")
        git("commit", "-q", "-m", "no list yet")
        self.cutover = git("rev-parse", "HEAD")
        guard.ALLOWLIST.parent.mkdir(parents=True)
        self.row = guard.Row(PATH, "case", "assert!(x)", "reason")
        guard.ALLOWLIST.write_text(guard.format_row(self.row) + "\n")
        git("add", ".")
        git("commit", "-q", "-m", "list")
        self.listed = git("rev-parse", "HEAD")

    def tearDown(self):
        self.scratch.close()

    def test_the_list_at_the_base_is_read(self):
        self.assertEqual(guard.read_base(self.listed), [self.row])

    def test_a_base_without_the_list_is_the_cutover(self):
        self.assertIsNone(guard.read_base(self.cutover))

    def test_an_unreadable_base_fails_rather_than_skipping(self):
        with self.assertRaises(SystemExit):
            guard.read_base("no-such-ref")

    # Merge-base mode (pull requests, lanes): the tip dropped the row after the branch was cut,
    # and the branch never touched it, so the branch point's list is the comparison; base mode
    # keeps the tip's.
    def test_merge_base_mode_reads_the_list_at_the_branch_point(self):
        self.git("branch", "-M", "line")
        self.git("branch", "feature")
        guard.ALLOWLIST.write_text("")
        self.git("commit", "-q", "-am", "the tip shrinks the list")
        self.git("checkout", "-q", "feature")
        pin = guard.comparison_commit(guard.ROOT, "line", guard.Compare.MERGE_BASE)
        self.assertEqual(pin, self.listed)
        self.assertEqual(guard.read_base(pin), [self.row])
        self.assertEqual(guard.read_base(guard._pinned_base("line")), [])

    def test_merge_base_mode_without_a_branch_point_refuses(self):
        self.git("branch", "-M", "line")
        self.git("checkout", "-q", "--orphan", "unrelated")
        self.git("commit", "-q", "-m", "unrelated history")
        self.git("checkout", "-q", "-f", "line")
        with self.assertRaisesRegex(SystemExit, "fetch full history"):
            guard.main(["--base", "unrelated", "--compare", "merge-base"])

    def test_added_lines_are_read_against_the_base(self):
        rs = Path(self.dir.name) / "src/x_tests.rs"
        rs.parent.mkdir(parents=True)
        rs.write_text("fn a() {}\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "rust")
        base = self.git("rev-parse", "HEAD")
        rs.write_text("fn a() {}\nfn b() {}\n")
        self.assertEqual(guard.added_lines(base), {"src/x_tests.rs": {2}})


class TimeoutRowsAreShrinkOnly(unittest.TestCase):
    """A `.timeout(` row added since the base is NEW like any other row."""

    def test_a_new_timeout_row_is_refused(self):
        row = guard.Row(PATH, "case", ".timeout(Duration::from_millis(120))", "the expiry is the behaviour under test")
        found = [guard.Finding(PATH, "case", row.assertion, 3, 0.12, "under 5 s")]
        errors = guard.judge(found, [row], [])
        self.assertTrue(any(e.startswith("NEW ROW") for e in errors), errors)
        self.assertEqual(guard.judge(found, [row], [row]), [])


class Lexer(unittest.TestCase):
    """The literal and comment blanking the scan stands on."""

    blank = staticmethod(guard.blank_strings_and_comments)

    def test_strings_and_comments_blank_and_code_survives(self):
        self.assertEqual(self.blank('a("x") // c\nb'), 'a("") \nb')
        self.assertEqual(self.blank("a /* x\ny */ b"), "a \n b")

    def test_an_escaped_quote_does_not_end_the_string(self):
        self.assertEqual(self.blank(r'f("a\"elapsed()\"b"); g'), 'f(""); g')

    def test_raw_and_raw_byte_strings_blank_to_their_closing_hashes(self):
        self.assertEqual(self.blank('x(r#"a "q" elapsed()"#); y'), 'x(""); y')
        self.assertEqual(self.blank('x(br"elapsed()"); y'), 'x(""); y')

    def test_an_identifier_ending_in_r_is_not_a_raw_prefix(self):
        # `bar` then a plain string, not a raw string opened by its last `r`.
        self.assertEqual(self.blank('bar"x" + y'), 'bar"" + y')

    def test_a_lifetime_is_not_a_char_literal(self):
        self.assertEqual(self.blank("fn f<'a>(s: &'a str) { g('x') }"), "fn f<'a>(s: &'a str) { g(' ') }")

    def test_line_numbers_survive_multiline_literals(self):
        code = 'let s = "one\ntwo";\n/* a\nb */\nassert!(start.elapsed() < Duration::from_millis(1));'
        found = guard.scan_text(PATH, "fn case() {\n    let start = Instant::now();\n" + code + "\n}\n", {})
        self.assertEqual([f.line for f in found], [7])


class TestSection(unittest.TestCase):
    """Test code in a product file is the `#[cfg(test)]` item that holds it,
    not everything after the file's first `#[cfg(test)]` line: product code
    after an early test-only item is product code, and code inside a test
    item is still judged."""

    WINDOW = 'timeout(Duration::from_millis(100), f()).await.expect("x");'

    def product_after(self, early: str) -> str:
        return f"{early}\n\nasync fn product() {{\n{self.WINDOW}\n}}\n"

    # Each layout puts product code after an early test-only item.
    EARLY = {
        "test-only fn": "#[cfg(test)]\nfn helper() {}",
        "test-only const fn": "#[cfg(test)]\nconst fn helper() -> u8 {\n    0\n}",
        "test-only use": "#[cfg(test)]\nuse crate::fixture::Probe;",
        "path module": '#[cfg(test)]\n#[path = "x_tests.rs"]\nmod tests;',
        "inline module": "#[cfg(test)]\nmod tests {\n    fn helper() {}\n}",
    }

    def timeouts(self, text):
        return guard.scan_timeouts("src/x.rs", text, {}, {})

    def new(self, text):
        lines = set(range(1, text.count("\n") + 2))
        return guard.scan_new("src/x.rs", text, HANG, {}, lines)

    def test_product_code_after_an_early_test_item_is_not_test_code(self):
        for name, early in self.EARLY.items():
            with self.subTest(layout=name):
                text = self.product_after(early)
                self.assertEqual(self.timeouts(text), [], text)
                self.assertEqual(self.new(text), [], text)

    def test_code_inside_a_test_module_is_judged(self):
        text = f"fn product() {{}}\n\n#[cfg(test)]\nmod tests {{\n    async fn case() {{\n{self.WINDOW}\n    }}\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)
        self.assertTrue(self.new(text), text)

    def test_code_inside_a_test_only_fn_is_judged(self):
        text = f"fn product() {{}}\n\n#[cfg(test)]\nasync fn helper() {{\n{self.WINDOW}\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)
        self.assertTrue(self.new(text), text)

    def test_a_test_module_that_never_closes_holds_the_rest_of_the_file(self):
        text = f"#[cfg(test)]\nmod tests {{\n    fn helper() {{}}\n\nasync fn case() {{\n{self.WINDOW}\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)
        self.assertTrue(self.new(text), text)

    # A comma in a generic header or a `where` clause is inside the item: the
    # item ends at its block, so code in its body is still judged.
    GENERIC = {
        "generic params": "#[cfg(test)]\nasync fn helper<T, U>(t: T, u: U) {{\n{w}\n}}\n",
        "generic return": "#[cfg(test)]\nasync fn helper() -> Result<u8, String> {{\n{w}\nOk(0)\n}}\n",
        "where clause": "#[cfg(test)]\nasync fn helper<T>(t: T)\nwhere\n    T: Send,\n    T: Sync,\n{{\n{w}\n}}\n",
        "braced const generic": "#[cfg(test)]\nasync fn helper() -> Probe<{{ N }}> {{\n{w}\nProbe\n}}\n",
        "braced const generic impl": "#[cfg(test)]\nimpl Probe<{{ 1 + 1 }}> {{\n    async fn helper() {{\n{w}\n    }}\n}}\n",
        "shift in a const generic": "#[cfg(test)]\nasync fn helper() -> Probe<{{ 8 >> 1 }}> {{\n{w}\nProbe\n}}\n",
        "comparison in a const generic": "#[cfg(test)]\nasync fn helper() -> Probe<{{ if A > B {{ 1 }} else {{ 2 }} }}> {{\n{w}\nProbe\n}}\n",
        "generic impl": "#[cfg(test)]\nimpl<T, U> Probe<T, U> {{\n    async fn helper() {{\n{w}\n    }}\n}}\n",
    }

    def test_a_comma_in_a_generic_header_does_not_end_the_item(self):
        for name, shape in self.GENERIC.items():
            with self.subTest(shape=name):
                text = "fn product() {}\n\n" + shape.format(w=self.WINDOW)
                self.assertEqual(len(self.timeouts(text)), 1, text)
                self.assertTrue(self.new(text), text)

    def test_a_test_only_let_is_judged_to_its_semicolon(self):
        window = self.WINDOW.rstrip(";")
        text = f"async fn product() {{\n    #[cfg(test)]\n    let x = {{ 0 }} + {window};\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_test_only_let_runs_past_a_cast_after_its_block(self):
        window = self.WINDOW.rstrip(";")
        text = f"async fn product() {{\n    #[cfg(test)]\n    let x = {{ 0 }} as u64\n        + {window};\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_test_only_let_runs_past_a_range_after_its_block(self):
        window = self.WINDOW.rstrip(";")
        text = f"async fn product() {{\n    #[cfg(test)]\n    let r = {{ 0 }}\n        .. {window};\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_an_outer_test_cfg_makes_the_whole_file_test_code(self):
        text = f"#![cfg(test)]\n\nfn first() {{}}\n\nasync fn helper() {{\n{self.WINDOW}\n}}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)

    ELAPSED = "assert!(start.elapsed() < Duration::from_secs(9));"

    def test_new_code_judges_an_elapsed_assert_only_in_test_code(self):
        product = f"#[cfg(test)]\nfn helper() {{}}\n\nfn product() {{\n{self.ELAPSED}\n}}\n"
        self.assertEqual(self.new(product), [], product)
        inside = f"#[cfg(test)]\nmod tests {{\n    fn case() {{\n{self.ELAPSED}\n    }}\n}}\n"
        self.assertIn(guard.FLOOR, [f.rule for f in self.new(inside)], inside)

    def test_full_mode_still_judges_an_elapsed_assert_anywhere(self):
        text = "fn product() {\nassert!(start.elapsed() < Duration::from_millis(100));\n}\n"
        self.assertEqual(len(guard.scan_text("src/x.rs", text, {})), 1, text)

    def test_a_restricted_visibility_fn_with_a_where_comma_is_judged(self):
        text = (
            "fn product() {}\n\n#[cfg(test)]\npub(crate) async fn helper<T>()\nwhere\n    T: Send,\n    T: Sync,\n{\n"
            + self.WINDOW + "\n}\n"
        )
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_test_only_field_runs_past_a_cast_after_its_block(self):
        window = self.WINDOW.rstrip(";").removesuffix('.expect("x")')
        text = (
            "fn product() {\n    let c = C {\n        #[cfg(test)]\n        x: { 0 } as u64\n"
            f'            + {window}.expect("x"),\n        y: 1,\n    }};\n}}\n'
        )
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_comparison_in_a_test_only_statement_does_not_hold_product_code(self):
        text = (
            "async fn product() {\n    #[cfg(test)]\n    if 1 < 2 {\n        probe();\n    }\n"
            f"{self.WINDOW}\n}}\n"
        )
        self.assertEqual(self.timeouts(text), [], text)

    def test_a_test_only_field_with_nested_generics_ends_at_its_comma(self):
        text = (
            "fn product() {\n    let c = C {\n        #[cfg(test)]\n"
            "        probe: make::<Map<A, B>>(),\n        timeout_ms: 50,\n    };\n}\n"
        )
        self.assertEqual(self.new(text), [], text)

    def test_a_line_shared_by_a_test_item_and_product_code_is_judged(self):
        text = f"#[cfg(test)] fn a() {{}} async fn product() {{ {self.WINDOW} }}\n"
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_nested_block_comment_does_not_end_a_test_module(self):
        text = (
            "fn product() {}\n\n#[cfg(test)]\nmod tests {\n    /* outer /* inner */ } */\n"
            f"    async fn case() {{\n{self.WINDOW}\n    }}\n}}\n"
        )
        self.assertEqual(len(self.timeouts(text)), 1, text)
        self.assertTrue(self.new(text), text)

    def test_a_nested_comment_inside_a_test_fn_keeps_its_whole_body(self):
        text = (
            "#[cfg(test)]\nmod tests {\n    #[tokio::test]\n    async fn case() {\n"
            "        /* outer /* inner */ } */\n"
            "        tokio::time::sleep(Duration::from_millis(1500)).await;\n"
            "        assert!(cancels() == 1);\n    }\n}\n"
        )
        self.assertIn(guard.SLEEP, [f.rule for f in self.new(text)], text)

    SLEEP_WINDOW = "tokio::time::sleep(Duration::from_millis(1500)).await;\nassert!(cancels() == 1);"

    def test_the_sleep_shape_is_judged_in_a_generic_headed_test_fn(self):
        for header in ("async fn case() -> Probe<{ 1 + 1 }>", "async fn case<T, U>()", "async fn case() -> Probe<{ 8 >> 1 }>"):
            with self.subTest(header=header):
                text = f"#[cfg(test)]\nmod tests {{\n    #[tokio::test]\n    {header} {{\n{self.SLEEP_WINDOW}\n    }}\n}}\n"
                self.assertIn(guard.SLEEP, [f.rule for f in self.new(text)], text)

    def test_a_quote_inside_a_nested_comment_hides_no_code(self):
        text = (
            "#[cfg(test)]\nmod tests {\n    async fn case() {\n"
            '        /* outer /* inner */ " */\n'
            f"{self.WINDOW}\n    }}\n}}\n"
        )
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_second_test_item_after_product_code_is_judged(self):
        text = (
            "#[cfg(test)]\nfn early() {}\n\nasync fn product() {\n" + self.WINDOW + "\n}\n\n"
            "#[cfg(test)]\nmod tests {\n    async fn case() {\n" + self.WINDOW + "\n    }\n}\n"
        )
        self.assertEqual([f.fn for f in self.timeouts(text)], ["case"], text)
        self.assertEqual({f.fn for f in self.new(text)} - {""}, {"case"}, text)

    # A compound cfg is test-only when a bare `test` sits under `all(..)` alone
    # (no `any` or `not` above it): the item is compiled only in tests.
    TEST_ONLY_CFGS = (
        '#[cfg(all(test, feature = "firewall"))]',
        "#[cfg(all(unix, test))]",
        "#[cfg(all(unix, all(test, feature = \"webui\")))]",
        "#[cfg( test )]",
        "#[cfg(all( test ,unix ))]",
        "#[cfg(any(all(test, unix), all(test, windows)))]",
    )
    NOT_TEST_ONLY_CFGS = (
        '#[cfg(any(test, feature = "firewall"))]',
        "#[cfg(all(not(test), unix))]",
        "#[cfg(not(test))]",
        "#[cfg(all(unix, any(test, windows)))]",
        "#[cfg(feature = \"test\")]",
        "#[cfg(any(all(test, unix), windows))]",
    )

    def test_an_item_under_a_test_only_compound_cfg_is_judged(self):
        for cfg in self.TEST_ONLY_CFGS:
            with self.subTest(cfg=cfg):
                text = f"fn product() {{}}\n\n{cfg}\nmod tests {{\n    async fn case() {{\n{self.WINDOW}\n    }}\n}}\n"
                self.assertEqual(len(self.timeouts(text)), 1, text)
                self.assertTrue(self.new(text), text)

    def test_product_code_after_a_test_only_compound_cfg_item_is_not_test_code(self):
        for cfg in self.TEST_ONLY_CFGS:
            with self.subTest(cfg=cfg):
                text = self.product_after(f"{cfg}\nfn helper() {{}}")
                self.assertEqual(self.timeouts(text), [], text)
                self.assertEqual(self.new(text), [], text)

    def test_an_item_under_a_cfg_that_also_builds_outside_tests_is_product_code(self):
        for cfg in self.NOT_TEST_ONLY_CFGS:
            with self.subTest(cfg=cfg):
                text = f"{cfg}\nmod m {{\n    async fn product() {{\n{self.WINDOW}\n    }}\n}}\n"
                self.assertEqual(self.timeouts(text), [], text)
                self.assertEqual(self.new(text), [], text)

    def test_an_unsure_file_is_judged_as_test_code_throughout(self):
        # The parser cannot read this file cleanly (a cfg on a struct-pattern
        # field), so it is unsure as a whole; this gate looks for test code,
        # so all of it is judged (LEAN_LONG).
        text = (
            "fn p(s: S) {\n    let S {\n        #[cfg(feature = \"x\")]\n        a,\n        b,\n    } = s;\n}\n"
            f"#[cfg(test)]\nfn helper() {{}}\n\nasync fn product() {{\n{self.WINDOW}\n}}\n"
        )
        self.assertEqual(len(self.timeouts(text)), 1, text)

    def test_a_product_file_without_test_items_has_no_test_code(self):
        self.assertEqual(self.timeouts(self.product_after("fn other() {}")), [])


class DeadlineUnchangedShape(unittest.TestCase):
    """D26, D26b: a short deadline handed to a success-asserted call is reported by a pull-request
    run even when none of its lines changed, exactly as the whole-tree run reports it."""

    REL = "src/deadline_rows_tests.rs"

    def setUp(self):
        self.scratch = ScratchGit()
        self.addCleanup(self.scratch.close)

    def both_runs(self, deadline):
        """Commit a test fn handing `deadline` to a lock on the line, branch with an unrelated change,
        then return (rc, FAIL lines) of the pull-request run and of the whole-tree run."""
        git, root = self.scratch.git, self.scratch.root
        git("init", "-q", "-b", "line")
        guard.ALLOWLIST.parent.mkdir(parents=True)
        guard.ALLOWLIST.write_text("")
        (root / "src").mkdir()
        (root / self.REL).write_text(
            "#[test]\nfn hands_a_deadline() {\n"
            f'    lock(p, Instant::now() + {deadline}).expect("held");\n}}\n'
        )
        git("add", ".")
        git("commit", "-q", "-m", "the row file")
        git("checkout", "-q", "-b", "feature")
        (root / "NOTES").write_text("unrelated\n")
        git("add", ".")
        git("commit", "-q", "-m", "an unrelated change")
        results = []
        for argv in (["--base", "line", "--compare", "merge-base"], []):
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                rc = guard.main(argv)
            results.append((rc, [x for x in printed.getvalue().splitlines() if x.startswith("FAIL")]))
        return results

    def test_d26_an_unresolvable_deadline_is_reported_by_both_runs(self):
        (pr, tree) = self.both_runs("given")
        self.assertEqual(pr, tree)
        self.assertEqual(pr[0], 1)
        self.assertTrue(pr[1] and all(DEADLINE_RULE in x for x in pr[1]), pr)

    def test_d26b_a_resolved_two_second_deadline_is_reported_by_both_runs(self):
        (pr, tree) = self.both_runs("Duration::from_secs(2)")
        self.assertEqual(pr, tree)
        self.assertEqual(pr[0], 1)
        self.assertTrue(pr[1] and all(DEADLINE_RULE in x for x in pr[1]), pr)


if __name__ == "__main__":
    unittest.main()
