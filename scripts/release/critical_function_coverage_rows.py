# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fixtures for the critical-function-coverage tests (the loaded grader, the crate source, the
coverage records and the registry header) and the head-line selection and local-macro cases.
test_critical_function_coverage.py imports the names and collects the two classes."""

import importlib.util
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("cfc", HERE / "critical_function_coverage.py")
cfc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cfc)

SOURCE = """\
fn guard(x: u8) -> bool {
    let s = "}";
    x > 1
}

#[cfg(unix)]
fn check(x: u8) -> bool {
    if x == 0 {
        return false;
    }
    true
}

#[cfg(windows)]
fn check(x: u8) -> bool {
    x != 0
}

fn helper() {}
"""

# guard 1-4 all hit; unix check 7-12: line 9 never hit; windows check absent.
LCOV = """\
SF:/build/repo/src/lib.rs
DA:1,3
DA:2,3
DA:3,3
DA:4,3
DA:7,2
DA:8,2
DA:9,0
DA:11,2
DA:12,2
DA:19,1
end_of_record
"""

HEADER = "# fixture\npath\tfn\toccurrence\ttier\tcategory\tqualified\treason\n"


class SelectHeadLines(unittest.TestCase):
    """A line that is only an optional `let <pattern> =` and a
    `[::]tokio::select! {` head holds no call, so its count is graded like any
    line, while nothing in the crate can rebind the name. Anything more on the
    line, a bare `select!`, or a crate that could rebind it keeps the earlier
    rule: unverifiable."""

    ARMS = "        () = ready() => 1,\n    };\n"

    def grade(self, head, count, extra=None, cargo=None):
        source = "fn waits(x: u8) -> bool {\n" + head + self.ARMS + "    x > 0\n}\n"
        last = source.count("\n")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text(source)
            if extra is not None:
                (root / "src/other.rs").write_text(extra)
            if cargo is not None:
                (root / "Cargo.toml").write_text(cargo)
            counts = {1: 1, 2: count, 3: 1, 4: 1, last - 1: 1, last: 1}
            records = "".join(f"DA:{n},{c}\n" for n, c in sorted(counts.items()))
            lcov = root / "cov.lcov"
            lcov.write_text(f"SF:/repo/src/lib.rs\n{records}end_of_record\n")
            inventory = root / "inv.tsv"
            inventory.write_text(HEADER + "src/lib.rs\twaits\t1\tcritical\td\twaits\tr\n")
            return cfc.grade(root, inventory, [lcov])[0]

    def assert_hit(self, head, **crate):
        result = self.grade(head, 3, **crate)
        self.assertEqual(result[4], [], head)
        self.assertEqual(result[9], [], head)

    def assert_unverifiable(self, head, **crate):
        result = self.grade(head, 3, **crate)
        self.assertEqual(result[4], [2], (head, crate))
        self.assertEqual(result[9], ["src/lib.rs:2 (head count 3)"], (head, crate))

    def test_a_reached_bare_tokio_select_head_is_graded_by_its_count(self):
        self.assert_hit("    let unanswered = tokio::select! {\n")
        self.assert_hit("    tokio::select! {\n")
        self.assert_hit("    let (a, mut b) = ::tokio::select! {\n")
        self.assert_hit("    let _ = tokio::select! {\n", cargo='[dependencies]\ntokio = { version = "1" }\n')

    def test_a_call_on_the_select_head_is_still_unverifiable(self):
        self.assert_unverifiable("    let x = tokio::select! { foo() => 1,\n")
        self.assert_unverifiable("    tokio::select! { biased; () = ready() => 1,\n")
        self.assert_unverifiable("    let x = pick(tokio::select! {\n")

    def test_anything_else_on_the_select_head_keeps_it_unverifiable(self):
        self.assert_unverifiable("    tokio::select! { biased;\n")
        self.assert_unverifiable("    let x: u8 = tokio::select! {\n")
        self.assert_unverifiable("    tokio::select! { // why\n")
        self.assert_unverifiable("    other::select! {\n")
        self.assert_unverifiable("    let x = select! {\n")

    def test_a_crate_that_could_rebind_the_name_is_not_exempt(self):
        head = "    let x = tokio::select! {\n"
        for extra in (
            "mod tokio { pub use crate::logs as select; }\n",
            "use crate::logs as tokio;\n",
            "use crate::logs as select;\n",
            "macro_rules! select { ($($t:tt)*) => {} }\n",
        ):
            with self.subTest(extra=extra):
                self.assert_unverifiable(head, extra=extra)
        for cargo in (
            '[dependencies]\ntokio = { package = "other", version = "1" }\n',
            '[dependencies.tokio]\npackage = "other"\n',
        ):
            with self.subTest(cargo=cargo):
                self.assert_unverifiable(head, cargo=cargo)

    def test_an_unreached_select_head_is_still_missed(self):
        result = self.grade("    let unanswered = tokio::select! {\n", 0)
        self.assertEqual(result[0], "BELOW")
        self.assertIn(2, result[4])
        self.assertEqual(result[9], [], "a count-0 head is missed, not unverifiable")


class LocalMacroCollection(unittest.TestCase):
    """A `macro_rules!` name leaves SAFE_MACROS only when the definition is
    code. Text in a string or comment does not count. A test-like path is
    not an exemption, and a file the blanker cannot lex is scanned raw."""

    def names(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel, text in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return cfc.macro_names(root)

    def test_quoted_macro_rules_text_leaves_format_safe(self):
        # format stays in SAFE_MACROS unless a real definition names it.
        rows = [
            ("string literal", {"src/lib.rs": 'const FIXTURE: &str = "macro_rules! format { () => {} }";\n'}, True),
            ("raw string", {"src/lib.rs": 'const FIXTURE: &str = r"macro_rules! format { () => {} }";\n'}, True),
            ("hashed raw string", {"src/lib.rs": 'const FIXTURE: &str = r#"macro_rules! format { () => {} }"#;\n'}, True),
            ("byte string", {"src/lib.rs": 'const FIXTURE: &[u8] = b"macro_rules! format { () => {} }";\n'}, True),
            ("byte raw string", {"src/lib.rs": 'const FIXTURE: &[u8] = br#"macro_rules! format { () => {} }"#;\n'}, True),
            ("line comment", {"src/lib.rs": "// macro_rules! format { () => {} }\n"}, True),
            ("block comment", {"src/lib.rs": "/* macro_rules! format { () => {} } */\n"}, True),
            ("real definition", {"src/lib.rs": "macro_rules! format { () => {} }\n"}, False),
        ]
        for label, files, stays in rows:
            with self.subTest(label=label):
                safe = self.names(files)
                if stays:
                    self.assertIn("format", safe)
                else:
                    self.assertNotIn("format", safe)

    def test_a_real_macro_in_a_tests_named_file_still_shadows(self):
        # No #[cfg(test)]. A *_tests.rs path must not hide the definition.
        rows = [
            (
                "tests-named file",
                {"src/identity_sources_tests.rs": "macro_rules! format { () => {} }\n"},
            ),
        ]
        for label, files in rows:
            with self.subTest(label=label):
                self.assertNotIn("format", self.names(files))

    def test_an_unlexable_file_is_scanned_raw(self):
        # c6_resolve.blank raises Unsupported on an unterminated string.
        # Scanning the raw text shadows the name instead of aborting the grade.
        rows = [
            (
                "unterminated string",
                {"src/lib.rs": 'const FIXTURE: &str = "macro_rules! format { () => {} }\n'},
            ),
        ]
        for label, files in rows:
            with self.subTest(label=label):
                self.assertNotIn("format", self.names(files))

    def test_lexer_shapes_before_a_real_definition_still_shadow(self):
        # Each shape is one the blanker must step over. The definition after
        # it is real and must still take its name off the safe set.
        real = "macro_rules! format { () => {} }\n"
        rows = [
            ("lifetime", "fn f<'a>(s: &'a str) {}\n"),
            ("quote char", "let q = '\"';\n"),
            ("byte quote char", "let q = b'\"';\n"),
            ("nested block comment", "/* outer /* inner */ tail */\n"),
            ("escaped-quote string", 'const S: &str = "say \\"hi\\"";\n'),
            ("multi-hash raw string", 'const S: &str = r##"he said "hi""##;\n'),
        ]
        for label, prefix in rows:
            with self.subTest(label=label):
                self.assertNotIn("format", self.names({"src/lib.rs": prefix + real}))

    def test_a_real_definition_beside_quoted_text_shadows_only_its_own_name(self):
        safe = self.names({
            "src/lib.rs": 'const FIXTURE: &str = "macro_rules! vec { () => {} }";\nmacro_rules! format { () => {} }\n',
        })
        self.assertNotIn("format", safe)
        self.assertIn("vec", safe)

    def test_a_comment_inside_a_real_header_still_shadows(self):
        safe = self.names({"src/lib.rs": "macro_rules /* c */ ! format { () => {} }\n"})
        self.assertNotIn("format", safe)
