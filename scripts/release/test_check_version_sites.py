# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for check_version_sites.py: every version site agrees with Cargo.toml, and the sweep leaves no stale literal."""

import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "check_version_sites", pathlib.Path(__file__).with_name("check_version_sites.py")
)
sites = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sites)

# One template per machine-read site; {k} is filled per site so a row can make one stale.
TEMPLATES = {
    "Cargo.toml": '[package]\nname = "mcp-gateway"\nversion = "{toml}"\n',
    "Cargo.lock": 'version = 4\n\n[[package]]\nname = "anyhow"\nversion = "1.0.0"\n\n'
    '[[package]]\nname = "mcp-gateway"\nversion = "{lock}"\n',
    "server.json": '{{\n  "name": "io.github.example/mcp-gateway",\n  "version": "{server_top}",\n'
    '  "packages": [\n    {{\n      "registryType": "oci",\n'
    '      "identifier": "ghcr.io/mikkoparkkola/mcp-gateway:{server_oci}"\n    }},\n'
    '    {{\n      "registryType": "cargo",\n      "version": "{server_cargo}"\n    }},\n'
    '    {{\n      "registryType": "npm",\n      "version": "{server_npm}"\n    }}\n  ]\n}}\n',
    "deploy/helm/mcp-gateway/Chart.yaml": 'apiVersion: v2\nname: mcp-gateway\nversion: 0.2.0\nappVersion: "{chart}"\n',
    "deploy/helm/mcp-gateway-crds/Chart.yaml": 'apiVersion: v2\nname: mcp-gateway-crds\nversion: 0.2.0\nappVersion: "{crds}"\n',
    "deploy/helm/mcp-gateway/values.yaml": 'image:\n  registry: ghcr.io\n  tag: "{values}"\n  digest: ""\n',
    "tests/fixtures/helm-golden/credential.yaml": '        - name: gw\n          image: "ghcr.io/mikkoparkkola/mcp-gateway:{cred}"\n',
    "tests/fixtures/helm-golden/mesh.yaml": '        - name: gw\n          image: "ghcr.io/mikkoparkkola/mcp-gateway:{mesh}"\n',
    "npm/package.json": '{{\n  "name": "@example/mcp-gateway",\n  "version": "{npm}"\n}}\n',
}
FIELDS = ("toml", "lock", "server_top", "server_oci", "server_cargo", "server_npm", "chart", "crds", "values", "cred", "mesh", "npm")


class Tree:
    """A temp repo tree with every site at `version`, some overridden, plus extra files."""

    def __init__(self, test, version="1.2.3", extra=None, missing=(), **stale):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        self.root = pathlib.Path(self.dir.name)
        values = {f: stale.get(f, version) for f in FIELDS}
        for path, text in TEMPLATES.items():
            if path not in missing:
                self.write(path, text.format(**values))
        for path, text in (extra or {}).items():
            self.write(path, text)

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def run(self, **lists):
        files = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file())
        code, findings = sites.run(self.root, files, **lists)
        return code, "\n".join(findings)


class SiteRows(unittest.TestCase):
    def assert_names(self, tree, where, *also):
        code, out = tree.run()
        self.assertEqual(code, 1, out)
        self.assertIn(where, out)
        for text in also:
            self.assertIn(text, out)

    def test_v1_all_sites_agree(self):
        self.assertEqual(Tree(self).run(), (0, ""))

    def test_v2_cargo_lock_differs(self):
        self.assert_names(Tree(self, lock="1.2.2"), "Cargo.lock:9", "1.2.2", "1.2.3")

    def test_v3_each_server_json_field(self):
        for field, line in (("server_top", 3), ("server_oci", 7), ("server_cargo", 11), ("server_npm", 15)):
            with self.subTest(field):
                self.assert_names(Tree(self, **{field: "1.2.2"}), f"server.json:{line}")

    def test_v4_app_version_of_each_chart(self):
        for field, path in (("chart", "deploy/helm/mcp-gateway/Chart.yaml"), ("crds", "deploy/helm/mcp-gateway-crds/Chart.yaml")):
            with self.subTest(field):
                self.assert_names(Tree(self, **{field: "1.2.2"}), f"{path}:4")

    def test_v5_chart_version_is_not_a_site(self):
        # Both charts carry `version: 0.2.0`, the chart's own version, beside a right appVersion.
        self.assertEqual(Tree(self, version="4.0.0").run(), (0, ""))

    def test_v6_values_tag_and_golden_image_lines(self):
        for field, where in (
            ("values", "deploy/helm/mcp-gateway/values.yaml:3"),
            ("cred", "tests/fixtures/helm-golden/credential.yaml:2"),
            ("mesh", "tests/fixtures/helm-golden/mesh.yaml:2"),
        ):
            with self.subTest(field):
                self.assert_names(Tree(self, **{field: "1.2.2"}), where)

    def test_v7_npm_package(self):
        self.assert_names(Tree(self, npm="1.2.2"), "npm/package.json:3")

    def test_v8c_a_missing_site_file_fails(self):
        for path in TEMPLATES:
            if path == "Cargo.toml":
                continue
            with self.subTest(path):
                self.assert_names(Tree(self, missing=(path,)), path)


def q(path, text):
    """A QUOTED_LINES entry for the exact line `text`."""
    return (path, sites.line_digest(text))


BETA4 = "Pin 1.2.3-beta.4 until the release.\n"


class SweepRows(unittest.TestCase):
    def test_v8a_final_version_rejects_a_beta_token(self):
        code, out = Tree(self, extra={"README.md": BETA4}).run()
        self.assertEqual(code, 1, out)
        self.assertIn("README.md:1", out)

    def test_v8b_own_prerelease_version_passes(self):
        self.assertEqual(Tree(self, version="1.2.3-beta.4", extra={"README.md": BETA4}).run(), (0, ""))

    def test_v8c_an_older_beta_on_no_list_fails(self):
        code, out = Tree(self, version="1.2.3-beta.4", extra={"docs/x.md": "See 1.2.3-beta.3.\n"}).run()
        self.assertEqual(code, 1, out)
        self.assertIn("docs/x.md:1", out)

    def test_v8d_a_history_file_passes(self):
        tree = Tree(self, version="1.2.3-beta.4", extra={"docs/x.md": "See 1.2.3-beta.3.\n"})
        self.assertEqual(tree.run(history=("docs/x.md",)), (0, ""))

    def test_v8e_a_quoted_line_exempts_only_itself(self):
        quoted = "[notes](docs/release/1.2.3-beta.4-notes.md)"
        text = f"{quoted}\nSee the 1.2.3-beta.4 release notes for the list\n"
        code, out = Tree(self, extra={"docs/y.md": text}).run(quoted_lines=(q("docs/y.md", quoted),))
        self.assertEqual(code, 1, out)
        self.assertIn("docs/y.md:2", out)
        self.assertNotIn("docs/y.md:1", out)

    def test_v8e_a_one_character_change_breaks_the_quote(self):
        quoted = "[notes](docs/release/1.2.3-beta.4-notes.md)"
        changed = quoted.replace("[notes]", "[Notes]")
        code, out = Tree(self, extra={"docs/y.md": changed + "\n"}).run(quoted_lines=(q("docs/y.md", quoted),))
        self.assertEqual(code, 1, out)
        self.assertIn("docs/y.md:1", out)
        self.assertIn("stale entry", out)

    def test_v8f_a_new_file_beside_a_history_file_fails(self):
        for folder in ("docs/release", "docs/requirements", "scripts/release"):
            with self.subTest(folder):
                listed, new = f"{folder}/old.md", f"{folder}/1.2.3-notes.md"
                tree = Tree(self, extra={listed: BETA4, new: BETA4})
                code, out = tree.run(history=(listed,))
                self.assertEqual(code, 1, out)
                self.assertIn(f"{new}:1", out)
                self.assertNotIn(f"{listed}:", out)

    def test_v8g_each_exception_covers_its_entry_only(self):
        cases = {
            "history file": ("docs/h.md", BETA4, {"history": ("docs/h.md",)}),
            "quoting file": ("scripts/release/t.py", BETA4, {"quoting": ("scripts/release/t.py",)}),
            "include-list line": (
                "Cargo.toml",
                TEMPLATES["Cargo.toml"].format(toml="1.2.3") + 'include = [\n    "docs/release/1.2.3-beta.2-notes.md",\n]\n',
                {"quoted_lines": (q("Cargo.toml", '    "docs/release/1.2.3-beta.2-notes.md",'),)},
            ),
            "notes link in prose": (
                "docs/whats-new.md",
                "Read the [beta notes](release/1.2.3-beta.3-notes.md).\n",
                {"quoted_lines": (q("docs/whats-new.md", "Read the [beta notes](release/1.2.3-beta.3-notes.md)."),)},
            ),
            "install link in the draft notes": (
                "docs/release/v1.2.3-release-notes-DRAFT.md",
                "Install it from [the 1.2.3-beta.2 release](../releases/1.2.3-beta.2).\n",
                {"quoted_lines": (q("docs/release/v1.2.3-release-notes-DRAFT.md",
                                    "Install it from [the 1.2.3-beta.2 release](../releases/1.2.3-beta.2)."),)},
            ),
        }
        for name, (path, text, lists) in cases.items():
            with self.subTest(name, entry="present"):
                self.assertEqual(Tree(self, extra={path: text}).run(**lists), (0, ""))
            with self.subTest(name, entry="removed"):
                code, out = Tree(self, extra={path: text}).run()
                self.assertEqual(code, 1, out)
                self.assertIn(f"{path}:", out)
        for folder in ("changelog.d", "upgrading.d"):
            with self.subTest(folder, entry="present"):
                self.assertEqual(Tree(self, extra={f"{folder}/1.fixed.md": BETA4}).run(), (0, ""))
            with self.subTest(folder, entry="removed"):
                kept = sites.FRAGMENT_DIRS
                sites.FRAGMENT_DIRS = tuple(d for d in kept if d != f"{folder}/")
                try:
                    code, out = Tree(self, extra={f"{folder}/1.fixed.md": BETA4}).run()
                finally:
                    sites.FRAGMENT_DIRS = kept
                self.assertEqual(code, 1, out)
                self.assertIn(f"{folder}/1.fixed.md:1", out)
        with self.subTest("a look-alike folder is swept"):
            code, out = Tree(self, extra={"changelog.dx/1.fixed.md": BETA4}).run()
            self.assertEqual(code, 1, out)

    def test_v8g_a_quoted_line_matches_the_whole_line(self):
        quoted = "A 1.2.3-beta.2 link"
        code, out = Tree(self, extra={"docs/z.md": f"{quoted}\n{quoted}, and more\n"}).run(
            quoted_lines=(q("docs/z.md", quoted),)
        )
        self.assertEqual(code, 1, out)
        self.assertIn("docs/z.md:2", out)

    def test_v8g_the_lists_data_file_is_not_swept(self):
        listed = {sites.LISTS_PATH: '{"token": "1.2.3-beta.2"}\n'}
        self.assertEqual(Tree(self, extra=listed).run(), (0, ""))
        with self.subTest("only that path"):
            code, out = Tree(self, extra={"scripts/release/other.json": '{"token": "1.2.3-beta.2"}\n'}).run()
            self.assertEqual(code, 1, out)

    def test_v8h_a_stale_entry_fails_naming_it(self):
        gone = q("README.md", "a line no file holds 1.2.3-beta.1")
        cases = {
            "history": ({"history": ("docs/gone.md",)}, "docs/gone.md"),
            "quoting": ({"quoting": ("scripts/release/gone.py",)}, "scripts/release/gone.py"),
            "quoted line": ({"quoted_lines": (gone,)}, f"{gone[1]} in README.md"),
        }
        for name, (lists, named) in cases.items():
            with self.subTest(name):
                code, out = Tree(self, extra={"README.md": "Nothing to see.\n"}).run(**lists)
                self.assertEqual(code, 1, out)
                self.assertIn("stale", out)
                self.assertIn(named, out)
        with self.subTest("empty fragment folders pass"):
            tree = Tree(self)
            (tree.root / "changelog.d").mkdir()
            (tree.root / "upgrading.d").mkdir()
            self.assertEqual(tree.run(), (0, ""))


WF = "ci/build.yml"


class CountedRows(unittest.TestCase):
    def counted(self, text, entry=(WF, "1.2.3-beta.2", 2)):
        return Tree(self, extra={WF: text}).run(counted=(entry,))

    def test_v8w_a_counted_entry_is_held_to_its_count(self):
        two = "image: x:1.2.3-beta.2\n# rehearse 1.2.3-beta.2\n"
        self.assertEqual(self.counted(two), (0, ""))
        with self.subTest("reflowed"):
            self.assertEqual(self.counted("run: pull x:1.2.3-beta.2 now\n#  the 1.2.3-beta.2 image, signed\n"), (0, ""))
        with self.subTest("a third line"):
            code, out = self.counted(two + "tag: 1.2.3-beta.2\n")
            self.assertEqual(code, 1, out)
            self.assertIn(f"{WF}: 1.2.3-beta.2 on 3 lines, the entry expects 2", out)
        with self.subTest("a line removed"):
            self.assertEqual(self.counted("image: x:1.2.3-beta.2\n")[0], 1)
        with self.subTest("another literal"):
            self.assertEqual(self.counted(two + "# e.g. 1.2.3-rc.1\n")[0], 1)
        with self.subTest("the bare token is not inside a longer one"):
            code, out = self.counted("# e.g. 1.2.3-rc.1\n", entry=(WF, "1.2.3-rc", 1))
            self.assertEqual(code, 1, out)
            self.assertIn(f"{WF}: 1.2.3-rc on 0 lines, the entry expects 1", out)
        with self.subTest("a line holding the token twice counts once"):
            self.assertEqual(self.counted("a 1.2.3-beta.2 b 1.2.3-beta.2\n", entry=(WF, "1.2.3-beta.2", 1)), (0, ""))


PHRASES = (
    "Until 1.2.3 is released, pin the beta.",
    "Still to come before 1.2.3: the docs.",
    "Still open for 1.2.3 is the list below.",
    "Use 3.x until 1.2.3 ships.",
    "Note that 1.2 is in beta.",
)


class PhraseRows(unittest.TestCase):
    def test_v8p_each_phrase_fails_only_on_the_final_version(self):
        for phrase in PHRASES:
            with self.subTest(phrase):
                code, out = Tree(self, extra={"README.md": phrase + "\n"}).run()
                self.assertEqual(code, 1, out)
                self.assertIn("README.md:1", out)
                pre = Tree(self, version="1.2.3-beta.4", extra={"README.md": phrase + "\n"})
                self.assertEqual(pre.run(), (0, ""))
                other = phrase.replace("1.2.3", "1.2.2").replace("1.2 is", "1.1 is")
                self.assertEqual(Tree(self, extra={"README.md": other + "\n"}).run(), (0, ""))
                # The listed file also holds a token, so the entry is not stale (only a token keeps one alive).
                hist = Tree(self, extra={"docs/h.md": phrase + "\nPinned at 1.2.3-beta.4 then.\n"})
                self.assertEqual(hist.run(history=("docs/h.md",)), (0, ""))

    def test_v8p_any_case(self):
        code, out = Tree(self, extra={"README.md": "Use 3.x until 1.2.3 Ships.\n"}).run()
        self.assertEqual(code, 1, out)

    def test_v8p_a_quoted_line_does_not_exempt_a_phrase(self):
        # The design exempts only HISTORY_FILES from the phrase rule; a quoted line keeps its token passed, not its prose.
        line = "Until 1.2.3 is released, read the [1.2.3-beta.3 notes](release/1.2.3-beta.3-notes.md)."
        code, out = Tree(self, extra={"docs/w.md": line + "\n"}).run(quoted_lines=(q("docs/w.md", line),))
        self.assertEqual(code, 1, out)
        self.assertIn("docs/w.md:1: pre-release wording", out)
        self.assertNotIn("stale pre-release literal", out)


class CodeReviewRows(unittest.TestCase):
    """Rows the first code review asked for: each closes a way a stale version could pass unseen."""

    def test_r1_server_json_needs_all_four_of_its_version_lines(self):
        text = TEMPLATES["server.json"].format(server_top="1.2.3", server_oci="1.2.3", server_cargo="1.2.3", server_npm="1.2.3")
        renamed = text.replace('"identifier": "ghcr.io/mikkoparkkola/mcp-gateway:', '"image": "ghcr.io/mikkoparkkola/mcp-gateway:')
        code, out = Tree(self, extra={"server.json": renamed}).run()
        self.assertEqual(code, 1, out)
        self.assertIn("server.json: 3 version lines found, 4 expected", out)

    def test_r2_a_site_line_passes_only_the_version_it_holds(self):
        chart = 'apiVersion: v2\nname: mcp-gateway\nversion: 0.2.0\nappVersion: "1.2.3" # was 1.2.3-beta.2\n'
        code, out = Tree(self, extra={"deploy/helm/mcp-gateway/Chart.yaml": chart}).run()
        self.assertEqual(code, 1, out)
        self.assertEqual(out, "deploy/helm/mcp-gateway/Chart.yaml:4: stale pre-release literal 1.2.3-beta.2")
        with self.subTest("a stale site line is named once, by the site check"):
            code, out = Tree(self, chart="1.2.3-beta.2").run()
            self.assertEqual(out.splitlines(), ["deploy/helm/mcp-gateway/Chart.yaml:4: 1.2.3-beta.2, but Cargo.toml says 1.2.3"])

    def test_r3_a_file_that_is_not_utf8_is_still_swept(self):
        tree = Tree(self)
        (tree.root / "docs").mkdir()
        (tree.root / "docs/latin1.md").write_bytes(b"caf\xe9 pins 1.2.3-beta.2\n")
        code, out = tree.run()
        self.assertEqual(code, 1, out)
        self.assertIn("docs/latin1.md:1: stale pre-release literal 1.2.3-beta.2", out)

    def test_r3_a_tracked_file_that_cannot_be_read_fails_naming_it(self):
        tree = Tree(self)
        code, out = sites.run(tree.root, ["docs/gone.md"])
        self.assertEqual(code, 1, out)
        self.assertIn("docs/gone.md: cannot be read", "\n".join(out))

    def test_r4_tracked_files_keeps_unusual_names_whole(self):
        tree = Tree(self)
        name = "docs/café notes.md"
        tree.write(name, "x\n")
        subprocess.run(["git", "init", "-q", str(tree.root)], check=True)
        subprocess.run(["git", "-C", str(tree.root), "add", "-A"], check=True)
        self.assertIn(name, sites.tracked_files(tree.root))

    def test_r5_prose_alone_does_not_keep_a_listed_file_from_going_stale(self):
        # On a final version a listed file holding only bump prose has no pre-release token left, so its entry is stale.
        for kind, path in (("history", "docs/h.md"), ("quoting", "scripts/release/t.py")):
            with self.subTest(kind):
                code, out = Tree(self, extra={path: "Until 1.2.3 is released, read the notes.\n"}).run(**{kind: (path,)})
                self.assertEqual(code, 1, out)
                self.assertIn(f"stale entry, no hit in {path}", out)
                # Only a history file is exempt from the wording rule, so a quoting file's prose is still refused.
                wording = self.assertNotIn if kind == "history" else self.assertIn
                wording(f"{path}:1: pre-release wording", out)
        with self.subTest("quoted line"):
            line = "Until 1.2.3 is released, read the notes."
            entry = q("docs/w.md", line)
            code, out = Tree(self, extra={"docs/w.md": line + "\n"}).run(quoted_lines=(entry,))
            self.assertEqual(code, 1, out)
            self.assertIn(f"stale entry, no hit for the quoted line {entry[1]} in docs/w.md", out)


if __name__ == "__main__":
    unittest.main()
