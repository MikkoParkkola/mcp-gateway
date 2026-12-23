# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The codeql.yml cfg rows of the pre-push drift test (G1, G2), kept out of the test file to keep it under its size cap.

test_prepush_ci_checks imports CodeqlCfg so unittest collects the rows with that file.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

from prepush_ci_checks_support import REPO


CFG_NAME = "CODEQL_EXTRACTOR_RUST_OPTION_CARGO_CFG_OVERRIDES"
CFG_JOB_ENV = f'    env:\n      {CFG_NAME}: "-test"\n'
MISSING, OUTSIDE, VALUE = "it is missing", "outside the analyze job's own env", f"{CFG_NAME} is "


class CodeqlCfg(unittest.TestCase):
    """G1, G2: check-codeql-ignore.py refuses a codeql.yml whose Analyze job does not set the
    Rust extractor's cfg override to exactly "-test" in its own job-level env. Each row runs the script on an edited
    copy of the real workflow; `--cargo false` stops it at the build, so a refusal printed before that is this check's."""

    def setUp(self):
        real = (REPO / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
        self.real = real
        # The real file without the job's setting: the base every copy below edits.
        self.base = real.replace(CFG_JOB_ENV, "")
        self.assertNotIn(CFG_NAME, self.base)

    def run_on(self, text):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            wf = pathlib.Path(tmp, ".github/workflows/codeql.yml")
            wf.parent.mkdir(parents=True)
            wf.write_text(text, encoding="utf-8")
            proc = subprocess.run([sys.executable, str(REPO / "scripts/ci/check-codeql-ignore.py"), "--cargo", "false"],
                                  cwd=tmp, capture_output=True, text=True)
        return proc.returncode, proc.stdout + proc.stderr

    def insert(self, anchor, lines, text=None):
        text = self.base if text is None else text
        self.assertEqual(text.count(anchor), 1, anchor)
        return text.replace(anchor, anchor + lines)

    def with_job_env(self):
        return self.insert("    runs-on: ubuntu-latest\n", CFG_JOB_ENV)

    def refused(self, text, why, refusal):
        code, out = self.run_on(text)
        self.assertNotEqual(code, 0, f"accepted: {why}\n{out}")
        self.assertIn(CFG_NAME, out, f"{why}: the refusal does not name the setting\n{out}")
        self.assertIn(refusal, out, f"{why}: refused, but not as {refusal!r}\n{out}")
        self.assertNotIn("`false check", out, f"{why}: reached the build, so the check did not refuse\n{out}")

    # G1
    def test_g1_the_real_file_passes_the_setting_check(self):
        code, out = self.run_on(self.real)
        self.assertNotIn(CFG_NAME, out)
        self.assertIn("`false check", out, f"stopped before the build\n{out}")

    def test_g1_the_job_level_setting_alone_passes(self):
        code, out = self.run_on(self.with_job_env())
        self.assertNotIn(CFG_NAME, out)
        self.assertIn("`false check", out, f"stopped before the build\n{out}")

    def test_g1_absent_is_refused(self):
        self.refused(self.base, "no setting", MISSING)

    # G2
    def test_g2_another_value_is_refused(self):
        # '-test"' is the string -test" to YAML; a quote-stripping line match read it as -test.
        for value in ('"test"', "-test,foo", '""', "'-test\"'"):
            with self.subTest(value=value):
                self.refused(self.insert("    runs-on: ubuntu-latest\n", f"    env:\n      {CFG_NAME}: {value}\n"), value, VALUE)

    def test_g2_initialize_step_only_is_refused(self):
        init = next(line for line in self.base.splitlines(keepends=True) if "codeql-action/init@" in line)
        self.refused(self.insert(init, f'        env:\n          {CFG_NAME}: "-test"\n'), "Initialize step only", OUTSIDE)

    def test_g2_workflow_level_only_is_refused(self):
        self.refused(self.insert("\npermissions:\n  contents: read\n", f'env:\n  {CFG_NAME}: "-test"\n'),
                     "workflow env only", OUTSIDE)

    def test_g2_the_name_in_the_config_block_is_refused(self):
        self.refused(self.insert("          config: |\n", f"            {CFG_NAME}: -test\n"), "inside config:", OUTSIDE)

    def test_g2_a_step_override_beside_the_job_value_is_refused(self):
        # A step's env wins over the job's, so a step-level copy can turn test back on for that step.
        analyze = next(line for line in self.base.splitlines(keepends=True) if "codeql-action/analyze@" in line)
        self.refused(self.insert(analyze, f'        env:\n          {CFG_NAME}: ""\n', self.with_job_env()),
                     "Analyze step beside the job", OUTSIDE)

    def test_g2_a_key_spelled_with_escapes_is_refused(self):
        # YAML reads "\x43ODEQL..." as the variable's name, though the line never spells it.
        analyze = next(line for line in self.base.splitlines(keepends=True) if "codeql-action/analyze@" in line)
        hidden = '"\\x43' + CFG_NAME[1:] + '"'
        self.refused(self.insert(analyze, f'        env:\n          {hidden}: ""\n', self.with_job_env()),
                     "escaped key on the Analyze step", OUTSIDE)

    def test_g2_an_env_built_by_an_expression_is_refused(self):
        # GitHub expands the expression into the step's env at run time; the JSON escape hides the name from a search.
        analyze = next(line for line in self.base.splitlines(keepends=True) if "codeql-action/analyze@" in line)
        expr = "${{ fromJSON('{\"\\u0043" + CFG_NAME[1:] + "\":\"\"}') }}"
        self.refused(self.insert(analyze, f"        env: {expr}\n", self.with_job_env()),
                     "env expression on the Analyze step", "is not a plain mapping")

    def test_g2_a_merge_key_is_refused(self):
        # PyYAML resolves `<<` before the walk sees the env, so a merged value would read as the job's own; GitHub's
        # reader need not resolve it the same way, so the value the scan gets is not the one checked here.
        self.refused(self.insert("    runs-on: ubuntu-latest\n", f'    env:\n      <<: {{{CFG_NAME}: "-test"}}\n'),
                     "the job's value set through a merge key", "merge key")

    def anchored(self, merge):
        # The value anchored on a top-level key, then merged into the job's env by an alias.
        text = self.insert("\npermissions:\n  contents: read\n", f'x-cfg: &cfg {{{CFG_NAME}: "-test"}}\n')
        return self.insert("    runs-on: ubuntu-latest\n", f"    env:\n      <<: {merge}\n", text)

    def test_g2_a_merge_of_an_alias_is_refused(self):
        self.refused(self.anchored("*cfg"), "an alias merged into the job's env", "merge key")

    def test_g2_a_merge_of_a_list_of_aliases_is_refused(self):
        self.refused(self.anchored("[*cfg]"), "a list of aliases merged into the job's env", "merge key")

    def test_g2_a_merge_tag_on_another_key_is_refused(self):
        # The tag, not the `<<` spelling, makes a key a merge: a check on the key's text would miss this one.
        self.refused(self.insert("    runs-on: ubuntu-latest\n", f'    env:\n      !!merge m: {{{CFG_NAME}: "-test"}}\n'),
                     "a key tagged !!merge", "merge key")

    def test_g2_a_merge_inside_a_list_item_is_refused(self):
        # A step is a list item; a pass that walked mappings but not lists would miss a merge inside one.
        analyze = next(line for line in self.base.splitlines(keepends=True) if "codeql-action/analyze@" in line)
        self.refused(self.insert(analyze, "        <<: {name: Analyze}\n", self.with_job_env()),
                     "a merge inside the Analyze step", "merge key")

    def test_g2_a_quoted_merge_spelling_passes(self):
        # A quoted "<<" is a plain string key, not a merge, to the parser: refusing it would refuse a valid file.
        code, out = self.run_on(self.insert(f'      {CFG_NAME}: "-test"\n', '      "<<": x\n', self.with_job_env()))
        self.assertNotIn("merge key", out)
        self.assertIn("`false check", out, f"stopped before the build\n{out}")

    def test_g1_a_file_that_does_not_parse_is_refused_by_name(self):
        # An unclosed flow list at the end, far from the setting: without its own refusal the parse error would end
        # the run as a traceback, which names neither the file's fault nor the setting.
        self.refused(self.with_job_env() + "x-broken: [\n", "a workflow that does not parse", "does not parse as YAML")

    # H1: a variable that is merely named env is not an env block.
    def test_h1_a_variable_named_env_beside_the_setting_passes(self):
        code, out = self.run_on(self.insert(f'      {CFG_NAME}: "-test"\n', "      env: a-string\n", self.with_job_env()))
        self.assertNotIn("not a plain mapping", out)
        self.assertIn("`false check", out, f"stopped before the build\n{out}")

    def test_h1_a_workflow_env_that_is_not_a_mapping_is_refused(self):
        expr = "${{ fromJSON('{}') }}"
        self.refused(self.insert("\npermissions:\n  contents: read\n", f"env: {expr}\n", self.with_job_env()),
                     "env expression at the workflow", "is not a plain mapping")

    def test_h1_a_job_env_that_is_not_a_mapping_is_refused(self):
        expr = "${{ fromJSON('{}') }}"
        self.refused(self.insert("    runs-on: ubuntu-latest\n", f"    env: {expr}\n"), "env expression at the job",
                     "is not a plain mapping")

    # H2: spellings the parser resolves but the guard documents as refused.
    def test_h2_an_alias_as_the_value_is_refused(self):
        # The value is anchored elsewhere, so the setting's own line never reads -test; the parser resolves it to -test.
        text = self.insert("\npermissions:\n  contents: read\n", 'x-test: &t "-test"\n')
        self.refused(self.insert("    runs-on: ubuntu-latest\n", f"    env:\n      {CFG_NAME}: *t\n", text),
                     "an alias as the value", "alias")

    def test_h2_an_escaped_key_at_the_job_env_is_refused(self):
        # YAML reads "\x43ODEQL..." as the variable's name; at the job's own env it satisfied the check unseen.
        hidden = '"\\x43' + CFG_NAME[1:] + '"'
        self.refused(self.insert("    runs-on: ubuntu-latest\n", f'    env:\n      {hidden}: "-test"\n'),
                     "an escaped key at the job env", "escape")
