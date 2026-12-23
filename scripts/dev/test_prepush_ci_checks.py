# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Drift test for pre-push's CI script checks (MIK-8410 DRIFT.1, RUST.1).

Every script a pull-request workflow executes is in exactly one bucket: RUN
(pre-push runs it, `scripts/dev/prepush-ci-checks.txt`), ALREADY (an existing
pre-push step runs the same form) or CI_ONLY (with a reason from a closed set
of classes). The scanner here is importable; the rows below pin it.

SKELETON: the scanner functions return nothing yet.
"""
from __future__ import annotations

import pathlib
import re
import shlex
import sys
import tempfile
import textwrap
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # the support module sits beside this file

from prepush_ci_checks_support import (  # noqa: F401 (Repository is imported so unittest collects it here; the scanner names stay importable from this module)
    CI_ONLY, CI_ONLY_CLASSES, CI_ONLY_LINES, HERE, REPO, RUN_LIST, RUST_TARGETS, Repository, Tree, _form, _load, _scan,
    buckets, clippy_problems, pr_job, pr_workflows, pre_push_clippy, problems, rust_drift, rust_targets, scanned_forms,
    scripts_of, workflow_shell,
)
from prepush_codeql_cfg_rows import CodeqlCfg  # noqa: F401 (imported so unittest collects its rows with this file)


class Rows(unittest.TestCase):
    def setUp(self):
        self.t = Tree()

    def tearDown(self):
        self.t.close()

    # D1
    def test_d1_an_unbucketed_execution_is_named_with_its_workflow(self):
        self.t.script("scripts/x.py")
        self.t.workflow("ci.yml", pr_job("python3 scripts/x.py"))
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any("scripts/x.py" in p and "ci.yml" in p for p in found), found)

    # D2
    def test_d2_a_run_line_no_workflow_runs_is_stale(self):
        self.t.script("scripts/y.py")
        self.t.run_list("python3 scripts/y.py\t1\tclosed")
        self.t.workflow("ci.yml", pr_job("echo nothing"))
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any("stale" in p and "scripts/y.py" in p for p in found), found)

    # D3
    def test_d3_a_ci_only_reason_without_a_class_fails(self):
        self.t.script("scripts/z.py")
        self.t.workflow("ci.yml", pr_job("python3 scripts/z.py"))
        found = problems(self.t.root, ci_only={("scripts/z.py", ()): "because"})
        self.assertTrue(any("class" in p and "scripts/z.py" in p for p in found), found)

    # D4
    def test_d4_a_form_in_two_buckets_fails(self):
        self.t.script("scripts/z.py")
        self.t.workflow("ci.yml", pr_job("python3 scripts/z.py"))
        self.t.run_list("python3 scripts/z.py\t1\tclosed")
        found = problems(self.t.root, ci_only={("scripts/z.py", ()): "network: test"})
        self.assertTrue(any("two buckets" in p and "scripts/z.py" in p for p in found), found)

    # D5
    def test_d5_a_test_glob_loop_expands_to_every_suite(self):
        self.t.script("scripts/release/test_a.py")
        self.t.script("scripts/release/test_b.py")
        self.t.workflow("ci.yml", pr_job('for s in scripts/release/test_*.py; do python3 "$s"; done'))
        self.assertEqual(
            scripts_of(scanned_forms(self.t.root)),
            {"scripts/release/test_a.py", "scripts/release/test_b.py"},
        )

    # D6
    def test_d6_only_pull_request_workflows_are_demanded(self):
        for s in ("scripts/z.py", "scripts/w.py"):
            self.t.script(s)
        self.t.workflow("push.yml", pr_job("python3 scripts/z.py", on="push:"))
        self.t.workflow("ci.yml", pr_job("python3 scripts/w.py"))
        self.assertEqual(scripts_of(scanned_forms(self.t.root)), {"scripts/w.py"})

    # D7
    def test_d7_mentions_are_not_executions(self):
        for s in ("scripts/m.py", "scripts/n.py"):
            self.t.script(s)
        self.t.workflow("ci.yml", pr_job('# python3 scripts/m.py\necho "scripts/m.py"\npython3 scripts/n.py'))
        self.assertEqual(scripts_of(scanned_forms(self.t.root)), {"scripts/n.py"})
        # Under the completeness guard any other mention fails closed, named.
        self.t.workflow("ci.yml", pr_job("grep -q scripts/m.py README.md || true\npython3 scripts/n.py"))
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any("unsupported" in p and "scripts/m.py" in p for p in found), found)

    # D8
    def test_d8_chains_split_and_a_pipeline_stays_one_form(self):
        found = workflow_shell.executions(
            "python3 scripts/a.py --base \\\n  x && \\\n  python3 scripts/b.py; python3 scripts/c.py || true\n"
            'python3 scripts/g.py "$t" | cmp - f.json\n'
        )
        self.assertEqual([e.script for e in found], ["scripts/a.py", "scripts/b.py", "scripts/c.py", "scripts/g.py"])
        # A continuation inside one command joins its argument (F14).
        self.assertEqual(found[0].args, ("--base", "x"))
        self.assertEqual(found[3].pipeline, ('python3 scripts/g.py "$t"', "cmp - f.json"))

    # D17 (impl r1 F2): a script fed by a pipe is an execution, with its pipeline.
    def test_d17_a_script_after_a_pipe_is_an_execution(self):
        found = workflow_shell.executions("cat f.json | python3 scripts/p.py --x")
        self.assertEqual([(e.script, e.args, e.pipeline) for e in found],
                         [("scripts/p.py", ("--x",), ("cat f.json", "python3 scripts/p.py --x"))])

    # D18 (impl r1 F3): single-quoted text is data, not a substitution.
    def test_d18_a_single_quoted_substitution_is_not_an_execution(self):
        self.assertEqual(workflow_shell._walk("echo '$(python3 scripts/q.py)'"), [])
        # The guard still counts the python word: data that names Python fails closed.
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("echo '$(python3 scripts/q.py)'")

    # D19 (impl r1 F4): a quoted argument with a space stays one argument;
    # an unbalanced quote fails closed.
    def test_d19_a_quoted_argument_is_one_word(self):
        found = workflow_shell.executions('python3 scripts/r.py "two words" x')
        self.assertEqual([e.args for e in found], [("two words", "x")])
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions('python3 scripts/r.py "open')

    # D25 (impl r2, gpt + grok): one quote-aware reading of the shell. Each
    # case is a form the r2 seats reproduced as missed or merged.
    def test_d25_the_walker_reads_quotes_escapes_and_substitutions_as_the_shell_does(self):
        def forms(text):
            return [(e.script, e.args) for e in workflow_shell.executions(text)]

        cases = {
            # adjacent quoted text is one word; separate words stay two
            'python3 scripts/a.py "foo"bar': [("scripts/a.py", ("foobar",))],
            "python3 scripts/a.py foo bar": [("scripts/a.py", ("foo", "bar"))],
            # a single quote inside double quotes does not hide a substitution
            "echo \"it's $(python3 scripts/b.py) here's\"": [("scripts/b.py", ())],
            # an escaped double quote does not end the quoted word
            "printf '%s' \"a\\\"b\" | python3 scripts/c.py": [("scripts/c.py", ())],
            # nested substitutions: the outer and the inner command both run
            'echo "$(python3 scripts/outer.py $(python3 scripts/inner.py))"':
                [("scripts/inner.py", ()), ("scripts/outer.py", ())],
            # `env` and quoted assignment prefixes are peeled off
            "env FOO=x python3 scripts/d.py": [("scripts/d.py", ())],
            'FOO="a b" python3 scripts/e.py': [("scripts/e.py", ())],
            # the memory-log wrapper is read through: the command it runs is the execution
            'scripts/ci/with-memory-log.sh python3 scripts/ci/w.py run "$P" 2>&1': [("scripts/ci/w.py", ("run", "$P"))],
            "scripts/ci/with-memory-log.sh scripts/ci/v.sh build": [("scripts/ci/v.sh", ("build",))],
            # a chain operator inside a substitution does not split the command
            'v="$(true && python3 scripts/f.py)"': [("scripts/f.py", ())],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(sorted(forms(text)), sorted(expected))
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("env -i python3 scripts/g.py")

    # D26 (MIK-8733.REL.3, r3b): every clippy command the pedantic job runs is
    # covered by a pre-push clippy step that lints the same code the same way;
    # each dimension of "the same way" is broken once and must be named.
    def test_d26_a_pedantic_clippy_command_pre_push_lacks_is_named(self):
        ci = (
            "on:\n  pull_request:\nenv:\n  RUSTFLAGS: -Dwarnings\njobs:\n  check:\n    name: Clippy (pedantic)\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: cargo clippy --all-targets --all-features -- -D warnings\n"
            "      - env:\n          CLIPPY_CONF_DIR: ${{ github.workspace }}/lint/ban\n"
            "        run: |\n"
            "          cargo +stable clippy --release --lib \\\n"
            "            --bins --all-features -- -D warnings\n"
            "          cargo --locked clippy -p a --exclude b -- -D warnings\n"
        )
        self.t.workflow("ci.yml", ci)
        good = (
            'run_cargo "all" clippy --all-targets --all-features --quiet -- -D warnings\n'
            'export CLIPPY_CONF_DIR="$REPO_ROOT/lint/ban"\n'
            'run_cargo "rel" clippy --release --lib --bins --all-features --quiet -- -D warnings\n'
            'run_cargo "pkg" clippy -p a --exclude b --quiet -- -D warnings\n'
            "unset CLIPPY_CONF_DIR\n"
        )
        self.t.pre_push(good)
        self.assertEqual([p for p in problems(self.t.root, ci_only={}) if "clippy" in p], [])
        rel = "cargo +stable clippy --release --lib --bins --all-features -- -D warnings [CLIPPY_CONF_DIR=lint/ban] (ci.yml)"
        pkg = "cargo --locked clippy -p a --exclude b -- -D warnings [CLIPPY_CONF_DIR=lint/ban] (ci.yml)"
        broken = {
            "config dir not exported": (good.replace('export CLIPPY_CONF_DIR="$REPO_ROOT/lint/ban"\n', ""), [rel, pkg]),
            "feature mode differs": (good.replace("--release --lib --bins --all-features", "--release --lib --bins --no-default-features"), [rel]),
            "a lint suppressed": (good.replace("--all-features --quiet -- -D warnings\nrun_cargo \"pkg\"", "--all-features --quiet -- -D warnings -A warnings\nrun_cargo \"pkg\""), [rel]),
            "fewer targets": (good.replace("--release --lib --bins", "--release --lib"), [rel]),
            "debug profile": (good.replace("clippy --release --lib", "clippy --lib"), [rel]),
            "flags swapped": (good.replace("-p a --exclude b", "-p b --exclude a"), [pkg]),
        }
        for label, (text, expected) in broken.items():
            with self.subTest(label):
                self.t.pre_push(text)
                found = [p for p in problems(self.t.root, ci_only={}) if "clippy" in p]
                self.assertEqual(sorted(found), sorted(f"pre-push runs no clippy covering CI's: {e}" for e in expected))
        # A command with no target flag lints lib + bins: a tests-only step does not cover it.
        self.t.workflow("ci.yml", ci.replace("cargo clippy --all-targets --all-features", "cargo clippy --all-features"))
        self.t.pre_push(good.replace("clippy --all-targets --all-features", "clippy --tests --all-features"))
        self.assertIn("pre-push runs no clippy covering CI's: cargo clippy --all-features -- -D warnings (ci.yml)",
                      problems(self.t.root, ci_only={}))
        # A subcommand the scan cannot read is named, never dropped.
        self.t.workflow("ci.yml", ci.replace("cargo --locked clippy", "cargo ${{ matrix.cmd }}"))
        self.t.pre_push(good)
        self.assertTrue(any(p.startswith("cannot read CI clippy command") for p in problems(self.t.root, ci_only={})))

    # D26b (SPLIT.8): the pedantic job lints through scripts/ci/lib-parts.sh clippy, which lints what
    # `cargo clippy --all-targets` would, one part at a time. The scan reads the helper call as that command, so
    # pre-push's coverage of it is still checked rather than silently dropped.
    def test_d26b_the_helper_clippy_call_is_read_as_all_targets(self):
        ci = (
            "on:\n  pull_request:\nenv:\n  RUSTFLAGS: -Dwarnings\njobs:\n  check:\n    name: Clippy (pedantic)\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: scripts/ci/lib-parts.sh clippy --all-features -- -D warnings\n"
        )
        self.t.workflow("ci.yml", ci)
        self.t.pre_push('run_cargo "all" clippy --all-targets --all-features --quiet -- -D warnings\n')
        coverage = "pre-push runs no clippy covering CI's"
        self.assertEqual([p for p in problems(self.t.root, ci_only=CI_ONLY) if p.startswith(coverage)], [])
        self.t.pre_push('run_cargo "lib" clippy --lib --all-features --quiet -- -D warnings\n')
        self.assertIn("pre-push runs no clippy covering CI's: scripts/ci/lib-parts.sh clippy --all-features -- -D warnings"
                      " (ci.yml)", problems(self.t.root, ci_only=CI_ONLY))

    # D26c (SPLIT.8): the helper's clippy calls are CI-only, each with its reason: pre-push lints the whole target
    # on the developer's machine, CI one part at a time.
    def test_d26c_the_helper_clippy_calls_are_classified(self):
        for args in (("clippy", "--all-features", "--", "-D", "warnings"), ("clippy", "$combo", "--", "-D", "warnings")):
            with self.subTest(args=args):
                self.assertTrue(CI_ONLY.get(("scripts/ci/lib-parts.sh", args), "").startswith("cargo: "))

    # D27 (lead ruling 2026-10-23): each of r3's fail-open shapes is now
    # UnsupportedSyntax, named with its step, instead of no execution at all.
    def test_d27_r3_fail_open_shapes_fail_closed_naming_the_step(self):
        self.t.script("scripts/x.py")
        shapes = {
            "bare ampersand": "echo done & python3 scripts/x.py",
            "time prefix": "time python3 scripts/x.py",
            "nohup prefix": "nohup python3 scripts/x.py",
            "subshell": "(python3 scripts/x.py)",
            "case arm": "case x in *) python3 scripts/x.py ;; esac",
            "ansi-c quote": "python3 $'scripts/x.py'",
            "process substitution": "cat <(python3 scripts/x.py)",
            "xargs": "echo scripts/x.py | xargs -I{} python3 {}",
            "unquoted heredoc": "cat <<EOF\n$(python3 scripts/x.py)\nEOF",
        }
        for label, run in shapes.items():
            with self.subTest(label):
                self.t.workflow("ci.yml", pr_job(run).replace("      - run:", "      - name: shape step\n        run:", 1))
                found = problems(self.t.root, ci_only={})
                self.assertTrue(any(p.startswith("unsupported execution syntax in ci.yml step 'shape step'") for p in found), found)

    # D27b (lead ruling 2026-11-08): a substitution spanning lines stays refused, well formed or not;
    # accepting it would credit runs bash never performs (`out=$(python3 x.py<newline>) |`).
    def test_d27b_a_multi_line_substitution_is_refused(self):
        for block in ("out=$(python3 scripts/x.py\n)", "out=`python3 scripts/x.py\n`",
                      "out=$(python3 scripts/x.py\n) |", "out=$(python3 scripts/x.py",
                      "out=$(python3 scripts/x.py\necho done", 'out=$(python3 "scripts/x.py\n)',
                      "out=$(python3 scripts/x.py\n))", "out=$(bash scripts/ci/x.sh\n)"):
            with self.subTest(block), self.assertRaises(workflow_shell.UnsupportedSyntax):
                workflow_shell.executions(block)
        # One that names no script runs nothing this check reads (a multi-line jq filter).
        self.assertEqual(workflow_shell.executions("LIST=\"$(jq -r '.a\n  // empty' f.json)\""), [])
        # A one-line substitution is read as before.
        self.assertEqual([e.script for e in workflow_shell.executions("out=$(python3 scripts/x.py)")], ["scripts/x.py"])

    # D28 (lead ruling 2026-10-23): a `.py` path run by something other than a
    # python word is named, not lost.
    def test_d28_a_py_path_run_without_a_python_word_is_named(self):
        for run in ("$PY scripts/x.py", "${{ env.PYTHON }} scripts/x.py", "uv run scripts/x.py"):
            with self.subTest(run):
                with self.assertRaises(workflow_shell.UnsupportedSyntax) as caught:
                    workflow_shell.executions(run)
                self.assertIn("scripts/x.py", str(caught.exception))

    # D30 (MIK-9315.SHSTEP.1): a shell-script CI step is an execution like a python one, so an
    # unlisted one is named. Three shapes: through bash, run directly, and a tests/ suite.
    def test_d30_an_unlisted_shell_script_step_is_named_with_its_workflow(self):
        for run, script in (
            ("bash scripts/ci/x.sh", "scripts/ci/x.sh"),
            ("scripts/ci/x.sh --self-test", "scripts/ci/x.sh"),
            ("tests/y.sh", "tests/y.sh"),
        ):
            with self.subTest(run):
                self.t.workflow("ci.yml", pr_job(run))
                found = problems(self.t.root, ci_only={})
                self.assertTrue(any(script in p and "ci.yml" in p for p in found), found)

    # D31: a listed shell-script step is in its bucket and raises nothing.
    def test_d31_a_listed_shell_script_step_is_accepted(self):
        self.t.workflow("ci.yml", pr_job("bash scripts/ci/x.sh --self-test"))
        self.t.run_list("bash scripts/ci/x.sh --self-test\t5\tclosed")
        self.assertEqual(problems(self.t.root, ci_only={}), [])

    # D32: the canonical run forms. The form is the script and its own arguments (bound
    # variables translated); `bash`, a leading ./ and trailing redirections are not part of it.
    def test_d32_the_canonical_run_forms(self):
        for run in ("bash scripts/ci/x.sh a b", "./scripts/ci/x.sh a b", "scripts/ci/x.sh a b",
                    "scripts/ci/x.sh a b > out.txt 2>&1"):
            with self.subTest(run):
                (ex,) = workflow_shell.executions(run)
                self.assertEqual((ex.script, ex.args), ("scripts/ci/x.sh", ("a", "b")))
        for run, script in (("x.sh", "x.sh"), ("deploy/k8s/scripts/smoke.sh", "deploy/k8s/scripts/smoke.sh")):
            with self.subTest(run):
                self.assertEqual([e.script for e in workflow_shell.executions(run)], [script])
        # A quoted ">" is an argument, not a redirection.
        (ex,) = workflow_shell.executions('bash scripts/ci/x.sh ">" --strict')
        self.assertEqual(ex.args, (">", "--strict"))
        (ex,) = workflow_shell.executions('base="$BASE_SHA"\nscripts/ci/x.sh "$base..HEAD"')
        self.assertEqual(ex.args, ("<BASE_TIP>..HEAD",))

    # D33: the canonical syntax checks run nothing: one `bash -n <path>.sh`, or the loop form.
    def test_d33_the_canonical_syntax_checks_run_nothing(self):
        self.assertEqual(workflow_shell.executions("bash -n scripts/ci/x.sh"), [])
        self.assertEqual(workflow_shell.executions('for f in scripts/ci/x.sh tests/y.sh; do bash -n "$f"; done'), [])

    # D34 (lead ruling 2026-11-05): any other line naming a .sh fails closed, whatever it would
    # run; the walker never parses a script out of arbitrary shell.
    def test_d34_every_other_line_naming_a_sh_fails_closed(self):
        for line in (
            "bash scripts/ci/x.sh | tee f", "a && scripts/ci/x.sh", "scripts/ci/x.sh || true", "scripts/ci/x.sh; echo",
            "scripts/ci/x.sh &", 'echo "$(scripts/ci/x.sh key)"', "echo `scripts/ci/x.sh`", "if scripts/ci/x.sh; then",
            "FOO=1 scripts/ci/x.sh", "env FOO=1 scripts/ci/x.sh", "time -p bash scripts/ci/x.sh",
            "command bash scripts/ci/x.sh", "bash -c 'scripts/ci/x.sh'", "bash -eo pipefail scripts/ci/x.sh",
            "bash -n scripts/ci/x.sh scripts/ci/y.sh", "sh scripts/ci/x.sh", "sh -n scripts/ci/x.sh",
            "bash $GITHUB_WORKSPACE/scripts/ci/x.sh", '"$DIR/x.sh"', "bash scripts/ci/check-*.sh",
            "bash scripts/ci/check-[ab].sh", "bash ../x.sh", 'echo "see scripts/ci/x.sh"',
            'for f in scripts/ci/x.sh; do bash "$f"; done', "for f in scripts/ci/x.sh scripts/ci/y.sh; do",
            'for f in scripts/*.sh; do bash -n "$f"; done', "bash -n +n scripts/ci/x.sh",
            'echo "scripts/ci/x.sh --strict" | bash', "scripts/ci/x.sh < <(scripts/ci/y.sh)",
            "bash scripts/ci/x.sh > >(scripts/ci/y.sh)",
            "bash <<EOF\nscripts/ci/x.sh\nEOF", "bash <<'EOF'\nscripts/ci/x.sh --check\nEOF",
            "cat <<EOF\n$(bash scripts/ci/x.sh)\nEOF", 'bash scripts/ci/x.s"h"', "bash scripts/ci/x.s\\h",
            "scripts/ci/x.s'h' --check", 'a; scripts/ci/x.s"h"', "scripts/ci/x.$'sh'", 'bash scripts/ci/x.$"sh"',
            "scripts/ci/x.s\"h' --check",
        ):
            with self.subTest(line), self.assertRaises(workflow_shell.UnsupportedSyntax):
                workflow_shell.executions(line)

    # D35: a line listed CI-only (exact text, whitespace collapsed) yields nothing; unlisted it fails
    # closed; a listed line no workflow has any more is reported stale; its reason needs a class.
    def test_d35_a_listed_ci_only_line(self):
        line = 'echo "key=$(scripts/ci/x.sh key)" >> "$GITHUB_OUTPUT"'
        self.assertEqual(workflow_shell.executions(line, ci_only_lines=frozenset({line})), [])
        self.t.workflow("ci.yml", pr_job(line))
        self.assertTrue(any("unsupported execution syntax" in p for p in problems(self.t.root, ci_only={})))
        listed = {("ci.yml", line): "network: names a cache key", ("ci.yml", "scripts/ci/gone.sh | tee x"): "release: gone",
                  ("ci.yml", line.replace("key)", "key2)")): "no class here"}
        found = _scan(self.t.root, ci_only_lines=listed)[2]
        self.assertFalse(any("unsupported" in p for p in found), found)
        self.assertTrue(any("stale CI_ONLY line" in p and "gone.sh" in p for p in found), found)
        self.assertTrue(any("names no class" in p for p in found), found)

    # D36: pre-push.sh is read only to credit forms it already runs (SKIP): a line it writes some
    # other way earns nothing and raises nothing.
    def test_d36_pre_push_lines_are_read_leniently(self):
        block = 'GATE_PY="$(scripts/dev/gate-env-python.sh)"\nbash scripts/dev/x.sh "$base"'
        found = workflow_shell.executions(block, workflow_shell.ShellLines.SKIP)
        self.assertEqual([e.script for e in found], ["scripts/dev/x.sh"])
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions(block)

    # D37: a shell run does not cover a Python command the walker could not read.
    def test_d37_a_shell_run_does_not_cover_a_missed_python_command(self):
        block = "python3 scripts/ci/x.py\ncommand python3 scripts/ci/x.py --strict\nbash scripts/ci/y.sh"
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions(block)

    # D38: a literal glob operand runs only its first match; inline -c code is not an operand.
    def test_d38_a_literal_python_glob_operand_fails_closed(self):
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("python3 scripts/ci/check_*.py")
        self.assertEqual(workflow_shell.executions("python3 -c 'print(2*3)'"), [])
        found = workflow_shell.executions("for f in scripts/ci/check_*.py; do\npython3 $f\ndone")
        self.assertEqual([e.script for e in found], ["scripts/ci/check_*.py"])

    # D39 (SHDRIFT.1): one heredoc scanner; the walker, the guard and the .sh body check agree on
    # where a body ends. Bash rules: the delimiter is the whole word and any quoting in it makes
    # the body data; the terminator is exact (`<<-` strips leading tabs only); openers in quotes
    # or comments open nothing; two openers on a line queue their bodies in order.
    def test_d39_the_heredoc_readers_agree(self):
        shell = workflow_shell.Reading.SHELL
        y = "python3 scripts/ci/y.py"
        for block, body in (
            (f'cat <<-"EOF"\n\tpython3 scripts/ci/b.py\n\tEOF\n{y}', ["\tpython3 scripts/ci/b.py"]),
            (f'cat <<E"OF"\npython3 scripts/ci/b.py\nE\nEOF\n{y}', ["python3 scripts/ci/b.py", "E"]),
            (f"cat <<'EOF'\npython3 scripts/ci/b.py\n EOF\nEOF \nEOF\n{y}", ["python3 scripts/ci/b.py", " EOF", "EOF "]),
            (f"cat <<'A' <<'B'\npython3 scripts/ci/b.py\nA\npython3 scripts/ci/c.py\nB\n{y}",
             ["python3 scripts/ci/b.py", "python3 scripts/ci/c.py"]),
            (f"cat <<'EOF-X'\npython3 scripts/ci/b.py\nEOF\nEOF-X\n{y}", ["python3 scripts/ci/b.py", "EOF"]),
            (f"cat <<$'EOF'\npython3 scripts/ci/b.py\n$EOF\nEOF\n{y}", ["python3 scripts/ci/b.py", "$EOF"]),
            (f'cat <<"E\\"OF"\npython3 scripts/ci/b.py\nE\nE"OF\n{y}', ["python3 scripts/ci/b.py", "E"]),
            (f"cat <<''\npython3 scripts/ci/b.py\n\n{y}", ["python3 scripts/ci/b.py"]),
            (f"cat <<':'\npython3 scripts/ci/b.py\n:\n{y}", ["python3 scripts/ci/b.py"]),
        ):
            with self.subTest(block):
                scanned = workflow_shell._heredoc_scan(block.splitlines(), shell)
                self.assertEqual([t for t, r in scanned if r is workflow_shell.Role.QUOTED_BODY], body)
                commands = [t for t, r in scanned if r is workflow_shell.Role.COMMAND]
                self.assertEqual(commands[1:], [y])
                self.assertEqual(len(commands), 2)
                # Quoted body: data to the guard too, so only y.py is named and it is read.
                self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # Openers bash never sees open nothing: the python line after them is read.
        for block in (f"# cat <<'EOF'\n{y}", f'echo "<<EOF"\n{y}', f"echo '<<EOF'\n{y}", f"read -r x <<< EOF\n{y}"):
            with self.subTest(block):
                self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # Unquoted body: bash joins `a\` with the next line, so that `EOF` is body, not the end.
        scanned = workflow_shell._heredoc_scan(["cat <<EOF", "a\\", "EOF", "b", "EOF", y], shell)
        self.assertEqual([t for t, r in scanned if r is workflow_shell.Role.BODY], ["a\\", "EOF", "b"])
        # A lone `\` joins with the next line to make `EOF`: the body ends there and y.py runs.
        block = f"cat <<EOF\n\\\nEOF\n{y}"
        scanned = workflow_shell._heredoc_scan(block.splitlines(), shell)
        self.assertEqual([t for t, r in scanned if r is workflow_shell.Role.BODY], ["\\"])
        self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # `<<` inside an arithmetic command is a shift: the python line after it is read, and a real
        # heredoc after the arithmetic still opens.
        self.assertEqual([e.script for e in workflow_shell.executions(f'((x = 1 << "$shift"))\n{y}')],
                         ["scripts/ci/y.py"])
        block = f"((x = 1 << 2)); cat <<'EOF'\npython3 scripts/ci/b.py\nEOF\n{y}"
        self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # And `E\` + `OF` joins to `EOF`: that ends the body too.
        block = f"cat <<EOF\nE\\\nOF\n{y}"
        self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # Bash ends a `$'…'` value at a NUL: `<<$'EOF\0x'` is delimiter EOF.
        block = f"cat <<$'EOF\\0ignored'\npython3 scripts/ci/b.py\nEOF\n{y}"
        self.assertEqual([e.script for e in workflow_shell.executions(block)], ["scripts/ci/y.py"])
        # A `#` inside a word (after `$( )`) is no comment: the command after `;` runs.
        found = workflow_shell.executions("echo $(echo ok)#; python3 scripts/ci/y.py")
        self.assertEqual([e.script for e in found], ["scripts/ci/y.py"])
        # Unquoted body: the guard counts the python command in it, which no execution reads.
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("cat <<EOF\npython3 scripts/ci/b.py\nEOF")
        # A .sh in any body, quoted or not, fails closed.
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("cat <<'A' <<'B'\nx\nA\nbash scripts/ci/x.sh\nB")
        source = (HERE / "workflow_shell.py").read_text()
        self.assertEqual(len(re.findall(r"HEREDOC\.(?:search|match|finditer)", source)), 1, "one opener regex use")
        self.assertEqual(len(re.findall(r"== *(?:head\.)?delimiter", source)), 2, "terminators compared in one place")

    # D40 (SHDRIFT.2): attached redirections are redirections.
    def test_d40_attached_redirections_are_not_arguments(self):
        for run in ("scripts/ci/x.sh a <in", "scripts/ci/x.sh a &>log", "scripts/ci/x.sh a &>>log",
                    "scripts/ci/x.sh a <<<word", "scripts/ci/x.sh a 2<in", "scripts/ci/x.sh a >&2"):
            with self.subTest(run):
                (ex,) = workflow_shell.executions(run)
                self.assertEqual(ex.args, ("a",))

    # D41 (SHDRIFT.3): the Python path finds redirections before dropping quotes.
    def test_d41_a_quoted_redirection_is_a_python_argument(self):
        (ex,) = workflow_shell.executions('python3 scripts/ci/x.py ">" --strict')
        self.assertEqual(ex.args, (">", "--strict"))
        (ex,) = workflow_shell.executions("python3 scripts/ci/x.py --a > out")
        self.assertEqual(ex.args, ("--a",))

    # D42 (SHDRIFT.4): `bash -n` takes the path written plainly, like the run form.
    def test_d42_a_syntax_check_path_must_be_plain(self):
        for line in ('bash -n scripts/ci/x.s"h"', "bash -n scripts/ci/x.s\\h", "bash -n 'scripts/ci/x.sh'"):
            with self.subTest(line), self.assertRaises(workflow_shell.UnsupportedSyntax):
                workflow_shell.executions(line)

    # D43 (SHDRIFT.5): the two workflow lines rewritten for the drift check still behave, run as
    # Actions runs a bash step, against stub scripts. Read from the real ci.yml.
    def test_d43_the_rewritten_workflow_steps_run_under_pipefail(self):
        import os
        import subprocess
        steps = [s for job in _load(REPO / ".github/workflows/ci.yml")["jobs"].values()
                 for s in job.get("steps", [])]
        (decide,) = [s["run"] for s in steps if s.get("id") == "decide"]
        (loop,) = [s["run"] for s in steps if "check-public-repo-hygiene.sh" in str(s.get("run", ""))
                   and "bash -n" in s["run"]]

        def run(block, env=()):
            proc = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", block],
                                  cwd=self.t.root, capture_output=True, text=True,
                                  env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out),
                                       "RUNNER_TEMP": str(self.t.root), **dict(env)})
            return proc.returncode

        out = self.t.root / "github_output"
        stub = self.t.root / "scripts/ci/changed-scope.sh"
        stub.parent.mkdir(parents=True)
        pr = {"EVENT": "pull_request", "MERGE_SHA": "m", "PR_NUMBER": "1", "HEAD_SHA": "h"}
        for body, env, code, written in (
            ('[ "$1" = --self-test ] && exit 0; echo docs_only=true', pr, 0, "docs_only=true\n"),
            ('[ "$1" = --self-test ] && exit 0; exit 1', pr, 1, ""),
            ("exit 1", pr, 1, ""),
            ('[ "$1" = --self-test ] && exit 0; exit 1', {"EVENT": "push"}, 0, "docs_only=false\n"),
        ):
            with self.subTest((body, env["EVENT"])):
                stub.write_text(body + "\n")
                out.write_text("")
                self.assertEqual(run(decide, env.items()) != 0, code != 0)
                self.assertEqual(out.read_text(), written)
        paths = workflow_shell.SH_SYNTAX_LOOP.match(loop.strip()).group(2).split()
        self.assertGreater(len(paths), 1)
        for broken, code in ((None, 0), (paths[1], 1)):
            with self.subTest(broken=broken):
                for p in paths:
                    (self.t.root / p).parent.mkdir(parents=True, exist_ok=True)
                    (self.t.root / p).write_text("if then\n" if p == broken else "true\n")
                self.assertEqual(run(loop) != 0, code != 0)

    # D44 (SHDRIFT.6): different argv, different replay key; the same argv, the same key.
    def test_d44_replay_keys_do_not_collide(self):
        def key(text):
            return {_form(e.script, e) for e in workflow_shell.executions(text)}
        for a, b in (
            ('scripts/ci/x.sh "a b"', "scripts/ci/x.sh a b"),
            ('scripts/ci/x.sh "\'a\'"', "scripts/ci/x.sh a"),
            ('python3 scripts/ci/x.py "\'a\'"', "python3 scripts/ci/x.py a"),
            ('scripts/ci/x.sh "--"strict', "scripts/ci/x.sh -- strict"),
            ('scripts/ci/x.sh ">" f', "scripts/ci/x.sh > f"),
            ('python3 scripts/ci/x.py "a b"', "python3 scripts/ci/x.py a b"),
            ("python3 scripts/ci/x.py a | tee f", "python3 scripts/ci/x.py a"),
            ('base="$BASE_SHA"\npython3 scripts/ci/x.py "$base"',
             'base="$(git merge-base HEAD x)"\npython3 scripts/ci/x.py "$base"'),
        ):
            with self.subTest((a, b)):
                self.assertNotEqual(key(a), key(b))
        self.assertEqual(key("bash scripts/ci/x.sh a"), key("scripts/ci/x.sh a"))
        self.assertEqual(key("./scripts/ci/x.sh a"), key("scripts/ci/x.sh a"))

    # D45 (SHDRIFT.7): ANSI-C escapes cannot spell .sh past the trigger.
    def test_d45_ansi_c_escapes_spelling_sh_fail_closed(self):
        for line in ("scripts/ci/x.$'s\\x68'", "scripts/ci/x.$'\\163h'", "bash scripts/ci/x.$'\\x73\\x68'",
                     "scripts/ci/x.$'\\563\\550'", "bash scripts/x$'\\x2esh'", "bash scripts/ci/x.sh $'a"):
            with self.subTest(line), self.assertRaises(workflow_shell.UnsupportedSyntax):
                workflow_shell.executions(line)

        # `$'…'` in a command the check would credit is refused (lead ruling 2026-11-08: no decoding
        # here is trusted for its value); decoding only finds what it spells.
        for line in ("bash scripts/ci/x.sh $'\\x61' $'it\\'s'", "python3 $'scripts/x.py'",
                     "py$'\\x74'hon3 scripts/ci/x.py", "python3 scripts/ci/x.p$'\\x79'",
                     "$GATE_PY scripts/ci/x.py $'\\x61'", "python3 scripts/ci/x.py $'--strict\\0x'"):
            with self.subTest(line), self.assertRaises(workflow_shell.UnsupportedSyntax):
                workflow_shell.executions(line)
        # A script word with literal quotes in it is not that script.
        try:
            found = workflow_shell.executions('python3 "\'scripts/ci/x.py\'"')
        except workflow_shell.UnsupportedSyntax:
            found = []
        self.assertEqual([e.script for e in found], [])
        # `$'` inside single quotes (a regex ending in `$`) is text, not ANSI-C quoting.
        (ex,) = workflow_shell.executions("python3 scripts/ci/x.py '^v[0-9]+\\.[0-9]+$'")
        self.assertEqual(ex.args, ("^v[0-9]+\\.[0-9]+$",))

    # D46 (SHDRIFT.8): adjacent quoted and unquoted fragments are one word.
    def test_d46_adjacent_fragments_are_one_word(self):
        (ex,) = workflow_shell.executions('bash scripts/ci/x.sh "--"strict')
        self.assertEqual(ex.args, ("--strict",))
        (ex,) = workflow_shell.executions("bash scripts/ci/x.sh -- strict")
        self.assertEqual(ex.args, ("--", "strict"))
        (ex,) = workflow_shell.executions("python3 scripts/ci/x.py a'b c'")
        self.assertEqual(ex.args, ("ab c",))

    # D47 (SHDRIFT.9): a backslash-newline joins with nothing, outside single quotes only.
    def test_d47_a_continuation_joins_without_a_space(self):
        (ex,) = workflow_shell.executions("bash scripts/ci/x.s\\\nh a")
        self.assertEqual((ex.script, ex.args), ("scripts/ci/x.sh", ("a",)))
        (ex,) = workflow_shell.executions("python3 scripts/ci/x.py \\\n  --strict")
        self.assertEqual(ex.args, ("--strict",))
        # Inside single quotes bash keeps the backslash and the newline; inside double quotes it
        # removes them; an escaped backslash before a newline is no continuation.
        (ex,) = workflow_shell.executions("python3 scripts/ci/x.py 'a\\\nb'")
        self.assertEqual(ex.args, ("a\\\nb",))
        (ex,) = workflow_shell.executions('python3 scripts/ci/x.py "a\\\nb"')
        self.assertEqual(ex.args, ("ab",))
        found = workflow_shell.executions("python3 scripts/ci/x.py a\\\\\npython3 scripts/ci/y.py")
        self.assertEqual([(e.script, e.args) for e in found], [("scripts/ci/x.py", ("a\\",)), ("scripts/ci/y.py", ())])
        # A quoted string spanning lines is one command: its text never reads as a command line.
        with self.assertRaises(workflow_shell.UnsupportedSyntax):
            workflow_shell.executions("echo 'a\\\nbash scripts/ci/x.sh\n'")
        try:
            found = workflow_shell.executions("echo 'a\npython3 scripts/ci/x.py\n'")
        except workflow_shell.UnsupportedSyntax:
            found = []
        self.assertEqual(found, [], "quoted text credited as a run")
        # A comment ends at its newline; a backslash in it continues nothing.
        (ex,) = workflow_shell.executions("# note \\\nbash scripts/ci/x.sh")
        self.assertEqual(ex.script, "scripts/ci/x.sh")

    # D29 (lead ruling 2026-10-23): the guard's exceptions are closed lists.
    def test_d29_the_guards_exception_lists_are_closed(self):
        self.assertEqual(workflow_shell.LOOKUPS, ("command -v", "which", "type", "hash"))
        self.assertEqual(workflow_shell.DATA_COMMANDS, ("echo", "printf"))
        for lookup in ("command -v python3", "which python3", "type python3", "hash python3"):
            with self.subTest(lookup):
                self.assertEqual(workflow_shell.executions(lookup), [])
        self.assertEqual(workflow_shell.executions('echo "see scripts/x.py"'), [])
        # DATA_COMMANDS exempts only the path class: python words in or after
        # echo text still count, so piping echo into python or bash still raises.
        for piped in ("echo scripts/x.py | xargs python3", "echo 'python3 scripts/x.py' | bash"):
            with self.subTest(piped):
                with self.assertRaises(workflow_shell.UnsupportedSyntax) as caught:
                    workflow_shell.executions(piped)
                self.assertIn("python command(s)", str(caught.exception))
        for not_a_lookup in ("whereis python3", "command python3 -V", "ls python3"):
            with self.subTest(not_a_lookup):
                with self.assertRaises(workflow_shell.UnsupportedSyntax):
                    workflow_shell.executions(not_a_lookup)

    # D9
    def test_d9_pull_request_target_counts_as_a_pr_workflow(self):
        self.t.script("scripts/t.py")
        self.t.workflow("bot.yml", "on: pull_request_target\n" + pr_job("python3 scripts/t.py").split("\n", 2)[2])
        self.assertEqual([p.name for p in pr_workflows(self.t.root)], ["bot.yml"])
        self.assertIn("scripts/t.py", scripts_of(scanned_forms(self.t.root)))

    # D10
    def test_d10_a_called_reusable_workflow_is_scanned(self):
        self.t.script("scripts/r.py")
        self.t.workflow("reusable.yml", "on:\n  workflow_call:\n" + pr_job("python3 scripts/r.py").split("\n", 2)[2])
        self.t.workflow("ci.yml", "on:\n  pull_request:\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n")
        self.assertIn("scripts/r.py", scripts_of(scanned_forms(self.t.root)))

    # D11
    def test_d11_ci_tokens_become_placeholders_and_unknown_ones_fail(self):
        found = workflow_shell.executions(
            'python3 scripts/k.py "origin/${{ github.base_ref }}" "$RUNNER_TEMP/x" "${{ secrets.X }}"'
        )
        self.assertEqual([e.args[:2] for e in found], [("<BASE_TIP>", "<TMP>/x")])
        self.t.script("scripts/k.py")
        self.t.workflow("ci.yml", pr_job('python3 scripts/k.py "${{ secrets.X }}"'))
        self.t.run_list("python3 scripts/k.py ${{secrets.X}}\t1\tclosed")
        found = problems(self.t.root, ci_only={})
        self.assertFalse(any(p.startswith("in no bucket") for p in found), found)
        self.assertTrue(any(p.startswith("untranslated CI token") and "secrets.X" in p for p in found), found)

    # D12
    def test_d12_substitutions_are_executions_and_unknown_syntax_fails_closed(self):
        found = workflow_shell.executions('out="$(python3 scripts/s.py)"\nv=`python3 scripts/u.py`\n')
        self.assertEqual({e.script for e in found}, {"scripts/s.py", "scripts/u.py"})
        self.t.workflow("ci.yml", pr_job('eval "$cmd"'))
        self.assertTrue(any("unsupported" in p.lower() and "ci.yml" in p for p in problems(self.t.root, ci_only={})))

    # D13
    def test_d13_heredocs_keywords_and_pwsh_steps(self):
        for s in ("scripts/h.py", "scripts/w.py"):
            self.t.script(s)
        pwsh = ("      - shell: pwsh\n        run: python scripts/w.py\n"
                "      - shell: pwsh\n        run: |\n          Test-Path \"x:\\\"\n          python scripts/v.py\n")
        for s in ("scripts/v.py",):
            self.t.script(s)
        self.t.workflow(
            "ci.yml",
            pr_job("python3 - <<'PY'\nprint('python3 scripts/h.py')\nPY\nif true; then echo x; fi", extra=pwsh),
        )
        self.assertNotIn("scripts/h.py", scripts_of(scanned_forms(self.t.root)))
        found = workflow_shell.executions(
            "if python3 scripts/i.py; then python3 scripts/j.py; fi\n"
            "while python3 scripts/k.py; do break; done\n! python3 scripts/l.py\n"
        )
        self.assertEqual([e.script for e in found], ["scripts/i.py", "scripts/j.py", "scripts/k.py", "scripts/l.py"])
        ci_only = buckets(self.t.root, ci_only={})[2]
        self.assertTrue(any(f[0] == "scripts/w.py" and r.startswith("windows") for f, r in ci_only.items()), ci_only)
        # A pwsh line bash would read as an open quote (`"x:\"`) does not hide the next line's run.
        self.assertTrue(any(f[0] == "scripts/v.py" and r.startswith("windows") for f, r in ci_only.items()), ci_only)

    # D14a / D14b / D14c (D1: per-source binding of $base)
    def test_d14a_pre_push_base_is_the_merge_base(self):
        self.t.pre_push(
            'base="$(git merge-base HEAD origin/docs/ranking-1-release-line)"\n'
            'python3 scripts/dev/check-file-size.py --base "$base"\n'
        )
        already = buckets(self.t.root, ci_only={})[1]
        self.assertIn(("scripts/dev/check-file-size.py", ("--base", "<MERGE_BASE>")), already)

    def test_d14b_ci_file_size_base_is_the_base_tip_and_not_already(self):
        self.t.script("scripts/dev/check-file-size.py")
        self.t.pre_push(
            'base="$(git merge-base HEAD origin/docs/ranking-1-release-line)"\n'
            'python3 scripts/dev/check-file-size.py --base "$base"\n'
        )
        self.t.workflow("ci.yml", pr_job('base="${BASE_SHA:-}"\npython3 scripts/dev/check-file-size.py --base "$base"'))
        forms = scanned_forms(self.t.root)
        self.assertIn(("scripts/dev/check-file-size.py", ("--base", "<BASE_TIP>")), forms)
        self.assertTrue(any("check-file-size.py" in p for p in problems(self.t.root, ci_only={})))

    def test_d14c_a_url_base_is_ci_only_network(self):
        self.t.script("scripts/dl.py")
        self.t.workflow("ci.yml", pr_job('base=https://example.invalid/releases/download/v1\npython3 scripts/dl.py "$base"'))
        ci_only = buckets(self.t.root, ci_only={})[2]
        self.assertTrue(any(f[0] == "scripts/dl.py" and r.startswith("network") for f, r in ci_only.items()), ci_only)

    # D15 (D2)
    def test_d15_a_push_only_event_base_is_ci_only_ci_env(self):
        self.t.script("scripts/dev/check-timing-asserts.py")
        self.t.workflow(
            "ci.yml",
            pr_job('base="$BEFORE"\npython3 scripts/dev/check-timing-asserts.py --base "$base"',
                   extra="        env:\n          BEFORE: ${{ github.event.before }}\n"),
        )
        ci_only = buckets(self.t.root, ci_only={})[2]
        self.assertTrue(
            any(f[0] == "scripts/dev/check-timing-asserts.py" and r.startswith("ci-env") for f, r in ci_only.items()), ci_only
        )

    # D16 (D3)
    def test_d16_windows_is_a_legal_class(self):
        self.t.script("scripts/z.py")
        self.t.workflow("ci.yml", pr_job("python3 scripts/z.py"))
        self.assertIn("windows", CI_ONLY_CLASSES)
        self.assertEqual(problems(self.t.root, ci_only={("scripts/z.py", ()): "windows: pwsh shard"}), [])
        self.assertTrue(problems(self.t.root, ci_only={("scripts/z.py", ()): "because"}))


    # D20 (impl r1 F13): a `.yaml` workflow is scanned like a `.yml` one.
    def test_d20_a_yaml_extension_workflow_is_scanned(self):
        self.t.script("scripts/y.py")
        self.t.workflow("other.yaml", pr_job("python3 scripts/y.py"))
        self.assertEqual(scripts_of(scanned_forms(self.t.root)), {"scripts/y.py"})

    # D21 (impl r1 F5): a pipeline is part of the form; dropping a stage is drift.
    def test_d21_a_run_line_missing_the_ci_pipeline_stage_is_drift(self):
        self.t.script("scripts/g.py")
        self.t.workflow("ci.yml", pr_job("python3 scripts/g.py | cmp - f.json"))
        self.t.run_list("python3 scripts/g.py | cmp - f.json\t1\tclosed")
        self.assertEqual(problems(self.t.root, ci_only={}), [])
        self.t.run_list("python3 scripts/g.py\t1\tclosed")
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any(p.startswith("in no bucket") and "cmp - f.json" in p for p in found), found)
        self.assertTrue(any(p.startswith("stale RUN line") for p in found), found)

    # D22 (impl r1 F12): a braced runner variable is an untranslated token.
    def test_d22_a_braced_runner_variable_is_untranslated(self):
        self.t.script("scripts/v.py")
        self.t.workflow("ci.yml", pr_job('python3 scripts/v.py "${RUNNER_OS}"'))
        self.t.run_list("python3 scripts/v.py ${RUNNER_OS}\t1\tclosed")
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any(p.startswith("untranslated CI token") and "RUNNER_OS" in p for p in found), found)

    # D24 (grok I3): a `for x in <glob>` loop matching no file is drift, not zero suites.
    def test_d24_a_suite_glob_matching_nothing_is_drift(self):
        self.t.workflow("ci.yml", pr_job('for s in scripts/none/test_*.py; do python3 "$s"; done'))
        found = problems(self.t.root, ci_only={})
        self.assertTrue(any(p.startswith("glob matches no file") and "scripts/none/test_*.py" in p for p in found), found)


if __name__ == "__main__":
    unittest.main()
