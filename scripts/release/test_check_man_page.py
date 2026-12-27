# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""M2 (MIK-9681.CLIUX.20): check_man_page.py PAGE BINARY passes only a page whose subcommands are the binary's own
`--help` command list and whose .TH version is the binary's package version. The fixture binary prints the base
build's real `--help` (fixtures/man_page/help.txt) and a `--version` line with the UI API suffix; the fixture page is
in the form src/cli/man_page_render.rs writes. One fault per case. The real page is checked by
`the_release_check_accepts_the_rendered_man_page` in tests/mik_8783_cli_help.rs."""

import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("check_man_page.py")
HELP = (pathlib.Path(__file__).parent / "fixtures" / "man_page" / "help.txt").read_text()
VERSION = "4.0.0"


def commands_in(help_text):
    """The oracle's own reading of the fixture: a command line starts at the two-space column; help.txt wraps `api`'s
    description onto a deeper line, which setUp pins as not a command."""
    lines = help_text.splitlines()
    start = lines.index("Commands:") + 1
    out = []
    for line in lines[start:]:
        if not line.strip():
            break
        if line.startswith("  ") and not line.startswith("   "):
            out.append(line.split()[0])
    return out


def page(names, version=VERSION, program="mcp-gateway", after=""):
    entries = "".join(f".TP\nmcp\\-gateway {n.replace('-', chr(92) + '-')}\nAbout {n}\n" for n in names)
    return (f'.TH {program} 1  "{program} {version}"\n.SH NAME\nmcp\\-gateway \\- gateway\n.SH SYNOPSIS\n'
            f"\\fBmcp\\-gateway\\fR\n.SH SUBCOMMANDS\n{entries}{after}")


class ManPageCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.names = commands_in(HELP)
        self.assertEqual(len(self.names), 25, "the help fixture lists the 25 top-level commands")
        self.assertIn("api", self.names)
        self.assertNotIn("JSON;", self.names)
        self.assertIn("JSON; reads", HELP, "the fixture keeps a wrapped description line")

    def binary(self, help_text=HELP, version_line=f"mcp-gateway {VERSION} (UI API 1)", help_exit=0, version_exit=0):
        path = self.root / "mcp-gateway"
        (self.root / "help.txt").write_text(help_text)
        path.write_text(
            "#!/usr/bin/env python3\nimport pathlib, sys\n"
            f"if sys.argv[1:] == ['--version']:\n    print({version_line!r})\n    sys.exit({version_exit})\n"
            f"else:\n    sys.stdout.write(pathlib.Path({str(self.root / 'help.txt')!r}).read_text())\n"
            f"    sys.exit({help_exit})\n"
        )
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        return path

    def run_check(self, page_text, binary=None):
        (self.root / "mcp-gateway.1").write_text(page_text)
        binary = binary or self.binary()
        return subprocess.run([sys.executable, str(SCRIPT), str(self.root / "mcp-gateway.1"), str(binary)],
                              capture_output=True, text=True)

    def assert_refused(self, done, message):
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(message, done.stdout + done.stderr)

    def test_agreeing_page_and_binary_pass(self):
        done = self.run_check(page(self.names))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_the_page_lacks_a_command(self):
        self.assert_refused(self.run_check(page(self.names[1:])), f"the page lacks {self.names[0]}")

    def test_the_page_lists_an_extra_command(self):
        self.assert_refused(self.run_check(page([*self.names, "phantom"])), "the page lists phantom")

    def test_another_version(self):
        self.assert_refused(self.run_check(page(self.names, version="3.9.0")), "the page names version 3.9.0, the binary 4.0.0")

    def test_no_commands_in_the_page(self):
        self.assert_refused(self.run_check(page([])), "no commands found in the page")

    def test_the_form_of_a_page_per_command_is_not_an_entry(self):
        old = re.sub(r"(?m)^mcp\\-gateway (\S+)$", r"mcp\\-gateway\\-\1(1)", page(self.names))
        done = self.run_check(old)
        self.assert_refused(done, f"the page lacks {self.names[0]}\n")
        self.assert_refused(done, f"the page lists mcp\\-gateway\\-{self.names[0]}(1)\n")

    def test_one_entry_in_another_form_is_refused(self):
        stray = ".TP\nmcp\\-gateway\\-phantom(1)\nAbout phantom\n"
        done = self.run_check(page(self.names, after=stray))
        self.assertEqual((done.returncode, done.stdout), (1, "the page lists mcp\\-gateway\\-phantom(1)\n"), done.stderr)

    def test_no_commands_in_the_help(self):
        self.assert_refused(self.run_check(page(self.names), self.binary(help_text="Usage: mcp-gateway\n")),
                            "no commands found in the binary's help")

    def test_a_missing_binary(self):
        self.assert_refused(self.run_check(page(self.names), self.root / "absent"), str(self.root / "absent"))

    def test_a_binary_that_fails_on_help(self):
        self.assert_refused(self.run_check(page(self.names), self.binary(help_exit=3)), "--help exited 3")

    def test_a_wrapped_description_is_not_a_command(self):
        done = self.run_check(page(self.names))
        self.assertNotIn("JSON;", done.stdout + done.stderr)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_binary_that_fails_on_version(self):
        self.assert_refused(self.run_check(page(self.names), self.binary(version_exit=2)), "--version exited 2")

    def test_a_version_line_with_no_version(self):
        self.assert_refused(self.run_check(page(self.names), self.binary(version_line="mcp-gateway")),
                            "--version printed no version")

    def test_an_entry_outside_subcommands_does_not_count(self):
        def see_also(name):
            return f".SH SEE ALSO\n.TP\nmcp\\-gateway {name}\nAbout {name}\n"
        self.assertEqual(self.run_check(page(self.names, after=see_also("phantom"))).returncode, 0)
        self.assert_refused(self.run_check(page(self.names[1:], after=see_also(self.names[0]))),
                            f"the page lacks {self.names[0]}")


if __name__ == "__main__":
    unittest.main()
