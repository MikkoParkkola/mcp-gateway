# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""M4 (MIK-9681.CLIUX.20): the formula check passes only a Homebrew formula whose man-page resource carries this
release's url and SHA256SUMS.txt hash and is the resource the install stages. One fault per fixture, except the empty
resource body, which lacks both lines by construction."""

import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("check_formula.py")
REPO = "MikkoParkkola/mcp-gateway"
VERSION = "4.0.0"
PAGE_SHA = "a" * 64
OTHER_SHA = "b" * 64
URL = f"https://github.com/{REPO}/releases/download/v{VERSION}/mcp-gateway.1"
OLD_URL = f"https://github.com/{REPO}/releases/download/v3.9.0/mcp-gateway.1"


def formula(man_url=URL, man_sha=PAGE_SHA, other_url="https://example.invalid/x", other_sha=OTHER_SHA,
            stage_from="man-page", with_man=True, with_install=True):
    man = (f'  resource "man-page" do\n    url "{man_url}"\n    sha256 "{man_sha}"\n  end\n' if with_man else "")
    install = (f'    resource("{stage_from}").stage {{ man1.install "mcp-gateway.1" }}\n' if with_install else "")
    return (
        'class McpGateway < Formula\n'
        f'{man}'
        f'  resource "other" do\n    url "{other_url}"\n    sha256 "{other_sha}"\n  end\n'
        '  def install\n    bin.install "mcp-gateway"\n'
        f'{install}'
        '  end\nend\n'
    )


class FormulaCheck(unittest.TestCase):
    def run_check(self, text, sums=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "mcp-gateway.rb").write_text(text)
            (root / "SHA256SUMS.txt").write_text(sums if sums is not None else f"{PAGE_SHA}  mcp-gateway.1\n{'c' * 64}  mcp-gateway-linux-x86_64\n")
            return subprocess.run(
                [sys.executable, str(SCRIPT), str(root / "mcp-gateway.rb"), VERSION, REPO, str(root / "SHA256SUMS.txt")],
                capture_output=True, text=True,
            )

    def assert_refused(self, text, message, sums=None):
        done = self.run_check(text, sums)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(message, done.stdout + done.stderr)

    def test_the_written_formula_passes(self):
        done = self.run_check(formula())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_no_man_page_resource(self):
        self.assert_refused(formula(with_man=False), 'no resource "man-page"')

    def test_another_url(self):
        self.assert_refused(formula(man_url=OLD_URL), f'resource "man-page": url is not {URL}')

    def test_another_sha256(self):
        self.assert_refused(formula(man_sha=OTHER_SHA), 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_no_install_line(self):
        self.assert_refused(formula(with_install=False), 'no resource("man-page").stage { man1.install "mcp-gateway.1" }')

    def test_the_install_staged_from_another_resource(self):
        self.assert_refused(formula(stage_from="other"), 'no resource("man-page").stage { man1.install "mcp-gateway.1" }')

    def test_the_right_url_in_another_resource(self):
        self.assert_refused(formula(man_url=OLD_URL, other_url=URL), f'resource "man-page": url is not {URL}')

    def test_the_right_sha256_in_another_resource(self):
        self.assert_refused(formula(man_sha=OTHER_SHA, other_sha=PAGE_SHA), 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_a_commented_url_does_not_mask_the_live_one(self):
        text = formula(man_url=OLD_URL).replace(f'    url "{OLD_URL}"', f'    # url "{URL}"\n    url "{OLD_URL}"')
        self.assert_refused(text, f'resource "man-page": url is not {URL}')

    def test_a_commented_sha256_does_not_mask_the_live_one(self):
        text = formula(man_sha=OTHER_SHA).replace(f'    sha256 "{OTHER_SHA}"\n  end\n  resource "other"',
                                                  f'    # sha256 "{PAGE_SHA}"\n    sha256 "{OTHER_SHA}"\n  end\n  resource "other"', 1)
        self.assert_refused(text, 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_a_commented_install_line_is_no_install(self):
        text = formula().replace('    resource("man-page").stage', '    # resource("man-page").stage')
        self.assert_refused(text, 'no resource("man-page").stage { man1.install "mcp-gateway.1" }')

    def test_an_install_line_outside_def_install_is_no_install(self):
        line = '    resource("man-page").stage { man1.install "mcp-gateway.1" }\n'
        text = formula(with_install=False).replace("end\nend\n", f"end\n  def unused\n{line}  end\nend\n")
        self.assert_refused(text, 'no resource("man-page").stage { man1.install "mcp-gateway.1" }')

    def test_the_hash_is_read_from_the_sums_file(self):
        page = "d" * 64
        done = self.run_check(formula(man_sha=page), sums=f"{page}  mcp-gateway.1\n{'c' * 64}  mcp-gateway-linux-x86_64\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_another_assets_hash_is_refused(self):
        self.assert_refused(formula(man_sha="c" * 64), 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_a_sums_file_without_the_page_is_refused(self):
        self.assert_refused(formula(), 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt',
                            sums=f"{'c' * 64}  mcp-gateway-linux-x86_64\n")

    def test_a_binary_mode_sums_line_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "mcp-gateway.rb").write_text(formula())
            (root / "SHA256SUMS.txt").write_text(f"{PAGE_SHA} *mcp-gateway.1\n")
            done = subprocess.run(
                [sys.executable, str(SCRIPT), str(root / "mcp-gateway.rb"), VERSION, REPO, str(root / "SHA256SUMS.txt")],
                capture_output=True, text=True,
            )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_nested_block_does_not_hide_the_later_lines(self):
        # The right url inside an `if`; the resource's own later url is wrong and must still be read.
        nested = f'    if OS.mac?\n      url "{URL}"\n    end\n'
        text = formula(man_url=OLD_URL).replace('  resource "man-page" do\n', f'  resource "man-page" do\n{nested}', 1)
        self.assert_refused(text, f'resource "man-page": url is not {URL}')

    def test_an_empty_resource_body_reads_as_empty(self):
        # The one fixture with two faults (no url, no hash): an empty body must not run on into the next resource,
        # whose url and hash would otherwise be read as the man page's.
        text = formula(other_url=URL, other_sha=PAGE_SHA).replace(
            f'    url "{URL}"\n    sha256 "{PAGE_SHA}"\n  end\n  resource "other"', '  end\n  resource "other"', 1)
        self.assert_refused(text, f'resource "man-page": url is not {URL}')

    def test_a_url_only_in_a_comment_is_refused(self):
        text = formula().replace(f'    url "{URL}"', f'    # url "{URL}"')
        self.assert_refused(text, f'resource "man-page": url is not {URL}')

    def test_a_sha256_only_in_a_comment_is_refused(self):
        text = formula().replace(f'    sha256 "{PAGE_SHA}"', f'    # sha256 "{PAGE_SHA}"', 1)
        self.assert_refused(text, 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_commented_decoys_beside_the_right_lines_pass(self):
        text = formula().replace(f'    url "{URL}"', f'    # url "{OLD_URL}"\n    url "{URL}"').replace(
            f'    sha256 "{PAGE_SHA}"', f'    # sha256 "{OTHER_SHA}"\n    sha256 "{PAGE_SHA}"', 1).replace(
            '    resource("man-page").stage', '    # resource("other").stage { man1.install "mcp-gateway.1" }\n'
            '    resource("man-page").stage')
        done = self.run_check(text)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_second_live_url_is_refused(self):
        text = formula().replace(f'    url "{URL}"', f'    url "{URL}"\n    url "{OLD_URL}"')
        self.assert_refused(text, f'resource "man-page": url is not {URL}')

    def test_a_second_live_sha256_is_refused(self):
        text = formula().replace(f'    sha256 "{PAGE_SHA}"', f'    sha256 "{PAGE_SHA}"\n    sha256 "{OTHER_SHA}"', 1)
        self.assert_refused(text, 'resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt')

    def test_a_stage_call_only_inside_a_nested_block_is_no_install(self):
        # FORMGAP.STAGE.1: Homebrew never runs a stage call that sits under `if false`.
        text = formula().replace('    resource("man-page").stage { man1.install "mcp-gateway.1" }\n',
                                 '    if false\n      resource("man-page").stage { man1.install "mcp-gateway.1" }\n    end\n')
        self.assert_refused(text, 'no resource("man-page").stage { man1.install "mcp-gateway.1" }')

    def test_a_url_and_sha256_only_as_quoted_text_are_refused(self):
        # FORMGAP.DECL.1: a string that holds the declarations is not a declaration.
        text = formula().replace(f'    url "{URL}"\n    sha256 "{PAGE_SHA}"\n',
                                 f'    ohai \'url "{URL}"\'\n    ohai \'sha256 "{PAGE_SHA}"\'\n', 1)
        done = self.run_check(text)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f'resource "man-page": url is not {URL}', done.stdout)
        self.assertIn('resource "man-page": sha256 is not mcp-gateway.1\'s line in SHA256SUMS.txt', done.stdout)

    def test_a_stage_call_after_a_nested_block_passes(self):
        # release.yml's install: the per-OS `if` comes first, then the stage call at def install's own depth.
        text = formula().replace('    bin.install "mcp-gateway"\n',
                                 '    if OS.mac?\n      bin.install "mcp-gateway"\n    elsif OS.linux?\n'
                                 '      bin.install "mcp-gateway"\n    end\n')
        done = self.run_check(text)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
