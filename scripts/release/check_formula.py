#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check the Homebrew formula the release writes installs this release's man page.

    python3 scripts/release/check_formula.py FORMULA VERSION REPO SHA256SUMS

The formula must declare `resource "man-page"` whose url is exactly this release's mcp-gateway.1 asset and whose
sha256 is exactly mcp-gateway.1's line in SHA256SUMS.txt, and must install it with
`resource("man-page").stage { man1.install "mcp-gateway.1" }`. Exit 0 when it does, 1 with one line per fault.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

INSTALL = 'resource("man-page").stage { man1.install "mcp-gateway.1" }'

# SHA256SUMS.txt is read by the asset gate's own parser, so the two gates resolve one hash per name the same way.
_spec = importlib.util.spec_from_file_location("check_release_assets", Path(__file__).with_name("check_release_assets.py"))
_assets = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_assets)


def live(text: str) -> str:
    """The formula without its full-line Ruby comments: a quoted line in a comment declares nothing."""
    return "".join(line + "\n" for line in text.splitlines() if not line.lstrip().startswith("#"))


def resource_block(text: str, name: str) -> str | None:
    """The lines of `resource "<name>" do`, up to the `end` at its own indentation: a nested block (`do`, `if`,
    `begin`) closes deeper, so it can never hide the resource's later lines."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f'resource "{name}" do':
            indent = line[: len(line) - len(line.lstrip())]
            for j in range(i + 1, len(lines)):
                if lines[j] == indent + "end":
                    return "\n".join(lines[i + 1 : j])
            return None
    return None


def statements(lines: list[str]) -> list[str]:
    """The body's own statements: the lines at its first line's indentation, stripped. A line inside a nested block
    (`if`, `do`, `begin`) sits deeper, so it may never run and does not count."""
    lines = [line for line in lines if line.strip()]
    return [line.strip() for line in lines if indent_of(line) == indent_of(lines[0])]


def indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def install_body(text: str) -> list[str]:
    """The statements of `def install`, up to the `end` at its own indentation."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "def install":
            indent = line[: len(line) - len(line.lstrip())]
            for j in range(i + 1, len(lines)):
                if lines[j] == indent + "end":
                    return statements(lines[i + 1 : j])
            return []
    return []


def problems(formula: str, version: str, repo: str, page_sha: str | None) -> list[str]:
    found = []
    formula = live(formula)
    url = f"https://github.com/{repo}/releases/download/v{version}/mcp-gateway.1"
    block = resource_block(formula, "man-page")
    if block is None:
        found.append('no resource "man-page"')
    else:
        # Only a whole statement declares: a quoted string holding `url "..."` is text, and a nested one may not run.
        own = statements(block.splitlines())
        urls = [m[1] for line in own if (m := re.fullmatch(r'url "([^"]*)"', line))]
        shas = [m[1] for line in own if (m := re.fullmatch(r'sha256 "([^"]*)"', line))]
        if urls != [url]:
            found.append(f'resource "man-page": url is not {url}')
        if page_sha is None or shas != [page_sha]:
            found.append("resource \"man-page\": sha256 is not mcp-gateway.1's line in SHA256SUMS.txt")
    if INSTALL not in install_body(formula):
        found.append(f"no {INSTALL}")
    return found


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 4:
        print("usage: check_formula.py FORMULA VERSION REPO SHA256SUMS", file=sys.stderr)
        return 2
    page_sha = _assets.sums_by_name(Path(args[3])).get("mcp-gateway.1")
    found = problems(Path(args[0]).read_text(encoding="utf-8"), args[1], args[2], page_sha)
    for line in found:
        print(line)
    if not found:
        print(f"{args[0]}: installs the man page of v{args[1]}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
