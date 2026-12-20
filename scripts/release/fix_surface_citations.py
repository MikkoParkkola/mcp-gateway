#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Move the cli rows' `Defined at` lines in docs/design/surface-4.0.md after a code change.

Usage:
  fix_surface_citations.py REF   move each cli row's cited line by the diff from git ref REF to the
                                 working file; list the rows it cannot move, exit 1 if any

Lives beside check_surface_inventory.py, which it reads for the doc's table parser.
"""

from __future__ import annotations

import argparse
import difflib
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_surface_inventory as inv  # noqa: E402


def defined_at_cell(lines: list[str], row_line: int) -> int:
    """Index of the `Defined at` cell, from the header of the table the row (1-based line) sits in."""
    head = row_line - 1
    while head > 0 and not lines[head - 1].startswith("## "):
        head -= 1
    header = next((ln for ln in lines[head:] if ln.lstrip().startswith("|")), "")
    return [c.lower() for c in inv.cells(header)].index("defined at")


def remap_citations(doc_text: str, base_lines, root: Path = inv.ROOT) -> tuple[str, list[str]]:
    """Move each cli row's cited line to where a diff from `base_lines(path)` to the file now puts it.

    Only the line number changes. A row whose old line was deleted or changed is left as written
    and listed, so a person decides it; a row whose file did not shift stays byte for byte.
    The mapping is from the base ref to the working file, so run it once per code change: a
    second run against the same base moves the rows again."""
    maps: dict[str, dict[int, int] | None] = {}
    text, listed = doc_text.split("\n"), []
    for r in inv.parse_doc(doc_text):
        if r.surface != "cli":
            continue
        path, _, n = r.defined.partition(":")
        if path not in maps:
            old, new_file = base_lines(path), root / path
            new = new_file.read_text(encoding="utf-8").split("\n") if new_file.is_file() else None
            ops = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if old and new else []
            maps[path] = None if old is None or new is None else {
                i1 + k + 1: j1 + k + 1 for tag, i1, i2, j1, _ in ops if tag == "equal" for k in range(i2 - i1)
            }
        moved = maps[path].get(int(n)) if maps[path] is not None and n.isdigit() else None
        if moved is None:
            listed.append(f"line {r.lineno}: cli item {r.id!r} cites {r.defined!r}, whose line is gone or changed")
        elif moved != int(n):
            # Only inside the row's `Defined at` cell, found by its table header.
            parts = re.split(r"(?<!\\)\|", text[r.lineno - 1])
            cell = defined_at_cell(text, r.lineno)
            parts[cell + 1] = parts[cell + 1].replace(f"{path}:{n}", f"{path}:{moved}", 1)
            text[r.lineno - 1] = "|".join(parts)
    return "\n".join(text), listed


def git_base_lines(ref: str):
    """`path -> that file's lines at git ref `ref``, `None` when the ref has no such file."""

    def lines(path: str) -> list[str] | None:
        shown = subprocess.run(["git", "-C", str(inv.ROOT), "show", f"{ref}:{path}"], capture_output=True, text=True)
        return shown.stdout.split("\n") if shown.returncode == 0 else None

    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base", metavar="REF", help="git ref the cited lines are counted at")
    ap.add_argument("--doc", type=Path, default=inv.DOC)
    args = ap.parse_args(argv)
    text, listed = remap_citations(args.doc.read_text(encoding="utf-8"), git_base_lines(args.base))
    args.doc.write_text(text, encoding="utf-8")
    for line in listed:
        print(line, file=sys.stderr)
    return 1 if listed else 0


if __name__ == "__main__":
    sys.exit(main())
