#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Plain-assert checks for fix_surface_citations.py."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fix_surface_citations as fix  # noqa: E402

CITE_DOC = """## Surface: cli
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `mcp-gateway a` | KEEP | x | - | src/cli/f.rs:3 |
| `mcp-gateway b` | KEEP | x | - | src/cli/f.rs:5 |
| `mcp-gateway c` | KEEP | x | - | src/cli/g.rs:2 |
"""
BASE_F = ["l1", "l2", "a", "l4", "b", "l6"]
BASE_G = ["g1", "g2"]


def _remap(base: dict[str, list[str]], new: dict[str, list[str]], doc: str = CITE_DOC) -> tuple[str, list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        for name, lines in new.items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines), encoding="utf-8")
        return fix.remap_citations(doc, base.get, Path(tmp))


def test_remap_moves_a_cited_line_the_diff_shifted() -> None:
    base = {"src/cli/f.rs": BASE_F, "src/cli/g.rs": BASE_G}
    new = {"src/cli/f.rs": ["l1", "n1", "n2", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": BASE_G}
    text, listed = _remap(base, new)
    assert "src/cli/f.rs:5 |" in text and "src/cli/f.rs:7 |" in text, text
    assert listed == [], listed


def test_remap_lists_and_leaves_a_row_whose_line_was_changed() -> None:
    base = {"src/cli/f.rs": BASE_F, "src/cli/g.rs": BASE_G}
    new = {"src/cli/f.rs": ["l1", "l2", "A-CHANGED", "l4", "n", "b", "l6"], "src/cli/g.rs": BASE_G}
    text, listed = _remap(base, new)
    assert "src/cli/f.rs:3 |" in text, text  # the changed row keeps its old number
    assert "src/cli/f.rs:6 |" in text, text  # the row that only shifted moves
    assert len(listed) == 1 and "mcp-gateway a" in listed[0], listed


def test_remap_leaves_an_unshifted_row_byte_identical() -> None:
    base = {"src/cli/f.rs": BASE_F, "src/cli/g.rs": BASE_G}
    new = {"src/cli/f.rs": ["x", *BASE_F], "src/cli/g.rs": BASE_G}
    text, listed = _remap(base, new)
    assert text.splitlines()[5] == CITE_DOC.splitlines()[5], text
    assert listed == [], listed


def test_remap_edits_the_cell_the_header_names_whatever_its_place() -> None:
    doc = (
        "## Surface: cli\n"
        "| Item | Defined at | Class | Reason | Migration |\n"
        "|---|---|---|---|---|\n"
        "| `mcp-gateway a` | src/cli/f.rs:3 | KEEP | see src/cli/f.rs:3 | - |\n"
    )
    text, listed = _remap({"src/cli/f.rs": ["l1", "l2", "a", "l4"]}, {"src/cli/f.rs": ["n1", "l1", "l2", "a", "l4"]}, doc)
    assert "| src/cli/f.rs:4 | KEEP | see src/cli/f.rs:3 |" in text, text
    assert listed == [], listed


def test_remap_edits_the_defined_at_cell_not_a_mention_in_the_reason() -> None:
    doc = CITE_DOC.replace("| x | - | src/cli/f.rs:3 |", "| see src/cli/f.rs:3 | - | src/cli/f.rs:3 |")
    base = {"src/cli/f.rs": BASE_F, "src/cli/g.rs": BASE_G}
    text, _ = _remap(base, {"src/cli/f.rs": ["n1", *BASE_F], "src/cli/g.rs": BASE_G}, doc)
    assert "| see src/cli/f.rs:3 | - | src/cli/f.rs:4 |" in text, text


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
            except AssertionError as e:
                failed += 1
                print(f"FAIL {name}: {e}", file=sys.stderr)
    sys.exit(1 if failed else 0)
