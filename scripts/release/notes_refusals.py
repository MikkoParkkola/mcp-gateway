#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The release notes list every upgrade item that can refuse the start.

An item whose `**Startup:**` marker in docs/UPGRADING-4.0.md says `refuses to
start` needs a row in the notes' `The start is refused when` table. The rows are
written by hand or here; a hand-written row stays as it is.

    notes_refusals.py check   exit 1 and name each item with no row
    notes_refusals.py write   append a row for each: the marker's own condition,
                              else the item's title. Reword it where that helps.
"""

import pathlib
import re
import sys

import upgrading_fragments as uf

ROOT = pathlib.Path(__file__).resolve().parents[2]
GUIDE = "docs/UPGRADING-4.0.md"
NOTES = "docs/release/v4.0.0-release-notes-DRAFT.md"
HEAD = "| Item | The start is refused when |\n|---|---|\n"
# Only a detail that reads on from "refused when": a "for ...", "with ..." or "naming ..."
# leans on the title or says what the error names, so the title is clearer.
CONDITION = re.compile(r"^refuses to start, (?:only )?(?:when |if |(?=while ))(.+)$")


def refusals(guide: str) -> dict[int, tuple[str, str]]:
    """{item: (title, when)} for every item that can refuse the start. The marker
    is the first non-blank line after the heading, in the assembler's grammar."""
    out = {}
    lines = guide.replace("\r\n", "\n").split("\n")
    for at, line in enumerate(lines):
        if not (heading := uf.SECTION.match(line)):
            continue
        number, title = int(heading[1]), heading[2].strip()
        first = next((text for text in lines[at + 1 :] if text.strip()), "")
        if not first.startswith(uf.MARKER):
            raise ValueError(f"{GUIDE}: item {number} does not start with `{uf.MARKER.strip()}`")
        marker = first[len(uf.MARKER) :]
        uf.parse_marker(marker)
        for clause in marker.split("; "):
            if clause.startswith("refuses to start"):
                match = CONDITION.match(clause)
                when = match[1] if match else title
                out[number] = (title, when.rstrip(".").replace("|", "\\|"))
    return out


def anchor(number: int, title: str) -> str:
    """GitHub's heading anchor for `## <number>. <title>`."""
    return re.sub(r"[^\w\- ]", "", f"{number}. {title}".lower()).replace(" ", "-")


def split(notes: str) -> tuple[str, str, str]:
    """The notes before the table's rows, the rows, and the rest."""
    if notes.count(HEAD) != 1:
        raise ValueError(f"{NOTES}: needs exactly one `The start is refused when` table")
    before, rest = notes.split(HEAD)
    rows = re.match(r"(?:\|.*\n)*", rest)[0]
    return before + HEAD, rows, rest[len(rows) :]


def missing(guide: str, notes: str) -> dict[int, tuple[str, str]]:
    listed = {int(n) for n in re.findall(r"^\| \[(\d+)\]", split(notes)[1], re.M)}
    return {n: item for n, item in sorted(refusals(guide).items()) if n not in listed}


def fill(guide: str, notes: str) -> str:
    """The notes with a row appended for each missing item, in item order."""
    before, rows, after = split(notes)
    rows += "".join(
        f"| [{n}](../UPGRADING-4.0.md#{anchor(n, title)}) | {when} |\n"
        for n, (title, when) in missing(guide, notes).items()
    )
    return before + rows + after


def main(argv: list[str]) -> int:
    if argv not in (["check"], ["write"]):
        print(__doc__, file=sys.stderr)
        return 2
    guide = (ROOT / GUIDE).read_text(encoding="utf-8")
    path = ROOT / NOTES
    notes = path.read_text(encoding="utf-8")
    gaps = missing(guide, notes)
    if argv == ["write"]:
        path.write_text(fill(guide, notes), encoding="utf-8")
        print(f"added {len(gaps)} row(s) to {NOTES}")
        return 0
    for number, (title, _) in gaps.items():
        print(f"{NOTES}: item {number} can refuse the start and has no row: {title}")
    if gaps:
        print("run: python3 scripts/release/notes_refusals.py write")
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
