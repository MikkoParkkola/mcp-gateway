#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""UPGRADING fragments: one file per pull request instead of a numbered list.

Two open pull requests that each added an item to docs/UPGRADING-4.0.md took
the same next number, and the second to merge renumbered and paid a CI round.
A PR now adds `upgrading.d/<pr>.md` with no number, and release preparation
numbers the fragments in file-name order, so the result does not depend on
which PR merged first.

    upgrading_fragments.py check [--base <ref> --head <ref>]
        Validate every fragment's shape, refuse numbered items above
        upgrading.d/.frozen-max, and (with --base) refuse a PR that deletes a
        fragment without folding it into the guide.

    upgrading_fragments.py assemble [--dry-run]
        Number the fragments from .frozen-max + 1, add each row after the last
        summary row and each section before the walkthrough, raise
        .frozen-max and delete the fragments. A changelog entry that cites a
        fragment then cites its number, folded or still pending. --dry-run
        prints the guide and changes nothing.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

from changelog_fragments import find_ids

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOC = "docs/UPGRADING-4.0.md"
FRAGMENT_DIR = "upgrading.d"
FROZEN_MAX = ".frozen-max"
NOT_FRAGMENTS = {".gitkeep", FROZEN_MAX}
NAME = re.compile(r"^(\d+)(?:-(\d+))?\.md$")
WALKTHROUGH = "## Upgrading from 3.5.x: a walkthrough"
KEYS = ("change", "action", "notice")


REQUIRED = ("change", "action")
# The startup marker's clauses and test vectors, shared with tests/upgrading_summary_rows.rs.
GRAMMAR = json.loads(pathlib.Path(__file__).with_name("upgrading-startup-grammar.json").read_text(encoding="utf-8"))
MARKER = GRAMMAR["marker"]
ROW = re.compile(r"^\|\s*(\d+)\s*\|")
CITE_ITEM = re.compile(r"\bUPGRADING (\d+)\b")
SECTION = re.compile(r"^## (\d+)\. (.*)$")


class Fragment:
    """One parsed fragment. `lines` is the section after its title: the marker
    first, then the body, with surrounding blank lines removed."""

    def __init__(self, name: str, change: str, action: str, title: str, lines: list[str], notice: str | None):
        self.name, self.change, self.action = name, change, action
        self.title, self.lines, self.notice = title, lines, notice

    @property
    def body(self) -> str:
        return "\n".join(self.lines)

    def section(self, number: int) -> str:
        """The assembled `## N. Title` section, the notice phrase under the marker."""
        lines = list(self.lines)
        if self.notice is not None:
            lines.insert(1, f"<!-- notice: {self.notice} -->")
        return "\n".join([f"## {number}. {self.title}", "", *lines]) + "\n\n"

    def row(self, number: int) -> str:
        return f"| {number} | {self.change} | {self.action} |"


def sort_key(name: str) -> tuple:
    """Order by PR number, then suffix, then the whole name, so the result never
    depends on the order the files were listed or merged in."""
    m = NAME.match(name)
    return (int(m[1]), int(m[2] or 0), name) if m else (sys.maxsize, 0, name)


def name_errors(names: list[str]) -> list[str]:
    return [
        f"{FRAGMENT_DIR}/{n}: fragment names are <pr>.md or <pr>-<n>.md"
        for n in names
        if n not in NOT_FRAGMENTS and not NAME.match(n)
    ]


def parse_marker(text: str) -> list[dict]:
    """Parse a marker's text (after `MARKER`) into its clauses: the rules of
    `parse_marker` in tests/upgrading_summary_rows.rs. A ValueError message
    starts with the reason token the grammar file names."""
    clauses, last = [], None
    for part in text.split("; "):
        clause = next((c for c in GRAMMAR["clauses"] if part.startswith(c["words"])), None)
        if clause is None:
            raise ValueError(f"unknown_clause: unrecognised clause {part!r}")
        rest = part[len(clause["words"]) :]
        if rest.startswith(", "):
            # Rust's `trim` strips Unicode White_Space; Python's `isspace` also
            # counts U+001C..U+001F, which Rust keeps as text.
            if all(c.isspace() and c not in "\x1c\x1d\x1e\x1f" for c in rest[2:]):
                raise ValueError(f"empty_detail: empty text after the comma in {part!r}")
        elif rest:
            raise ValueError(f"detail_needs_comma: text must follow a comma in {part!r}")
        if ";" in part:
            raise ValueError(f"semicolon_in_text: free text may not contain ';': {part!r}")
        if last is not None and clause["place"] <= last:
            raise ValueError(f"order: clause out of order or repeated: {part!r}")
        last = clause["place"]
        clauses.append(clause)
    return clauses


def parse(name: str, text: str) -> tuple[Fragment | None, list[str]]:
    """Parse a fragment; every error names the file."""
    where = f"{FRAGMENT_DIR}/{name}"
    lines = text.replace("\r\n", "\n").split("\n")
    if lines[0] != "---" or "---" not in lines[1:]:
        return None, [f"{where}: starts with a `---` front-matter block holding change and action"]
    end = lines.index("---", 1)
    errors, fields = [], {}
    for line in lines[1:end]:
        key, sep, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if not sep or key not in KEYS:
            errors.append(f"{where}: unknown key in front matter: {line!r}")
        elif key in fields:
            errors.append(f"{where}: `{key}` given twice")
        elif not value:
            errors.append(f"{where}: empty `{key}`")
        else:
            fields[key] = value
    for key in REQUIRED:
        if key not in fields and not any(e.endswith(f"empty `{key}`") for e in errors):
            errors.append(f"{where}: missing `{key}`")
        if "|" in fields.get(key, ""):
            errors.append(f"{where}: `{key}` may not contain `|`: it is a summary-table cell")
    rest = lines[end + 1 :]
    titles = [i for i, line in enumerate(rest) if line.startswith("## ")]
    if len(titles) != 1:
        errors.append(f"{where}: needs exactly one `## ` title, found {len(titles)}")
        return None, errors
    title = rest[titles[0]][3:].strip()
    if re.match(r"^\d+\.", title):
        errors.append(f"{where}: the title carries a number; release preparation assigns it")
    if any(line.strip() for line in rest[: titles[0]]):
        errors.append(f"{where}: text before the `## ` title")
    body = rest[titles[0] + 1 :]
    while body and not body[0].strip():
        body.pop(0)
    while body and not body[-1].strip():
        body.pop()
    if not body or not body[0].startswith(MARKER):
        errors.append(f"{where}: `{MARKER.strip()}` must be the first line after the title")
    else:
        try:
            clauses = parse_marker(body[0][len(MARKER) :])
        except ValueError as e:
            errors.append(f"{where}: bad `{MARKER.strip()}` marker, {e} (rules: upgrading-startup-grammar.json)")
        else:
            if any(c.get("needs_notice_field") for c in clauses) != ("notice" in fields):
                errors.append(
                    f"{where}: a `prints a notice` marker needs a `notice:` phrase in the front matter, and only it"
                )
    if errors:
        return None, errors
    return Fragment(name, fields["change"], fields["action"], title, body, fields.get("notice")), []


def _summary_rows(lines: list[str]) -> list[int]:
    """Line indices of the numbered rows in the `## What changed` table."""
    found, inside = [], False
    for i, line in enumerate(lines):
        if line.startswith("## "):
            inside = line.strip() == "## What changed"
        elif inside and ROW.match(line):
            found.append(i)
    return found


def _numbers(doc: str) -> set[int]:
    lines = doc.replace("\r\n", "\n").split("\n")
    rows = {int(ROW.match(lines[i])[1]) for i in _summary_rows(lines)}
    return rows | {int(m[1]) for m in map(SECTION.match, lines) if m}


def _titles(doc: str) -> dict[str, int]:
    return {m[2].strip(): int(m[1]) for m in map(SECTION.match, doc.replace("\r\n", "\n").split("\n")) if m}


def _parse_all(fragments: dict[str, str]) -> list[Fragment]:
    parsed, errors = [], []
    for name in sorted(fragments, key=sort_key):
        fragment, problems = parse(name, fragments[name])
        errors += problems
        if fragment:
            parsed.append(fragment)
    if errors:
        raise ValueError("\n".join(errors))
    return parsed


def fragment_numbers(frozen_max: int, names) -> dict[str, int]:
    """The item number `assemble` gives each fragment: file-name order from frozen_max + 1."""
    return {n: frozen_max + 1 + i for i, n in enumerate(sorted(names, key=sort_key))}


def assemble(doc: str, frozen_max: int, fragments: dict[str, str]) -> tuple[str, int]:
    """Number the fragments from frozen_max + 1 in file-name order, add each
    row after the last summary row and each section before the walkthrough.
    Returns the guide and the new ceiling; with no fragments, the guide as is."""
    if not fragments:
        return doc, frozen_max
    parsed = _parse_all(fragments)
    lines = doc.replace("\r\n", "\n").split("\n")
    numbers = range(frozen_max + 1, frozen_max + 1 + len(parsed))
    sections = "".join(f.section(n) for f, n in zip(parsed, numbers)).rstrip("\n").split("\n") + [""]
    lines[lines.index(WALKTHROUGH) : lines.index(WALKTHROUGH)] = sections
    last_row = _summary_rows(lines)[-1]
    lines[last_row + 1 : last_row + 1] = [f.row(n) for f, n in zip(parsed, numbers)]
    return "\n".join(lines), numbers[-1]


def cite_numbers(text: str, numbers: dict[str, int]) -> str:
    """`upgrading.d/<pr>.md`, backticked or not, becomes the item it was given.
    A name with no number (another release's fragment) stays as written."""
    return re.sub(
        r"`?\bupgrading\.d/([\w-]+\.md)\b`?",
        lambda m: f"UPGRADING-4.0 item {numbers[m[1]]}" if m[1] in numbers else m[0],
        text,
    )


def reference_errors(texts: dict[str, str], frozen_max: int) -> list[str]:
    """`UPGRADING <n>` above the ceiling names an entry that has no number yet:
    cite its title, or `upgrading.d/<pr>.md` in the surface inventory, which
    `assemble` rewrites to the number."""
    return [
        f"{path}:{i}: `UPGRADING {m[1]}` is above {FRAGMENT_DIR}/{FROZEN_MAX} ({frozen_max}); "
        f"name the entry by its title in prose (`{FRAGMENT_DIR}/<pr>.md` is rewritten only in the surface inventory)"
        for path, text in texts.items()
        for i, line in enumerate(text.splitlines(), 1)
        for m in CITE_ITEM.finditer(line)
        if int(m[1]) > frozen_max
    ]


def check_doc(doc: str, frozen_max: int, fragments: list[Fragment]) -> list[str]:
    """The committed guide grows numbers only through `assemble`, and every
    title (numbered or pending) names one entry."""
    errors = []
    numbers = _numbers(doc)
    for n in sorted(x for x in numbers if x > frozen_max):
        errors.append(
            f"{DOC}: item {n} is above {FRAGMENT_DIR}/{FROZEN_MAX} ({frozen_max}). New entries are not numbered: "
            f"move its row and section into {FRAGMENT_DIR}/<pr>.md (see CONTRIBUTING.md)"
        )
    highest = max(numbers, default=0)
    if highest != frozen_max:
        errors.append(f"{FRAGMENT_DIR}/{FROZEN_MAX} is {frozen_max}, but the highest item in {DOC} is {highest}")
    numbered, seen = _titles(doc), {}
    for f in fragments:
        if f.title in numbered:
            errors.append(f"{FRAGMENT_DIR}/{f.name}: title `{f.title}` is already item {numbered[f.title]}")
        elif f.title in seen:
            errors.append(f"{FRAGMENT_DIR}/{f.name}: title `{f.title}` is also used by {FRAGMENT_DIR}/{seen[f.title]}")
        seen.setdefault(f.title, f.name)
    return errors


def check_deletions(changes: list[tuple[str, str]], head_doc: str, base_fragments: dict[str, str]) -> list[str]:
    """A fragment leaves only by being folded into the guide: its row under the
    number it was given, and its whole section exactly as `assemble` writes it
    (marker, notice phrase and body), so a fold cannot drop the explanation."""
    lines = head_doc.replace("\r\n", "\n").split("\n")
    titles = _titles(head_doc)
    errors = []
    for status, path in changes:
        name = path.removeprefix(f"{FRAGMENT_DIR}/")
        if status != "D" or name == path or not NAME.match(name):
            continue
        fragment, _ = parse(name, base_fragments.get(name, ""))
        if fragment is None:
            continue  # it never was a valid fragment, so there is nothing to fold
        n = titles.get(fragment.title)
        missing = []
        if n is None:
            missing.append(f"a `## N. {fragment.title}` section")
        else:
            if fragment.row(n) not in lines:
                missing.append(f"the summary row `{fragment.row(n)}`")
            start = lines.index(f"## {n}. {fragment.title}")
            end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
            if "\n".join(lines[start:end]).strip() != fragment.section(n).strip():
                missing.append("its section as written in the fragment (marker, notice phrase and body)")
        if missing:
            errors.append(f"{FRAGMENT_DIR}/{name} is deleted but not folded into {DOC}: missing {', '.join(missing)}")
    return errors


def folded_numbers(changes: list[tuple[str, str]], head_doc: str, base_fragments: dict[str, str]) -> set[int]:
    """The item numbers the fragments this PR deletes now hold in the guide."""
    titles = _titles(head_doc)
    numbers = set()
    for status, path in changes:
        name = path.removeprefix(f"{FRAGMENT_DIR}/")
        if status != "D" or name == path or not NAME.match(name):
            continue
        fragment, _ = parse(name, base_fragments.get(name, ""))
        if fragment is not None and fragment.title in titles:
            numbers.add(titles[fragment.title])
    return numbers


def check_ceiling(base_max: int | None, head_max: int, folded: set[int]) -> list[str]:
    """`.frozen-max` rises only by folding fragments: every number from the old
    ceiling + 1 to the new one must be held by a fragment this PR folds.
    Raising it beside a hand-numbered item would reopen the race fragments
    close. None: the base has no ceiling yet (the cutover itself)."""
    if base_max is None or head_max <= base_max:
        return []
    unfolded = sorted(set(range(base_max + 1, head_max + 1)) - folded)
    if not unfolded:
        return []
    return [
        f"{FRAGMENT_DIR}/{FROZEN_MAX} rises from {base_max} to {head_max}, but item(s) {unfolded} hold no "
        f"fragment this PR folds. Only `upgrading_fragments.py assemble` raises it; add the entry as "
        f"{FRAGMENT_DIR}/<pr>.md instead"
    ]


def ceiling_against_base(
    base_max: int | None, head_max: int | None, folded: set[int]
) -> tuple[int | None, list[str]]:
    """The ceiling a PR is held to, and why its own `.frozen-max` is refused.

    The base is the authority on what has been numbered (MIK-8214). A head
    without the file (a PR branched before the ceiling existed) is judged
    against the base. A head may change it only on the release-preparation
    path: raised onto numbers its folded fragments hold. None means the base
    has no ceiling yet (the cutover itself), so the caller keeps its own.
    """
    if base_max is None:
        return head_max, []
    if head_max is None or head_max == base_max:
        return base_max, []
    if head_max < base_max:
        return base_max, [
            f"{FRAGMENT_DIR}/{FROZEN_MAX} falls from {base_max} to {head_max}; only "
            f"`upgrading_fragments.py assemble` changes it. Merge the base instead"
        ]
    errors = check_ceiling(base_max, head_max, folded)
    return (base_max if errors else head_max), errors


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def _ceiling_at(ref: str) -> int | None:
    """`.frozen-max` as committed at `ref`; None when that commit has none."""
    try:
        return int(_git("show", f"{ref}:{FRAGMENT_DIR}/{FROZEN_MAX}").strip())
    except subprocess.CalledProcessError:
        return None


def _tree() -> tuple[pathlib.Path, list[str], list[str]]:
    """The fragment directory, its file names, and the errors in naming and the ceiling file."""
    frag_dir = ROOT / FRAGMENT_DIR
    names = sorted(p.name for p in frag_dir.iterdir()) if frag_dir.is_dir() else []
    return frag_dir, [n for n in names if NAME.match(n)], name_errors(names)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--base")
    c.add_argument("--head", default="HEAD")
    a = sub.add_parser("assemble")
    a.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    frag_dir, names, errors = _tree()
    texts = {n: (frag_dir / n).read_text(encoding="utf-8") for n in names}
    # The fold copies a fragment into the guide as written, and a public file may
    # not gain a tracker id: refused here, while its author can reword it.
    errors += [f"{FRAGMENT_DIR}/{n}:{p}" for n in names for p in find_ids(texts[n])]
    parsed = []
    for n in names:
        fragment, problems = parse(n, texts[n])
        errors += problems
        parsed += [fragment] if fragment else []
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    ceiling_file = frag_dir / FROZEN_MAX
    frozen_max = int(ceiling_file.read_text(encoding="utf-8").strip()) if ceiling_file.is_file() else None
    if frozen_max is None and not (args.cmd == "check" and args.base):
        print(f"error: {FRAGMENT_DIR}/{FROZEN_MAX} is missing", file=sys.stderr)
        return 1
    doc = (ROOT / DOC).read_text(encoding="utf-8")

    if args.cmd == "check":
        errors, ceiling = [], frozen_max
        if args.base:
            rows = [r.split("\t", 1) for r in _git("diff", "--name-status", "--no-renames", f"{args.base}...{args.head}").splitlines() if r]
            gone = [p.removeprefix(f"{FRAGMENT_DIR}/") for s, p in rows if s == "D" and p.startswith(f"{FRAGMENT_DIR}/")]
            base = {n: _git("show", f"{args.base}:{FRAGMENT_DIR}/{n}") for n in gone if NAME.match(n)}
            head_doc = _git("show", f"{args.head}:{DOC}")
            deletion_errors = check_deletions([tuple(r) for r in rows], head_doc, base)
            errors += deletion_errors
            folded = folded_numbers([tuple(r) for r in rows], head_doc, base) if not deletion_errors else set()
            ceiling, ceiling_errors = ceiling_against_base(
                _ceiling_at(args.base), _ceiling_at(args.head), folded
            )
            errors += ceiling_errors
            if ceiling is None:
                ceiling = frozen_max
        if ceiling is None:
            errors.append(f"{FRAGMENT_DIR}/{FROZEN_MAX} is missing at the base and in the tree")
        else:
            errors = check_doc(doc, ceiling, parsed) + errors
            cited = [*(ROOT / "docs").rglob("*.md"), ROOT / "README.md"]
            cited_texts = {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8") for p in cited if p.is_file()}
            cited_texts |= {f"{FRAGMENT_DIR}/{n}": t for n, t in texts.items()}
            errors += reference_errors(cited_texts, ceiling)
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1 if errors else 0

    result, top = assemble(doc, frozen_max, texts)
    # MIK-8044.SURF.6: surface rows that cite a fragment now cite its number,
    # and the generated appendix is rebuilt from the rewritten inventory.
    import surface_upgrading

    inventory_path = ROOT / "docs/design/surface-4.0.md"
    inventory = None
    if inventory_path.is_file():
        inventory = surface_upgrading.rewrite_citations(
            inventory_path.read_text(encoding="utf-8"), fragment_numbers(frozen_max, texts)
        )
    if inventory is not None and surface_upgrading.START in result:
        result = surface_upgrading.write(result, surface_upgrading.render(surface_upgrading.rows_of(inventory)))
    if args.dry_run:
        sys.stdout.write(result)
        return 0
    if texts:
        (ROOT / DOC).write_text(result, encoding="utf-8")
        if inventory is not None:
            inventory_path.write_text(inventory, encoding="utf-8")
        numbers = fragment_numbers(frozen_max, texts)
        for path in (ROOT / "CHANGELOG.md", *sorted((ROOT / "changelog.d").glob("*.md"))):
            if path.is_file():
                path.write_text(cite_numbers(path.read_text(encoding="utf-8"), numbers), encoding="utf-8")
        (frag_dir / FROZEN_MAX).write_text(f"{top}\n", encoding="utf-8")
        for n in texts:
            (frag_dir / n).unlink()
    print(f"numbered {len(texts)} fragment(s) into {DOC}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
