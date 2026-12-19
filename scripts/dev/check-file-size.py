#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Enforce the 800-line ceiling on Rust source files and on Python under scripts/.

The ceiling governs a file, not a change. The files already over it do not
fail the tree; the gate ratchets instead: every offender is recorded in
``file-size-baseline.txt`` with the line count it had when recorded. A file may
shrink freely; it may not grow, and no file may newly cross the ceiling.

A module declaration (`mod child;`) and the inert attributes directly above it
are not counted. Attaching a file is the one growth that extracting code out of
an over-ceiling file cannot avoid, and a declaration carries no logic: whatever
it attaches is held to the ceiling as a file of its own (#609). An inline
`mod child { ... }` counts in full.

This is the one 800-line gate (MIK-8210); a second gate that counted raw
lines and skipped test files was retired, so a file has one verdict. Test
files are held to the ceiling like any other.

With `--base <ref>` the baseline is also a ratchet against the baseline
committed at `ref`: the total excess over the ceiling may not rise (each
row's excess counted from 0) and a listed row may not grow. A new row is
allowed only in two cases. A move (split-baselines): a rename, or a split
that leaves a part over the ceiling, names its donors with one or more
`# moved-from <path>` lines directly above the row, and each donor must be a
row that shrank or left in the same change. A human reviewer judges the move,
as with `git diff --color-moved`; `--update` keeps the annotations. Or a file
that was already at least that long, as a regular file, at the base commit: it
was oversized before anything recorded it, and the row must say what the file
is now.

Still refused: a new oversized row with no annotation, or one naming a path
that is not a listed row of the same kind that shrank or left; a listed row
that grows; a total excess that rises (a split may not add more excess than it
removed). Rust files and scripts are separate kinds, each with its own total
and its own donors, so one kind's shrink never pays for the other's growth.

Python under scripts/ is held to the same ceiling and ratchet: the tracked
`.py` files (git's own list), their lines counted as they are, a final line
with no newline included. A new file, a renamed one and an inflated count have
no past size at the base and are refused. For now (ENFORCE_SCRIPTS) an oversized
script with no baseline row is reported, not refused (a listed script still may not
grow), `--update` leaves every existing script row alone, and the next change drops that.

Usage:
    check-file-size.py                 # check, exit 1 on a regression
    check-file-size.py --base <ref>    # also refuse a baseline that grew since <ref>
    check-file-size.py --update        # rewrite the baseline from the tree
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

CEILING = 800
ROOT = Path(__file__).resolve().parents[2]
BASELINE = Path(__file__).with_name("file-size-baseline.txt")
# A new row's donor: `# moved-from <path>` directly above the row (MIK-8291).
MOVED_FROM = re.compile(r"^#\s*moved-from\s+(\S+)\s*$")
SCANNED = ("src", "tests", "crates")
# Python under scripts/ is held to the same ceiling and ratchet. Its files are the tracked ones (git's own list,
# so nothing tracked can hide and an untracked install is not source); its lines are counted raw, with none of
# the Rust rules above, and a final line with no newline still counts.
SCRIPTS = "scripts"
# Transitional, and the next change deletes it: scripts are measured, but an oversized script with no baseline
# row is only reported (NOTE), and --update records no script row. The release line's own gate refuses a change
# that adds baseline rows for files it does not measure, so the rows follow once this version is on the line.
ENFORCE_SCRIPTS = False

DECLARATION = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*;\s*$")
# Built-in attributes that carry no code. A macro attribute above a `mod` could
# expand to anything, so it counts, and so does `cfg_attr`, which can apply one.
INERT_ATTRIBUTE = re.compile(
    r"^\s*#\[\s*(cfg|path|allow|expect|warn|deny|doc|deprecated|rustfmt::skip)"
    r"\b.*\]\s*$"
)
# A lib test part tag on its own line, nothing else: `#[cfg(tp3)]`.
PART_TAG = re.compile(r"^\s*#\[cfg\(tp[0-9]+\)\]\s*$")


def counted_lines(text: str) -> int:
    """Newlines in `text`, less each module declaration and its inert attributes,
    and less each lib test part tag: a line that is exactly `#[cfg(tpN)]`.
    A tag selects which lib test part compiles the item below it and carries no
    code, the same kind of build metadata as a declaration (lead decision on the
    lib test split, 2026-11-16)."""
    lines = text.split("\n")
    free = {i for i, line in enumerate(lines) if PART_TAG.match(line)}
    for i, line in enumerate(lines):
        if not DECLARATION.match(line):
            continue
        free.add(i)
        above = i - 1
        while above >= 0 and INERT_ATTRIBUTE.match(lines[above]):
            free.add(above)
            above -= 1
    return text.count("\n") - len(free)


def raw_lines(text: str) -> int:
    """Lines of `text` as an editor counts them: a final line with no newline counts too."""
    return text.count("\n") + (0 if not text or text.endswith("\n") else 1)


def size_of(path: str, text: str) -> int:
    """The counted size of the file `path` holding `text`: Rust by its rules, anything else raw."""
    return counted_lines(text) if path.endswith(".rs") else raw_lines(text)


def kind_of(path: str) -> str:
    """The kind a row belongs to; each kind has its own excess total and its own donors."""
    return "rust" if path.endswith(".rs") else "script"


def tracked_scripts() -> list[str]:
    """Python files under scripts/ that git tracks. Outside a git work tree (a synthetic test tree) every
    `.py` there counts: the check always runs in one."""
    done = subprocess.run(["git", "ls-files", "-z", "--", SCRIPTS], cwd=ROOT, capture_output=True)
    if done.returncode == 0:
        # Bytes, split on NUL: text mode would translate a CR in a name into a newline.
        names = [os.fsdecode(n) for n in done.stdout.split(b"\0") if n]
    else:
        names = [p.relative_to(ROOT).as_posix() for p in (ROOT / SCRIPTS).rglob("*") if p.is_file()]
    return sorted(n for n in names if n.endswith(".py"))


def measure() -> dict[str, int]:
    """Line counts for every Rust or script file over the ceiling, keyed by repo path."""
    sizes = {}
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.rs")):
            lines = counted_lines(path.read_text(encoding="utf-8", errors="replace"))
            if lines > CEILING:
                sizes[str(path.relative_to(ROOT))] = lines
    for rel in tracked_scripts():
        if not (ROOT / rel).is_file() or (ROOT / rel).is_symlink():  # deleted in the work tree, or a link: not source here
            continue
        lines = raw_lines((ROOT / rel).read_text(encoding="utf-8", errors="replace"))
        if lines > CEILING:
            sizes[rel] = lines
    return sizes


def parse_baseline(text: str) -> dict[str, int]:
    entries = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        count, path = line.split(None, 1)
        entries[path] = int(count)
    return entries


def parse_moved(text: str) -> dict[str, list[str]]:
    """Each row's donors: the `# moved-from <path>` lines directly above it."""
    moved: dict[str, list[str]] = {}
    pending: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if match := MOVED_FROM.match(line):
            pending.append(match.group(1))
        elif line and not line.startswith("#"):
            if pending:
                moved[line.split(None, 1)[1]] = pending
            pending = []
        else:
            pending = []
    return moved


def load_baseline() -> dict[str, int]:
    if not BASELINE.exists():
        return {}
    return parse_baseline(BASELINE.read_text(encoding="utf-8"))


def load_moved() -> dict[str, list[str]]:
    return parse_moved(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}


def write_baseline(sizes: dict[str, int], moved: dict[str, list[str]] | None = None) -> None:
    """Rewrite the baseline, keeping each surviving row's `moved-from` lines."""
    moved = moved or {}
    rows = []
    for path, n in sorted(sizes.items(), key=lambda kv: -kv[1]):
        rows.extend(f"# moved-from {donor}" for donor in moved.get(path, []))
        rows.append(f"{n} {path}")
    excess = sum(n - CEILING for n in sizes.values())
    BASELINE.write_text(
        f"# Files over the {CEILING}-line ceiling (Rust, and Python under scripts/), with the count when recorded.\n"
        f"# The gate ratchets: a listed file may shrink, never grow, and nothing new\n"
        f"# may cross, except a move (a new row with `# moved-from <path>` above it,\n"
        f"# naming a row that shrank or left) or a file already that long at the base.\n"
        f"# Delete a row once the file drops under.\n"
        f"# {len(sizes)} files, {excess} lines of excess.\n"
        + "\n".join(rows)
        + "\n",
        encoding="utf-8",
    )


def check_ratchet(
    base: dict[str, int],
    head: dict[str, int],
    moved: dict[str, list[str]] | None = None,
    was: Callable[[str], int | None] | None = None,
    measured: dict[str, int] | None = None,
) -> list[str]:
    """Errors for a head baseline that grew over `base` (MIK-8210, MIK-8291).

    The total excess over the ceiling, counted separately for Rust files and for scripts, may not rise
    (each row's excess counted from 0, so a row under the ceiling cannot cancel growth), and a listed row
    may not grow. A new row is a move only when it names its donors with `# moved-from <path>` lines
    (`moved`) and every donor is a base row of the same kind that shrank or left in the same change. A
    reviewer judges the move itself.

    The one other new row is a file that was already at least that long at the base commit (`was(path)`:
    its counted lines there, None when it was not a regular file): it was oversized before anything
    recorded it, so the row adds no growth and stays out of the totals. Its count is the base length as an
    upper bound, and must be the file's length now (`measured`), or a file that shrank could regrow to the
    old length unchecked. A new file, a renamed one (that needs `moved-from`) and an inflated count have no
    such past and are refused.
    """
    moved = moved or {}
    already = {p for p, n in head.items()
               if p not in base and not moved.get(p) and was is not None and (was(p) or 0) >= n}
    errors = [f"FAIL {p}: the row says {head[p]} lines but the file has {measured.get(p)}; a new row records "
              "what the file is" for p in sorted(already) if measured is not None and measured.get(p) != head[p]]

    def excess(rows: dict[str, int], kind: str) -> int:
        return sum(max(n - CEILING, 0) for p, n in rows.items() if kind_of(p) == kind)

    counted = {p: n for p, n in head.items() if p not in already}
    for kind in ("rust", "script"):
        if excess(counted, kind) > excess(base, kind):
            errors.append(f"FAIL the total {kind} excess rises {excess(base, kind)} -> {excess(counted, kind)} "
                          "lines; it may only fall")
    for path, count in sorted(head.items()):
        if path in already:
            continue
        if path in base:
            if count > base[path]:
                errors.append(f"FAIL {path}: the baseline allowance rises {base[path]} -> {count}; it may only fall")
            continue
        donors = moved.get(path, [])
        if not donors:
            errors.append(
                f"FAIL {path}: the baseline gains a row ({count} lines); split the file instead,"
                " or mark a move with `# moved-from <path>` above the row"
            )
        for donor in donors:
            if donor not in base or head.get(donor, 0) >= base[donor]:
                errors.append(
                    f"FAIL {path}: moved-from {donor}, which is not a baseline row that shrank or left in this change"
                )
            elif kind_of(donor) != kind_of(path):
                errors.append(f"FAIL {path}: moved-from {donor}, a {kind_of(donor)} row; a move stays within one kind")
    return errors


def comparison_ref(ref: str, compare: str) -> str | None:
    """`ref` itself (compare "base": push jobs), or where HEAD's history left it (compare
    "merge-base": pull requests and lanes, judged on their own change only). None when either
    cannot be resolved. Inline, not scripts/dev/base_revision.py: the merge train runs this file
    from the landed line with __file__ in the PR's worktree, so it imports nothing beside it."""
    commit = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
                            cwd=ROOT, capture_output=True, text=True)
    if commit.returncode != 0 or not commit.stdout.strip():
        return None
    if compare == "base":
        return commit.stdout.strip()
    fork = subprocess.run(["git", "merge-base", "HEAD", commit.stdout.strip()],
                          cwd=ROOT, capture_output=True, text=True)
    return fork.stdout.strip() if fork.returncode == 0 and fork.stdout.strip() else None


def read_base_baseline(ref: str) -> dict[str, int] | None:
    """The baseline as committed at `ref`, or None when git cannot read it."""
    try:
        rel = BASELINE.resolve().relative_to(ROOT.resolve())
        text = subprocess.run(
            ["git", "show", f"{ref}:{rel.as_posix()}"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (ValueError, OSError, subprocess.CalledProcessError):
        return None
    return parse_baseline(text)


def lines_at(ref: str, path: str) -> int | None:
    """The counted lines of `path` in the tree at `ref`, or None when it was not a regular file there: a
    symlink's blob is its target text and a directory has none, so neither stands for a past size."""
    entry = subprocess.run(["git", "--literal-pathspecs", "ls-tree", "-z", ref, "--", path],
                           cwd=ROOT, capture_output=True)
    rows = [r for r in entry.stdout.split(b"\0") if r] if entry.returncode == 0 else []
    if len(rows) != 1:
        return None
    meta, _, name = rows[0].partition(b"\t")
    if os.fsdecode(name) != path or meta.split()[0] not in (b"100644", b"100755"):
        return None
    done = subprocess.run(["git", "show", f"{ref}:{path}"], cwd=ROOT, capture_output=True)
    if done.returncode != 0:
        return None
    # Read as the work tree is read (universal newlines), so a lone CR is a line break at both ends.
    text = done.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return size_of(path, text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--base", metavar="REF", help="refuse a baseline that grew since REF")
    mode.add_argument("--update", action="store_true", help="rewrite the baseline from the tree")
    parser.add_argument("--compare", choices=["base", "merge-base"], default="base",
                        help="base: the baseline at --base itself (push jobs); merge-base: at the "
                             "branch point (pull requests and lanes)")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    sizes = measure()

    if args.update:
        rows = {p: n for p, n in sizes.items() if ENFORCE_SCRIPTS or kind_of(p) == "rust"}
        if not ENFORCE_SCRIPTS:  # scripts are not enforced yet: their existing rows stay exactly as they are
            rows.update({p: n for p, n in load_baseline().items() if kind_of(p) == "script"})
        write_baseline(rows, load_moved())
        print(f"baseline updated: {len(rows)} files over {CEILING} lines")
        return 0

    baseline = load_baseline()
    new = sorted(p for p in sizes if p not in baseline)
    unlisted = [p for p in new if kind_of(p) == "script" and not ENFORCE_SCRIPTS]
    new = [p for p in new if p not in unlisted]
    grown = sorted(p for p in sizes if p in baseline and sizes[p] > baseline[p])
    fixed = sorted(p for p in baseline if p not in sizes)

    for path in unlisted:
        print(f"NOTE {path}: {sizes[path]} lines, over the {CEILING}-line ceiling and has no baseline row;"
              " scripts are not enforced yet")
    for path in new:
        print(f"FAIL {path}: {sizes[path]} lines, over the {CEILING}-line ceiling")
    for path in grown:
        print(f"FAIL {path}: grew {baseline[path]} -> {sizes[path]} lines")
    for path in fixed:
        print(f"STALE {path}: now under the ceiling, drop its baseline row")

    ratchet = []
    if args.base is not None:
        ref = comparison_ref(args.base, args.compare) if args.base else None
        if ref is None:
            print(f"FAIL cannot resolve base {args.base!r} ({args.compare}); the ratchet is not skipped."
                  " A merge-base needs full history (fetch-depth: 0)")
            return 1
        base = read_base_baseline(ref)
        if base is None:
            print(f"FAIL cannot read the baseline at base {args.base!r}; the ratchet is not skipped")
            return 1
        ratchet = check_ratchet(base, baseline, load_moved(), lambda path: lines_at(ref, path), sizes)
        for line in ratchet:
            print(line)

    excess = sum(n - CEILING for n in sizes.values())
    print(f"{len(sizes)} files over {CEILING} lines, {excess} lines of excess.")
    return 1 if new or grown or fixed or ratchet else 0


if __name__ == "__main__":
    raise SystemExit(main())
