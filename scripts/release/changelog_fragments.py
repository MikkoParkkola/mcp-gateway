#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Changelog fragments: one file per pull request instead of a shared section.

Every open pull request used to edit `## [Unreleased]` in CHANGELOG.md, so each
merge made the others conflict. A PR now adds `changelog.d/<number>.<type>.md`
holding its bullet(s), and the release folds them in. A further PR under the
same number adds `<number>-<n>.<type>.md` (n a positive number, no leading zero).

    changelog_fragments.py check --base <ref> [--head <ref>]
        Fail a PR that changes src/ without adding a fragment. The label
        `no-changelog` (in the PR_LABELS environment variable, comma separated)
        waives it. A misnamed fragment always fails, and so does a tracker id in
        a fragment the PR adds or changes.

    changelog_fragments.py assemble [--dry-run]
        Append every fragment to its `### <Type>` subsection under
        `## [Unreleased]`, creating the subsection when missing, then delete
        the fragments. --dry-run prints the result and changes nothing.

    changelog_fragments.py assemble --as-section VERSION DATE [--dry-run]
        For a prerelease: write the same entries as a dated `## [VERSION] - DATE`
        section, behind a history preface, above the newest released section
        (an existing section of that version is replaced in place). Unreleased
        and every fragment stay as they are. Refused when tag vVERSION exists in this
        clone or on origin, or when origin cannot be read.
"""

from __future__ import annotations

import argparse
import datetime
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[2]
FRAGMENT_DIR = "changelog.d"
# Keep a Changelog order; a missing subsection is created in this order.
TYPES = ("added", "changed", "removed", "fixed", "security")
# Group 1 is the number, group 2 the type; the optional -<n> suffix names a
# further fragment under one number. No 0 and no leading zero, so every
# accepted name is the only spelling of its stem and sorts after the bare one.
FRAGMENT = re.compile(r"^(\d+)(?:-[1-9]\d*)?\.(" + "|".join(TYPES) + r")\.md$")
# Files in changelog.d/ that are not fragments.
NOT_FRAGMENTS = {".gitkeep"}
SKIP_LABEL = "no-changelog"
# What ships: the gateway crate, the workspace crates, the container images and
# the platforms they are built for, the capability catalogue, and the registry
# and npm package metadata.
SOURCE = re.compile(
    r"^(src/|crates/[^/]+/src/|Dockerfile[^/]*$|\.github/workflows/docker[^/]*\.ya?ml$"
    r"|capabilities/|server\.json$|npm/)"
)
# A tracker id, read from the public hygiene rule's own pattern, with an acceptance
# id's `.<AREA>.<n>` tail. A fragment and Unreleased hold none: the fold copies them
# as written, so an id is refused, never rewritten. A missing pattern raises.
_PATTERNS = pathlib.Path(__file__).resolve().parents[2] / "scripts/dev/public-hygiene-patterns.sh"


def _hygiene_pattern(name: str) -> str:
    for line in _PATTERNS.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip("'").replace("[:alnum:]", "A-Za-z0-9")
    raise RuntimeError(f"{_PATTERNS}: no {name}")


TRACKER_ID = re.compile(_hygiene_pattern("ticket_id_regex") + r"(?:\.[A-Z0-9]+\.[0-9]+[a-z]?)?")


def find_ids(text: str) -> list[str]:
    """`<line>: <id> ...` for each tracker id in `text`, code and link targets included."""
    return [f"{text.count(chr(10), 0, m.end(1)) + 1}: {m.group(0)[len(m.group(1)):]} is a tracker id; "
            "write the entry without it, citing the pull request as (#N); "
            "for brackets at the end of the entry that hold nothing but the id, delete the brackets"
            for m in TRACKER_ID.finditer(text)]


def _stem(name: str) -> str:
    """`<number>` or `<number>-<n>`: what a retype keeps and the fold orders by."""
    return name.split(".", 1)[0]


def _order(name: str) -> tuple[int, int]:
    """Number, then suffix (none sorts first), so 9-10 follows 9-2."""
    number, _, n = _stem(name).partition("-")
    return int(number), int(n or 0)


def fragment_name_errors(names: list[str]) -> list[str]:
    return [
        f"{FRAGMENT_DIR}/{n}: fragment names are <number>.<type>.md or "
        f"<number>-<n>.<type>.md, type one of {', '.join(TYPES)}"
        for n in names
        if n not in NOT_FRAGMENTS and not FRAGMENT.match(n)
    ]


def check(
    changes: list[tuple[str, str]], labels: set[str], remaining: list[str] = (), texts: dict[str, str] | None = None
) -> list[str]:
    """Errors for a PR's `git diff --name-status` rows (status, path).

    `remaining` lists the fragments left in the PR's tree: a release fold
    folds them all, so it leaves none. `texts` holds the head text of each
    fragment the PR adds or changes; a tracker id in one fails, label or not.
    """
    added = [
        path.split("/", 1)[1]
        for status, path in changes
        if path.startswith(f"{FRAGMENT_DIR}/") and status.startswith("A")
    ]
    errors = fragment_name_errors(added)
    errors += [f"{path}:{p}" for path, text in sorted((texts or {}).items()) for p in find_ids(text)]
    if SKIP_LABEL in labels:
        return errors
    # A fragment re-added under the same name with another type is a retype
    # (the diff runs without rename detection, so a rename arrives as a delete
    # plus an add), not a loss. Pairs are one to one (MIK-7946): each addition
    # excuses one deletion of its name (number and any suffix), and an addition
    # so paired replaces an old entry rather than adding a new one.
    unpaired = Counter(_stem(n) for n in added if FRAGMENT.match(n))
    deleted = []
    for status, path in changes:
        name = path.split("/", 1)[1] if path.startswith(f"{FRAGMENT_DIR}/") else ""
        if not (status.startswith("D") and FRAGMENT.match(name)):
            continue
        stem = _stem(name)
        if unpaired[stem]:
            unpaired[stem] -= 1
        else:
            deleted.append(path)
    touches_shipped = any(SOURCE.match(path) for _, path in changes)
    if touches_shipped and not any(unpaired.values()):
        errors.append(
            f"this PR changes shipped files but adds no {FRAGMENT_DIR}/<number>[-<n>].<type>.md; "
            f"add one (see CONTRIBUTING.md) or apply the '{SKIP_LABEL}' label"
        )
    # Only the release fold, which deletes every fragment it folds in, edits
    # CHANGELOG.md; a hand edit brings back the conflicts fragments remove.
    folds = not any(FRAGMENT.match(n) for n in remaining) and any(
        status.startswith("D")
        and path.startswith(f"{FRAGMENT_DIR}/")
        and FRAGMENT.match(path.split("/", 1)[1])
        for status, path in changes
    )
    edits_changelog = any(path == "CHANGELOG.md" for _, path in changes)
    if edits_changelog and not folds:
        errors.append(
            f"this PR edits CHANGELOG.md; put the entry in {FRAGMENT_DIR}/<number>[-<n>].<type>.md "
            f"instead, or apply the '{SKIP_LABEL}' label"
        )
    # A fragment leaves only by being folded into CHANGELOG.md; deleting one
    # any other way, unpaired with a retype above, loses another PR's entry.
    if deleted and not (edits_changelog and folds):
        errors.append(
            f"this PR deletes {', '.join(deleted)} without folding every fragment into "
            f"CHANGELOG.md (scripts/release/changelog_fragments.py assemble)"
        )
    return errors


def _bulleted(text: str) -> str:
    """A fragment whose first line after any comment is not a list item becomes one bullet."""
    lines, at, comment = text.split("\n"), 0, False
    while at < len(lines) and (comment or not lines[at].strip() or lines[at].lstrip().startswith("<!--")):
        comment = "-->" not in lines[at] and (comment or lines[at].lstrip().startswith("<!--"))
        at += 1
    if at == len(lines) or re.match(r"\s{0,3}([-*+]|\d+[.)]) ", lines[at]):
        return text
    lines[at] = f"- {lines[at]}"
    return "\n".join(lines[: at + 1] + [f"  {x}" if x else x for x in lines[at + 1 :]])


def assemble(changelog: str, fragments: dict[str, str]) -> str:
    """Fold `fragments` ({file name: text}) into the Unreleased section, as written.

    Raises ValueError naming each file and line holding a tracker id, in a fragment
    or in Unreleased: it is reworded at source, never rewritten here. Released
    sections are history and keep their text.
    """
    lines = changelog.split("\n")
    start = next((i for i in _headings(lines) if lines[i] == "## [Unreleased]"), None)
    if start is None:
        if not fragments:
            return changelog
        # Right after a release: open a new Unreleased section above it.
        start = next(iter(_headings(lines)), len(lines))
        lines[start:start] = ["## [Unreleased]", ""]
    end = next((i for i in _headings(lines) if i > start), len(lines))
    section = "\n".join(lines[start:end])
    # Unreleased is checked even with no fragments: as_section copies it into a new section.
    problems = [f"{FRAGMENT_DIR}/{n}:{p}" for n in sorted(fragments, key=_order) for p in find_ids(fragments[n])]
    problems += [f"CHANGELOG.md:{start + int(p.split(':', 1)[0])}:{p.split(':', 1)[1]}" for p in find_ids(section)]
    if problems:
        raise ValueError("\n".join(problems))
    if not fragments:
        return changelog
    section = section.split("\n")
    ordered = sorted(fragments, key=lambda n: (*_order(n), n))
    for kind in TYPES:
        body = [
            _bulleted(fragments[n].strip("\n")) for n in ordered if FRAGMENT.match(n)[2] == kind
        ]
        if not body:
            continue
        heading = f"### {kind.capitalize()}"
        # The subsections that are real (outside a code fence), in order; the first of a name is the target.
        subs = _headings(section, "### ")
        named = [i for i in subs if section[i] == heading]
        if not named:
            # Before the first subsection of a later type, else at the end.
            later = [f"### {k.capitalize()}" for k in TYPES[TYPES.index(kind) + 1 :]]
            at = next((i for i in subs if section[i] in later), None)
            if at is None:
                while section and section[-1] == "":
                    section.pop()
                section += ["", heading, ""]
                at = len(section)
            else:
                section[at:at] = [heading, ""]
                at += 2
        else:
            at = next((i for i in subs if i > named[0]), len(section))
            while section[at - 1] == "":
                at -= 1
        # Each fragment keeps its own bullet(s), no blank line between; one with
        # no bullet gets one (see `_bulleted`).
        block = [line for text in body for line in text.split("\n")]
        if section[at - 1] == heading:
            block.insert(0, "")
        if at < len(section) and section[at] != "":
            block.append("")
        section[at:at] = block
    while section and section[-1] == "":
        section.pop()
    section.append("")
    return "\n".join(lines[:start] + section + lines[end:])


def _headings(lines: list[str], prefix: str = "## ") -> list[int]:
    """Indexes of the lines that start with `prefix` and sit outside a fenced code block."""
    found, fence = [], ""
    for i, line in enumerate(lines):
        opening = re.match(r" {0,3}(`{3,}(?=[^`]*$)|~{3,})", line)
        if not fence and opening:
            fence = opening.group(1)
        elif fence and re.fullmatch(r" {0,3}" + re.escape(fence[0]) + "{%d,}[ \t]*" % len(fence), line):
            fence = ""
        elif not fence and line.startswith(prefix):
            found.append(i)
    return found


PRERELEASE = re.compile(r"\d+\.\d+\.\d+-[0-9A-Za-z.-]+")


def as_section(changelog: str, fragments: dict[str, str], version: str, date: str, tags: set[str]) -> str:
    """`changelog` with the assembled entries as a dated `## [version]` section, for a prerelease.

    The section holds what `assemble` renders under Unreleased, behind the history preface, and
    sits above the newest released section; an existing section of that version, wherever it
    sits, is replaced in place and nothing else is touched. Unreleased and the fragments stay
    as they are, since the final release folds every entry again. A version whose tag exists
    is refused: its section is history. Headings inside code fences are not headings.
    """
    if not PRERELEASE.fullmatch(version):
        raise ValueError(f"{version!r} is not a prerelease version such as 4.0.0-beta.4 (no leading v)")
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
            raise ValueError
        datetime.date.fromisoformat(date)
    except ValueError:
        raise ValueError(f"{date!r} is not a calendar date written YYYY-MM-DD") from None
    if f"v{version}" in tags:
        raise ValueError(f"tag v{version} exists: its section is history and is not rewritten")
    done = assemble(changelog, fragments).split("\n")
    heads = _headings(done)
    start = next((i for i in heads if done[i] == "## [Unreleased]"), None)
    body = [] if start is None else done[start + 1 : next((i for i in heads if i > start), len(done))]
    preface = f"> **Pre-release.** Included again in {version.split('-')[0]}, which is cumulative; this section is history."
    new = [f"## [{version}] - {date}", "", preface] + ([""] if body[:1] != [""] else []) + body
    lines = changelog.split("\n")
    heads = _headings(lines)
    old = next((i for i in heads if lines[i].startswith(f"## [{version}]")), None)
    if old is None:
        top = next((i for i in heads if lines[i] == "## [Unreleased]"), -1)
        old = end = next((i for i in heads if i > top), len(lines))
    else:
        end = next((i for i in heads if i > old), len(lines))
    return "\n".join(lines[:old] + new + lines[end:])


def _changes(base: str, head: str) -> list[tuple[str, str]]:
    out = subprocess.run(
        ["git", "diff", "--name-status", "--no-renames", f"{base}...{head}"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [tuple(row.split("\t", 1)) for row in out.splitlines() if row]


def _show(rev: str, path: str) -> str:
    """`path` as committed at `rev`."""
    return subprocess.run(["git", "show", f"{rev}:{path}"], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def _tags() -> set[str]:
    """Tag names in this clone and on origin: a stale clone must not pass for an unpublished tag.
    Origin unreadable or silent for a minute is a refusal, never an empty answer."""
    names: set[str] = set()
    for remote, cmd in ((False, ["git", "tag", "--list"]), (True, ["git", "ls-remote", "--tags", "--refs", "origin"])):
        try:
            run = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            raise ValueError(f"cannot read the tags: `{' '.join(cmd)}` gave no answer in 60 s") from None
        if run.returncode:
            raise ValueError(f"cannot read the tags with `{' '.join(cmd)}`: {run.stderr.strip()}")
        # An ls-remote line is `<sha> TAB refs/tags/<name>`: exactly one prefix goes.
        names |= {line.split("\t", 1)[1].removeprefix("refs/tags/") if remote else line for line in run.stdout.splitlines()}
    return names


def _write_atomic(path: pathlib.Path, text: str) -> None:
    """The file is replaced whole or not at all: the text goes to a new, uniquely named file
    beside it (never a name that exists), which replaces it only once fully written."""
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, prefix=path.name + ".", delete=False) as temp:
        temp.write(text)
    try:
        os.replace(temp.name, path)
    except OSError:
        os.unlink(temp.name)
        raise


def _fragment_names() -> list[str]:
    frag_dir = ROOT / FRAGMENT_DIR
    return sorted(p.name for p in frag_dir.iterdir()) if frag_dir.is_dir() else []


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--base", required=True)
    c.add_argument("--head", default="HEAD")
    a = sub.add_parser("assemble")
    a.add_argument("--dry-run", action="store_true")
    a.add_argument("--as-section", nargs=2, metavar=("VERSION", "DATE"),
                   help="write the entries as a dated prerelease section, deleting no fragment")
    args = parser.parse_args(argv)

    if args.cmd == "check":
        labels = {x.strip() for x in os.environ.get("PR_LABELS", "").split(",") if x.strip()}
        changes = _changes(args.base, args.head)
        texts = {path: _show(args.head, path) for status, path in changes
                 if status[:1] in "AM" and path.startswith(f"{FRAGMENT_DIR}/") and FRAGMENT.match(path.split("/", 1)[1])}
        errors = check(changes, labels, _fragment_names(), texts)
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1 if errors else 0

    frag_dir = ROOT / FRAGMENT_DIR
    names = _fragment_names()
    errors = fragment_name_errors(names)
    errors += [f"{FRAGMENT_DIR}/{n}: not a regular file" for n in names if not (frag_dir / n).is_file()]
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    errors += [
        f"{FRAGMENT_DIR}/{n}: empty fragment"
        for n in names
        if FRAGMENT.match(n) and not (frag_dir / n).read_text(encoding="utf-8").strip()
    ]
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    fragments = {
        n: (frag_dir / n).read_text(encoding="utf-8") for n in names if FRAGMENT.match(n)
    }
    changelog_path = ROOT / "CHANGELOG.md"
    try:
        # The tags (a network read) come before the changelog, so no edit saved during the
        # read is overwritten.
        tags = _tags() if args.as_section else set()
        text = changelog_path.read_text(encoding="utf-8")
        result = as_section(text, fragments, *args.as_section, tags) if args.as_section else assemble(text, fragments)
    except ValueError as refused:
        # An id the fold cannot drop, or a version whose tag exists: nothing is written or deleted.
        for e in str(refused).splitlines():
            print(f"error: {e}", file=sys.stderr)
        return 1
    if args.dry_run:
        sys.stdout.write(result)
        return 0
    _write_atomic(changelog_path, result)
    if args.as_section:
        print(f"wrote the {args.as_section[0]} section; every fragment is kept", file=sys.stderr)
        return 0
    for n in fragments:
        (frag_dir / n).unlink()
    print(f"folded {len(fragments)} fragment(s) into CHANGELOG.md", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
