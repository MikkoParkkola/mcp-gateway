#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rebuild version_sites_lists.json, the exemption lists check_version_sites.py reads, from a sweep of the tree.

Every hit of the checker's own pre-release pattern is put in one class by the rules below, and the lists are
written from the classes. Run it from the repository root after a file that quotes an old pre-release on
purpose is added, moved or rewritten, then review the diff of the data file like any other change.

Classes: a version site or a fragment needs no entry; a workflow becomes a counted entry; in a file that is
otherwise swept, each line holding an older pre-release becomes a quoted line; a history document or a test
or tool file is listed whole; a hit that is only the current version is left for the bump (prose); anything
else is unclassed, and the script stops without writing, since the rules do not know that file.

Prints one line per class with its line and file counts, then the totals. Exit 0: written. Exit 1: unclassed.
"""

import importlib.util
import json
import pathlib
import subprocess
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_version_sites", HERE / "check_version_sites.py")
cvs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cvs)

# The class rules: judgement about what each part of the tree is, kept short so a reviewer can argue with it.
HISTORY_NAMES = {"CHANGELOG.md", "RELEASING.md"}
HISTORY_PREFIXES = ("docs/release/", "docs/requirements/")
QUOTING_PREFIXES = ("scripts/", "src/", "tests/", "npm/")
COUNTED_PREFIX = ".github/workflows/"
QUOTE_LINE_FILES = {"Cargo.toml", "docs/whats-new-4.0.md"}


def quote_lines_in(path):
    """Files that are swept line by line even under a history prefix: the draft release notes."""
    return path in QUOTE_LINE_FILES or (path.startswith("docs/release/") and "DRAFT" in path)


def is_quote(path, line, tokens, version):
    """A quoted line points at a past release's notes file. Cargo.toml's include list keeps every such
    pointer through the release (the include list is not touched for it); elsewhere a pointer to the current version's notes is bump
    prose, rewritten at the bump, so it gets no entry."""
    if not any(f"{lit}-notes.md" in line for lit in tokens):
        return False
    return path == "Cargo.toml" or any(lit != version for lit in tokens)


def classify(path, older):
    """The class of a file with hits; `older` is True when some hit is not the current version."""
    if path in cvs.SITES or path.startswith(cvs.FRAGMENT_DIRS):
        return "site or fragment"
    if path.startswith(COUNTED_PREFIX):
        return "counted"
    if quote_lines_in(path):
        return "quoted lines"
    if path in HISTORY_NAMES or path.startswith(HISTORY_PREFIXES):
        return "history"
    if path.startswith(QUOTING_PREFIXES):
        return "quoting"
    return "unclassed" if older else "prose, left for the bump"


def main():
    root = pathlib.Path.cwd()
    files = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
    version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
    token = cvs.prerelease_tokens(version.split("+", 1)[0].split("-", 1)[0])
    lists = {"history": [], "quoting": [], "quoted_lines": [], "counted": []}
    tally = {}
    for path in files:
        if path == cvs.LISTS_PATH:
            continue
        hits = [(n, line, set(token.findall(line))) for n, line in enumerate(cvs.read_lines(root / path), 1)]
        hits = [h for h in hits if h[2]]
        if not hits:
            continue
        older = any(lit != version for _, _, toks in hits for lit in toks)
        kind = classify(path, older)
        lines, names = tally.get(kind, (0, 0))
        tally[kind] = (lines + len(hits), names + 1)
        if kind in ("history", "quoting"):
            lists[kind].append(path)
        elif kind == "quoted lines":
            for number, line, toks in hits:
                if is_quote(path, line, toks, version):
                    lists["quoted_lines"].append({"path": path, "line": number, "token": ",".join(sorted(toks)),
                                                  "digest": cvs.line_digest(line)})
        elif kind == "counted":
            per_token = {}
            for _, _, toks in hits:
                for lit in toks:
                    per_token[lit] = per_token.get(lit, 0) + 1
            for lit, count in sorted(per_token.items()):
                lists["counted"].append({"path": path, "token": lit, "lines": count})
        elif kind == "unclassed":
            print(f"unclassed: {path} ({len(hits)} lines)")
    for kind, (lines, names) in sorted(tally.items()):
        print(f"{kind}: {lines} lines in {names} files")
    print(f"total: {sum(t[0] for t in tally.values())} lines in {sum(t[1] for t in tally.values())} files")
    if "unclassed" in tally:
        return 1
    cvs.LISTS_FILE.write_text(json.dumps(lists, indent=2) + "\n")
    print(f"wrote {cvs.LISTS_FILE.relative_to(root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
