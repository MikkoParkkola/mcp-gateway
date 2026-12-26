#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail on test code CodeQL scans because its file has a product name.

codeql.yml skips test code only by file name (`*_tests.rs`, `tests.rs`, ...),
so tests written inside a product-named file raise security alerts on test
fixtures. Two shapes, both listed as `path:module` (nested modules `a::b`,
one line per case): an inline test-only `mod X { .. }` in a product file, and
a test-only `mod X;` whose file or directory no paths-ignore glob matches.
The allowlist scripts/ci/inline-test-modules.txt holds today's cases and may
only shrink: a new case fails, so does a listed case that is gone, and with
`--base <ref>` so does an entry the change added to the list.

Declarations are read with the orphan checker's scanner (comments and
strings blanked, a cfg dropped at the end of its item, inner and enclosing
test cfgs) and the globs with check-codeql-ignore.py's matcher, so the three
cannot disagree.

Usage (repo root): check-inline-test-modules.py [--write | --base <ref>]
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALLOWLIST = "scripts/ci/inline-test-modules.txt"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


orphan = _load("orphan_test_modules", HERE.parent / "dev" / "check-orphan-test-modules.py")
codeql = _load("check_codeql_ignore", HERE / "check-codeql-ignore.py")


def tests_file(path: Path) -> str:
    """The `*_tests.rs` name the tests of `path` move to (a `mod.rs` is named by its directory)."""
    return f"{path.parent.name if path.name == 'mod.rs' else path.stem}_tests.rs"


def findings(root: Path, patterns) -> tuple[Counter, dict[str, str], list[str]]:
    """How many cases each allowlist key has (a key lists once per case: `cfg(unix)` and `cfg(windows)` twins of one
    module are two), the line printed for a key that is over its allowance, and each declaration with no file."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "src/*.rs", "src/**/*.rs"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.split("\0")[:-1]

    def hidden(rel: str) -> bool:
        return any(codeql.ignored(rel, rx) for rx in patterns)

    counts, messages, missing = Counter(), {}, []
    for rel in listed:
        if hidden(rel):
            continue
        source = root / rel
        mods: list = []
        orphan._scan(source, False, mods)
        if not mods:
            continue
        # The same file read as loaded through `#[path]`: its plain declarations resolve one directory up.
        alt: list = []
        orphan._scan(source, True, alt)
        for (names, inline, files), (_, _, alt_files) in zip(mods, alt):
            name = "::".join(names)
            key = f"{rel}:{name}"
            if inline:
                counts[key] += 1
                messages[key] = f"{key}: inline #[cfg(test)] mod {name} is scanned by CodeQL; move the tests to {tests_file(source)}"
                continue
            loaded = [c for c in [*files, *alt_files] if c.is_file()]
            if not loaded:
                missing.append(f"{key}: no file found for #[cfg(test)] mod {name}")
                continue
            target = loaded[0].relative_to(root.resolve()).as_posix()
            if not hidden(target):
                counts[key] += 1
                messages[key] = (
                    f"{key}: #[cfg(test)] mod {name} loads {target}, which CodeQL scans; "
                    f"move the tests to {tests_file(Path(target))}"
                )
    return counts, messages, missing


def added_since(root: Path, base: str, allowed: Counter) -> list[str]:
    """A FAIL line for each entry this change added to the list: it may only shrink, so a new case is moved, never
    listed. A base without the list is the change that seeds it; an unreadable base fails, never passes."""
    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)

    if git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").returncode != 0:
        sys.exit(f"check-inline-test-modules: cannot read the base {base}")
    # Absence is read from the base's tree, checked; only a tree read that succeeds and lists nothing means "no list".
    entry = git("ls-tree", base, "--", ALLOWLIST)
    if entry.returncode != 0:
        sys.exit(f"check-inline-test-modules: cannot read the base tree {base}")
    if not entry.stdout.strip():
        return []
    shown = git("show", f"{base}:{ALLOWLIST}")
    if shown.returncode != 0:
        sys.exit(f"check-inline-test-modules: cannot read {ALLOWLIST} at the base {base}")
    before = Counter(line.strip() for line in shown.stdout.splitlines() if line.strip())
    return [f"FAIL {key}: added to {ALLOWLIST} in this change; the list may only shrink"
            for key in sorted(allowed - before)]


def main(argv: list[str]) -> int:
    root = Path.cwd()
    globs = codeql.ignore_globs((root / codeql.WORKFLOW).read_text(encoding="utf-8"))
    if not globs:
        sys.exit(f"check-inline-test-modules: no paths-ignore list in {codeql.WORKFLOW}")
    counts, messages, missing = findings(root, [codeql.glob_regex(g) for g in globs])
    allowlist = root / ALLOWLIST
    if argv == ["--write"]:
        if missing:
            # Nothing is written while a declaration has no file: the list would record a tree that does not build.
            for line in missing:
                print(f"FAIL {line}")
            return 1
        allowlist.write_text("".join(f"{key}\n" for key in sorted(counts.elements())), encoding="utf-8")
        print(f"check-inline-test-modules: wrote {counts.total()} entries to {ALLOWLIST}")
        return 0
    base = argv[1] if len(argv) == 2 and argv[0] == "--base" else None
    if argv and argv != ["--write"] and base is None:
        print(__doc__, file=sys.stderr)
        return 2
    allowed = Counter(line.strip() for line in allowlist.read_text(encoding="utf-8").splitlines() if line.strip())
    # A declaration whose file is missing is always a failure (it is never listed), and it stops no other line.
    failed = [f"FAIL {line}" for line in missing]
    failed += [f"FAIL {messages[key]}" for key in sorted(counts) if counts[key] > allowed[key]]
    failed += [f"FAIL {key}: allowlisted in {ALLOWLIST} but no finding any more; drop it from the list"
               for key in sorted(allowed) if allowed[key] > counts[key]]
    if base is not None:
        failed += added_since(root, base, allowed)
    for line in failed:
        print(line)
    if failed:
        return 1
    print(f"check-inline-test-modules: {counts.total()} allowlisted cases, no new one")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
