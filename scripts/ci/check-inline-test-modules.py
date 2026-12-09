#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail on test code CodeQL scans because its file has a product name.

codeql.yml skips test code only by file name (`*_tests.rs`, `tests.rs`, ...),
so tests written inside a product-named file raise security alerts on test
fixtures. Two shapes: an inline `#[cfg(test)] mod X { .. }` in a product file
(listed as `path`), and a `#[cfg(test)] mod X;` whose file or directory no
paths-ignore glob matches (listed as `path:X`). The allowlist
scripts/ci/inline-test-modules.txt holds today's cases and may only shrink: a
new case fails, and so does a listed case that is gone.

Declarations are read with the orphan checker's tokenizer (comments and
strings blanked, a cfg dropped at the end of its item) and the globs with
check-codeql-ignore.py's matcher, so the three cannot disagree.

Usage (repo root): check-inline-test-modules.py [--write]
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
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


def cfg_test_mods(text: str):
    """(name, inline, #[path] value or None, inline modules enclosing it) of each `mod` under a test cfg."""
    code, literals = orphan.blank(text)
    found, nested = [], []
    pending_test, pending_path, pos = False, None, 0
    while m := orphan.TOKEN.search(code, pos):
        pos = m.end()
        if m.group("quote"):
            pending_path = literals.get(m.start("quote"))
            continue
        if m.group("cfg"):
            pos = orphan.attribute_end(code, code.index("[", m.start()) + 1)
            if not m.group("inner"):
                pending_test = pending_test or orphan.cfg_is_test(orphan.cfg_expression(code, m.end()))
            continue
        if m.group("attr"):
            pos = orphan.attribute_end(code, m.end())
            continue
        if m.group("name"):
            inline = m.group("end") == "{"
            if pending_test:
                found.append((m.group("name"), inline, pending_path, tuple(n for n in nested if n)))
            if inline:
                nested.append(m.group("name"))
        elif m.group("open"):
            nested.append(None)
        elif m.group("close") and nested:
            nested.pop()
        pending_test, pending_path = False, None
    return found


def candidates(source: Path, name: str, path: str | None, nested: tuple[str, ...]) -> list[Path]:
    """Every file a `mod name;` in `source` can load; whether `source` itself was loaded through
    `#[path]` (which moves a plain declaration's directory) is not known from the file alone, so the
    usual reading (by the file's own name) comes first and the `#[path]`-loaded one second."""
    if path is not None:
        if not nested:
            return [source.parent / path]
        return [orphan.module_dir(source, d).joinpath(*nested) / path for d in (False, True)]
    out = []
    for owns_dir in (False, True):
        directory = orphan.module_dir(source, owns_dir).joinpath(*nested)
        out += [directory / f"{name}.rs", directory / name / "mod.rs"]
    return out


def tests_file(path: Path) -> str:
    """The `*_tests.rs` name the tests of `path` move to (a `mod.rs` is named by its directory)."""
    return f"{path.parent.name if path.name == 'mod.rs' else path.stem}_tests.rs"


def findings(root: Path, patterns) -> dict[str, str]:
    """Each case keyed as the allowlist writes it, with the line printed when it is not listed."""
    listed = subprocess.run(
        ["git", "ls-files", "src/*.rs", "src/**/*.rs"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.split()

    def hidden(rel: str) -> bool:
        return any(codeql.ignored(rel, rx) for rx in patterns)

    out = {}
    for rel in listed:
        if hidden(rel):
            continue
        source = root / rel
        for name, inline, path, nested in cfg_test_mods(source.read_text(encoding="utf-8", errors="replace")):
            if inline:
                out[rel] = f"{rel}: inline #[cfg(test)] mod {name} is scanned by CodeQL; move the tests to {tests_file(source)}"
                continue
            loaded = [c for c in candidates(source, name, path, nested) if c.is_file()]
            if not loaded:
                sys.exit(f"check-inline-test-modules: {rel}: no file found for #[cfg(test)] mod {name};")
            target = loaded[0].resolve().relative_to(root.resolve()).as_posix()
            if not hidden(target):
                out[f"{rel}:{name}"] = (
                    f"{rel}:{name}: #[cfg(test)] mod {name} loads {target}, which CodeQL scans; "
                    f"move the tests to {tests_file(Path(target))}"
                )
    return out


def main(argv: list[str]) -> int:
    root = Path.cwd()
    globs = codeql.ignore_globs((root / codeql.WORKFLOW).read_text(encoding="utf-8"))
    if not globs:
        sys.exit(f"check-inline-test-modules: no paths-ignore list in {codeql.WORKFLOW}")
    found = findings(root, [codeql.glob_regex(g) for g in globs])
    allowlist = root / ALLOWLIST
    if argv == ["--write"]:
        allowlist.write_text("".join(f"{key}\n" for key in sorted(found)), encoding="utf-8")
        print(f"check-inline-test-modules: wrote {len(found)} entries to {ALLOWLIST}")
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    allowed = {line.strip() for line in allowlist.read_text(encoding="utf-8").splitlines() if line.strip()}
    failed = [f"FAIL {line}" for key, line in sorted(found.items()) if key not in allowed]
    failed += [f"FAIL {key}: allowlisted in {ALLOWLIST} but no finding any more; drop it from the list"
               for key in sorted(allowed - found.keys())]
    for line in failed:
        print(line)
    if failed:
        return 1
    print(f"check-inline-test-modules: {len(found)} allowlisted cases, no new one")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
